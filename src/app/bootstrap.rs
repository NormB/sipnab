// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Bootstrap planning (WS2c): the testable seam between argument parsing
//! and running.
//!
//! `plan` is a `Cli` + `Config` → `RunPlan` mapping — every decision
//! main() used to make inline (capture source, portrange, BPF
//! auto-generation, filters, output options, run mode) becomes a value that
//! unit tests can assert on, with most configuration errors returned as
//! `PlanError` instead of process exits buried in helpers (the filter and
//! capture-config builders still exit directly on invalid input). `launch`
//! then performs the side-effectful part: channel creation, capture start,
//! readiness hand-shake, chroot, and privilege drop.

use crate::capture::input_set::NamedSet;
use crate::capture::{self, CaptureConfig, CaptureSource};
use crate::cli::{self, Cli};
use crate::config::{Config, LoadedConfig};
use crate::output::stdout::{emit_text, out, outln};
use crate::output::{ColorMode, EventExecEngine, OutputOptions};
use crate::privilege;
use crate::rtpengine::control::ControlClient;
use crate::security::hook_env::HookEnv;
use crate::security::transmit_guard::TransmitPermit;
use crate::sip::{dsl::FilterExpr, matcher::SipMatcher};

use super::batch::{CapturePolicy, audio_retention_wanted};

/// A fatal configuration problem found while planning: the message main()
/// prints and the process exit code (2 for argument errors, 1 for
/// environment errors and for a value the config file supplied — see
/// [`crate::settings::Origin`]).
///
/// The message goes to stderr, never through `tracing`: it decides the exit
/// code, and `SIPNAB_LOG=off` silences every log line, so a logged refusal
/// exited 1 or 2 with nothing said. `tests/startup_refusal_stderr_test.rs`
/// drives each refusal at both log levels and refuses a `tracing::error!`
/// followed by an exit anywhere in `src/`.
#[derive(Debug)]
pub struct PlanError {
    /// Process exit code.
    pub exit_code: i32,
    /// Human-readable error, printed on stderr by [`exit`](Self::exit).
    pub message: String,
}

impl PlanError {
    /// An error with an explicit exit code.
    fn new(exit_code: i32, message: String) -> Self {
        Self { exit_code, message }
    }

    /// A refused setting, with the exit code its origin carries: 2 for a
    /// value from the command line, 1 for one from the config file.
    fn refused(origin: crate::settings::Origin, message: String) -> Self {
        Self {
            exit_code: origin.exit_code(),
            message,
        }
    }

    /// Shorthand for an argument-level error (exit code 2).
    fn arg(message: String) -> Self {
        Self {
            exit_code: 2,
            message,
        }
    }

    /// An argument-level error (exit code 2), for `main`'s own refusals.
    #[must_use]
    pub fn usage(message: String) -> Self {
        Self::arg(message)
    }

    /// Print the message on stderr and terminate the process with the
    /// planned exit code. Never returns.
    pub fn exit(self) -> ! {
        stderr_line!("{}", self.message);
        crate::capture::archive::release_run_and_exit(self.exit_code);
    }

    /// Like [`exit`](Self::exit), but runs `cleanup` between reporting and
    /// exiting. Never returns.
    ///
    /// # Arguments
    ///
    /// * `cleanup` — teardown that must happen before the process dies, such as
    ///   stopping a capture thread that is already running.
    ///
    /// The error is reported first so the reason reaches the user ahead of any
    /// noise the teardown emits, and `std::process::exit` is called only after
    /// the cleanup returns — it runs no destructors, so anything not done here
    /// does not happen at all.
    ///
    /// Every caller passes the teardown of a capture that has already started,
    /// so the run is marked refused here, before that teardown stops the
    /// reader: one rule for every refusal after the capture opened, so none
    /// of them logs a "stopped early" reading summary for a run that was
    /// refused rather than cut short.
    pub fn exit_after(self, cleanup: impl FnOnce()) -> ! {
        crate::capture::file::mark_refused_at_startup();
        stderr_line!("{}", self.message);
        cleanup();
        crate::capture::archive::release_run_and_exit(self.exit_code);
    }
}

/// Which top-level mode this invocation runs.
pub enum RunMode {
    /// Interactive TUI (the default when compiled in and stdio is free).
    ///
    /// The variant exists only in a build with the `tui` feature. A build
    /// without it has no code to run for this mode, so it has no value to
    /// select, match or dispatch: a run of it that named the mode would not
    /// compile. Such a build used to select it and run nothing
    /// (NO-TUI-BUILD-SILENT).
    #[cfg(feature = "tui")]
    Tui,
    /// Headless batch capture/replay (`super::batch::run`).
    Batch,
    /// Multi-core offline file reconstruction (`--cores N -I file`),
    /// bypassing the capture thread entirely.
    CoresFile,
}

impl RunMode {
    /// Whether this is the interactive TUI. Always `false` in a build
    /// without the `tui` feature, which has no such mode.
    ///
    /// The one place code compiled in every feature set asks the question,
    /// so it does not have to name a variant that may not exist.
    #[must_use]
    pub const fn is_tui(&self) -> bool {
        match self {
            #[cfg(feature = "tui")]
            Self::Tui => true,
            Self::Batch | Self::CoresFile => false,
        }
    }
}

/// The mode the flags select.
///
/// One function because two places ask: the plan below, and
/// `run_startup_commands`, which refuses `--notes` in a run where nothing would
/// read it. Two copies of the rule would agree today and disagree the next
/// time a mode is added.
///
/// The TUI is selected only by a build with the `tui` feature, for a run
/// that is interactive (`no_tui` unset, which `Cli::normalize` settles) and
/// whose standard output MCP does not own. A build without the feature
/// selects the batch run for every such command line.
pub(crate) fn select_run_mode(cli: &Cli) -> RunMode {
    if cli.limits_args.cores > 1 && cli.has_input() && !cli.capture_args.multi_device {
        return RunMode::CoresFile;
    }
    #[cfg(feature = "tui")]
    if !cli.mode_args.no_tui && !cli.mcp_owns_stdout() {
        return RunMode::Tui;
    }
    RunMode::Batch
}

/// Why the TUI would refuse the notes file at `path`, if it would.
#[cfg(feature = "tui")]
fn tui_notes_refusal(path: &str) -> Option<String> {
    crate::app::tui_mode::tui_notes(Some(path))
        .err()
        .map(|e| e.to_string())
}

/// A build without the TUI never reaches the notes file: `--notes` is refused
/// earlier, as a flag nothing in this run reads.
#[cfg(not(feature = "tui"))]
fn tui_notes_refusal(_path: &str) -> Option<String> {
    None
}

/// Whether this run is the interactive TUI.
pub(crate) fn runs_the_tui(cli: &Cli) -> bool {
    select_run_mode(cli).is_tui()
}

/// Everything main() needs to run, decided up front from CLI + config.
pub struct RunPlan {
    /// The capture source; `None` defers to device auto-detection in
    /// `launch`.
    pub source: Option<CaptureSource>,
    /// Capture configuration (BPF filter, counts, memory budget, ...).
    pub capture_config: CaptureConfig,
    /// SIP signaling port range.
    pub portrange: (u16, u16),
    /// Output split / autostop policy.
    pub policy: CapturePolicy,
    /// `max_capture_sources`, checked against what this run's sources need.
    pub max_capture_sources: usize,
    /// Header-level SIP matcher.
    pub matcher: SipMatcher,
    /// Compiled `--filter` DSL expression, when given.
    pub filter_expr: Option<FilterExpr>,
    /// Compiled `--export-vcon-when` expression, when given.
    ///
    /// Resolved HERE rather than at selection time, through the same
    /// `build_filter_expr` path `--filter` uses, because that is the one place
    /// a diagnostic alias expands and the operator's `[diagnosis]` thresholds
    /// are honored. `--export-vcon-when` used to parse its raw string in
    /// `vcon_selection`, so `--filter problems` worked and
    /// `--export-vcon-when problems` did not -- a divergence between two
    /// surfaces of one language, which `cli-reference.md` describes as the
    /// same language.
    pub vcon_rules: Vec<crate::app::batch::VconRule>,
    /// Per-message output formatting options.
    pub output_opts: OutputOptions,
    /// `--on-*` event execution engine.
    pub event_exec: EventExecEngine,
    /// The `-I` set, named and not yet judged; `None` for any other source.
    ///
    /// For a file run `source` names the same files, unjudged. The run
    /// judges the set just before it starts reading it
    /// ([`resolve_planned_inputs`]). The judged set reaches the rest of the
    /// run as [`Launched::input_files`].
    pub inputs: Option<NamedSet>,
    /// Top-level run mode (TUI vs batch vs multi-core file).
    pub mode: RunMode,
    /// Parsed `--metrics` bind address (TUI path only; batch handles its
    /// own). Always `None` in builds without the `metrics` + `tui` features.
    pub metrics_bind: Option<std::net::SocketAddr>,
}

/// What `--uprobe-list` found, before it is printed.
#[cfg(all(target_os = "linux", feature = "native"))]
#[derive(Debug, PartialEq, Eq)]
enum UprobeListing {
    /// A `--uprobe-flavor`, or a `--uprobe-library` with no `--uprobe-symbol`
    /// whose flavor its name does not tell: the refusal to print.
    Refused(String),
    /// Discovery found no TLS library sipnab can see.
    NothingVisible,
    /// The discovered libraries, one table row each, and how many of them
    /// sipnab's mount namespace cannot reach.
    Discovered {
        /// Table rows, the header first.
        rows: Vec<String>,
        /// Libraries in use that a capture could not probe.
        unreachable: usize,
    },
    /// The `--uprobe-library` paths, one table row each, and those that name
    /// no file.
    Named {
        /// Table rows, the header first.
        rows: Vec<String>,
        /// Paths that name no file.
        missing: Vec<String>,
    },
}

#[cfg(all(target_os = "linux", feature = "native"))]
impl UprobeListing {
    /// The process exit code: 2 for a refused flag, 1 when the listing
    /// leaves nothing a capture could probe as asked, 0 otherwise.
    fn exit_code(&self) -> i32 {
        match self {
            Self::Refused(_) => 2,
            Self::NothingVisible => 1,
            Self::Named { missing, .. } if !missing.is_empty() => 1,
            Self::Discovered { .. } | Self::Named { .. } => 0,
        }
    }
}

/// Build the `--uprobe-list` answer. Discovery and the filesystem are passed
/// in, so both sides of each rule can be driven by a test.
///
/// # Arguments
///
/// * `cli` — the parsed flags: `--uprobe-flavor`, `--uprobe-library` and
///   `--uprobe-symbol`.
/// * `discover` — returns the TLS libraries mapped on this host.
/// * `exists` — whether a path names a file.
#[cfg(all(target_os = "linux", feature = "native"))]
fn uprobe_listing(
    cli: &Cli,
    discover: &dyn Fn() -> Vec<crate::capture::uprobe::discover::TlsLibrary>,
    exists: &dyn Fn(&std::path::Path) -> bool,
) -> UprobeListing {
    use crate::capture::uprobe::discover as d;

    // Narrowed the same way the capture would be, so the listing answers
    // "what will this command probe" rather than "what exists".
    let mut flavors = Vec::new();
    for name in &cli.tls_args.uprobe_flavor {
        match d::parse_flavor(name) {
            Ok(f) => flavors.push(f),
            Err(e) => return UprobeListing::Refused(e),
        }
    }
    // `--uprobe-library` replaces discovery in the capture, so it replaces it
    // here, through the capture's own planning rule.
    if !cli.tls_args.uprobe_library.is_empty() {
        let planned = match d::plan_targets(
            &cli.tls_args.uprobe_library,
            cli.tls_args.uprobe_symbol.as_deref(),
            &flavors,
            Vec::new(),
        ) {
            Ok(planned) => planned,
            Err(e) => return UprobeListing::Refused(e),
        };
        let mut rows = vec!["SYMBOL         LIBRARY".to_string()];
        let mut missing = Vec::new();
        for t in &planned {
            let shown = t.library.display().to_string();
            if exists(&t.library) {
                rows.push(format!("{:<14} {shown}", t.symbol));
            } else {
                rows.push(format!("{:<14} {shown} (MISSING)", t.symbol));
                missing.push(shown);
            }
        }
        return UprobeListing::Named { rows, missing };
    }
    let found = d::select(discover(), &flavors);
    if found.is_empty() {
        return UprobeListing::NothingVisible;
    }
    // Padding baked into the literal rather than applied to literal
    // arguments: the columns match the row format below by construction.
    let mut rows = vec!["FLAVOR        INODE  PIDS  LIBRARY".to_string()];
    let mut unreachable = 0;
    for lib in &found {
        let reachable = lib.probe_path();
        if reachable.is_none() {
            unreachable += 1;
        }
        rows.push(format!(
            "{:<9} {:>10} {:>5}  {}",
            lib.flavor.label(),
            lib.inode,
            lib.pids.len(),
            match &reachable {
                Some(p) => p.display().to_string(),
                None => format!("{} (UNREACHABLE)", lib.path.display()),
            }
        ));
    }
    UprobeListing::Discovered { rows, unreachable }
}

/// Decide everything: capture source precedence, capture config, portrange
/// (CLI > config > default), BPF auto-generation for live captures,
/// autostop/split policy, matcher/filter/output/event-exec construction,
/// and the run mode. No capture is started and no privileges change here,
/// and no path exits the process: every fatal misconfiguration — including
/// an unreadable `--bpf-file`, invalid `--duration`, or invalid filter
/// expression surfaced by the `build_capture_config` / `build_filter_expr`
/// helpers — is returned as a `PlanError` for the caller to handle.
///
/// Print the TLS libraries sipnab would probe. Returns the process exit code.
///
/// Worth its own flag because it answers the question that decides whether a
/// uprobe capture is worth starting at all — is the process you care about
/// actually mapping a library sipnab can read — and it answers it without
/// installing anything in the kernel.
///
/// Finding nothing exits **1**, not 0. Under `set -e` in a health check, "no
/// TLS library visible" must not read as success.
#[must_use]
pub fn uprobe_list(cli: &Cli) -> i32 {
    #[cfg(all(target_os = "linux", feature = "native"))]
    {
        let listing = uprobe_listing(
            cli,
            &crate::capture::uprobe::discover::discover,
            &|p: &std::path::Path| p.exists(),
        );
        match &listing {
            UprobeListing::Refused(e) => stderr_line!("{e}"),
            UprobeListing::NothingVisible => stderr_line!(
                "No TLS library is mapped by any process sipnab can see. Either nothing here \
                 uses OpenSSL or wolfSSL, or sipnab cannot read /proc/<pid>/maps — try again \
                 as root."
            ),
            UprobeListing::Discovered { rows, unreachable } => {
                for row in rows {
                    // The path of a library is the choice of who runs it.
                    outln!("{}", crate::text::answer_text(row));
                }
                if *unreachable > 0 {
                    stderr_line!(
                        "{unreachable} of these cannot be reached from sipnab's mount namespace \
                         and would NOT be captured. They are most likely inside containers; run as root."
                    );
                }
            }
            UprobeListing::Named { rows, missing } => {
                for row in rows {
                    outln!("{row}");
                }
                for path in missing {
                    stderr_line!(
                        "--uprobe-library {path}: no such file, so a capture could not probe it"
                    );
                }
            }
        }
        listing.exit_code()
    }
    #[cfg(not(all(target_os = "linux", feature = "native")))]
    {
        let _ = cli;
        stderr_line!(
            "--uprobe-list needs Linux kernel uprobes and a sipnab built with the \
             `native` feature"
        );
        1
    }
}

/// Resolve `--uprobe-*` flags into the libraries to probe.
///
/// Discovery is the default and naming a library is the override, because the
/// question "which TLS library is this host running" has more than one answer
/// on an ordinary machine.
///
/// # Errors
///
/// A message for the operator when nothing would be probed. Never an empty
/// list: a capture attached to nothing is indistinguishable from a quiet trunk.
#[cfg(all(target_os = "linux", feature = "native"))]
fn plan_uprobe_targets(cli: &Cli) -> Result<Vec<capture::UprobeTarget>, String> {
    use crate::capture::uprobe::discover;

    let mut flavors = Vec::new();
    for name in &cli.tls_args.uprobe_flavor {
        flavors.push(discover::parse_flavor(name)?);
    }
    let planned = discover::plan_targets(
        &cli.tls_args.uprobe_library,
        cli.tls_args.uprobe_symbol.as_deref(),
        &flavors,
        discover::discover(),
    )?;
    Ok(planned
        .into_iter()
        .map(|t| capture::UprobeTarget {
            library: t.library.display().to_string(),
            symbol: t.symbol,
            discovered: t.discovered,
        })
        .collect())
}

/// Uprobe capture is a Linux kernel facility, so everywhere else says so
/// plainly rather than failing later with a missing-path error.
#[cfg(not(all(target_os = "linux", feature = "native")))]
fn plan_uprobe_targets(cli: &Cli) -> Result<Vec<capture::UprobeTarget>, String> {
    Err(uprobe_unavailable(
        cli.tls_args.uprobe_tls,
        !cli.tls_args.uprobe_library.is_empty(),
    ))
}

/// The refusal for a uprobe source where uprobes do not exist, naming the
/// flags that asked for one: `--uprobe-tls`, `--uprobe-library`, or both.
#[cfg(any(test, not(all(target_os = "linux", feature = "native"))))]
fn uprobe_unavailable(tls: bool, libraries: bool) -> String {
    let (flags, verb) = match (tls, libraries) {
        (true, true) => ("--uprobe-tls and --uprobe-library", "need"),
        (false, true) => ("--uprobe-library", "needs"),
        _ => ("--uprobe-tls", "needs"),
    };
    format!("{flags} {verb} Linux kernel uprobes and a sipnab built with the `native` feature")
}

/// Build the `-L/--hep-listen` source from the CLI and config.
///
/// A function rather than an inline arm because it is now built from TWO
/// places: the `else if` chain, where `-L` is the only source, and the
/// composite, where it joins a live interface. Written once so a listener in a
/// composite cannot end up with a different allowlist, rate limit or auth mode
/// than the same flags produce on their own — a divergence that would be
/// invisible until an authenticated sender was silently dropped.
///
/// # Errors
///
/// A malformed `--hep-allow` CIDR, an unresolvable `--hep-auth` secret, a
/// `--hep-listen` value that is not an address, or a routable or host-name
/// bind with neither a secret nor an allowlist, all exit code 2.
fn plan_hep_source(cli: &Cli, config: &Config) -> Result<CaptureSource, PlanError> {
    let (hep_addr, listen_origin) = match cli.hep_listen_with_origin(config) {
        Some(found) => found,
        // Every caller checks `hep_listen.is_some()` first; reaching here means
        // a caller stopped doing that, which must not resolve to a default
        // bind address nobody asked for.
        None => {
            return Err(PlanError::arg(
                "no --hep-listen address to plan from".to_string(),
            ));
        }
    };
    // Only the bind policy below reads the origin, and that call is compiled
    // with the `hep` feature. Without the feature the binding has no reader,
    // which `-D warnings` refuses in every build that leaves `hep` out.
    #[cfg(not(feature = "hep"))]
    let _ = listen_origin;
    #[cfg(feature = "hep")]
    let allowlist = {
        let mut v: Vec<crate::capture::hep::CidrRange> = Vec::new();
        // The flag's list when it is given, else the file's: named, and
        // given the exit code of, wherever the entry came from.
        let from_flag = !cli.hep_args.hep_allow.is_empty();
        let name = if from_flag {
            "--hep-allow"
        } else {
            "[hep] allow"
        };
        for cidr in cli.hep_allow(config) {
            v.push(crate::capture::hep::CidrRange::parse(cidr).map_err(|e| {
                PlanError::refused(
                    crate::settings::Origin::of(from_flag),
                    format!("Invalid {name} CIDR '{cidr}': {e}"),
                )
            })?);
        }
        v
    };
    let hep_auth = cli
        .resolve_hep_auth()
        .map_err(|e| PlanError::arg(format!("HEP auth: {e}")))?;
    // The listener's bind policy, applied while the run is planned so a
    // refused address is a refused flag, exit 2, as the REST, MCP and
    // metrics refusals of a routable bind are. Applied only in the listener
    // thread, it was reported as a capture that failed to open, exit 1. The
    // listener applies the same function again for a caller that starts it
    // without planning.
    #[cfg(feature = "hep")]
    crate::capture::hep::enforce_hep_bind_policy(hep_addr, hep_auth.is_some(), allowlist.len())
        .map_err(|e| match listen_origin {
            crate::settings::Origin::CommandLine => PlanError::arg(e),
            // The policy's message names the flags. The address came from the
            // file, so say that, and name the key that holds the allowlist.
            crate::settings::Origin::ConfigFile => PlanError::refused(
                listen_origin,
                format!(
                    "[hep] listen = {hep_addr:?} in the config file is refused. {e} The \
                     allowlist can also be given as [hep] allow."
                ),
            ),
        })?;
    Ok(CaptureSource::Hep {
        bind_addr: hep_addr.to_string(),
        #[cfg(feature = "hep")]
        allowlist,
        rate_limit: cli.hep_rate_limit_resolved(config),
        per_peer_rate_limit: cli.hep_args.hep_rate_limit_per_peer.resolve(
            cli.hep_rate_limit_resolved(config),
            cli.hep_allow(config).len(),
        ),
        max_tracked_peers: cli.tracked_peer_capacity(config),
        auth_key: hep_auth,
        #[cfg(feature = "hep")]
        auth_mode: cli.hep_args.hep_auth_mode,
        #[cfg(feature = "hep")]
        hmac_window_secs: cli.hep_hmac_window_secs(config),
        #[cfg(feature = "hep")]
        listen_transport: cli.hep_listen_transport(),
        #[cfg(feature = "hep")]
        tls_cert: cli.hep_tls_files(config).0,
        #[cfg(feature = "hep")]
        tls_key: cli.hep_tls_files(config).1,
        #[cfg(feature = "hep")]
        silence_warn_after: cli.hep_silence_warn_after(),
    })
}

/// # Arguments
///
/// * `cli` — parsed command-line flags.
/// * `config` — loaded configuration supplying fallbacks for most flags.
///
/// # Returns
///
/// The complete `RunPlan` main() dispatches on.
///
/// # Errors
///
/// Returns a `PlanError` (exit code 2) for an invalid `--hep-allow` CIDR,
/// HEP auth misconfiguration, an unreadable `--bpf-file`, invalid
/// `--duration`, invalid `--portrange`, `--autostop`, `--split`, filter
/// pattern, `--filter`/diagnostic/config filter expression, or `--metrics`
/// address.
pub fn plan(cli: &Cli, config: &Config) -> Result<RunPlan, PlanError> {
    refuse_unusable_requests(cli, config)?;
    // The web console is served by the REST API listener and has none of its
    // own: `--api-console` with no `--api` would be served nowhere, and the
    // run would look as if it had been (CONSOLE-FLAG-WITHOUT-API).
    console_without_api(cli, Compiled::THIS_BUILD.api)?;
    // A fleet member's settings are refused here, before any capture opens,
    // and resolved again by the same function where the member starts.
    #[cfg(feature = "api")]
    {
        let args = &cli.listener_args;
        let origin = crate::settings::Origin::of(
            args.fleet_report_url.is_some()
                || args.fleet_report_token_file.is_some()
                || args.fleet_report_ca_file.is_some()
                || args.fleet_report_client_cert_file.is_some()
                || args.fleet_report_client_key_file.is_some()
                || args.fleet_spool_dir.is_some(),
        );
        crate::app::fleet_member::MemberPlan::resolve(cli, config)
            .map_err(|message| PlanError::refused(origin, message))?;
    }
    // Resolved here, whether or not anything on the command line names one:
    // a [filters] table with a broken entry refuses the run at startup rather
    // than when a REST or MCP caller first references it. Installed for the
    // surfaces that take a filter per request; the CLI paths below resolve
    // through `named_filters` directly.
    crate::sip::named_filters::install(named_filters(cli, config)?);
    crate::sip::dsl::declare_pbx_addresses(pbx_addresses(config)?);
    let names = crate::app::build_filter_names(cli, config);
    crate::sip::dsl::declare_endpoint_names(Box::new(move |ip| {
        names.name(ip, crate::names::NameMode::Names)
    }));
    declare_process_globals(cli, config);
    refuse_conflicting_sources(cli, config)?;

    // Capture source precedence: -I file > -d device > config device >
    // --hep-listen > auto-detect (deferred to launch()).
    let (primary, inputs) = plan_primary_source(cli, config)?;
    let source = compose_hep_with_live(cli, config, primary)?;

    // The last silent `-L` precedence left in the chain, said out loud.
    if let Some(msg) = hep_listen_ignored_warning(cli, source.as_ref()) {
        tracing::warn!("{msg}");
    }

    refuse_composite_output(cli, source.as_ref())?;
    warn_offline_transmitters(cli, config, source.as_ref());

    // Capture config from CLI + config file.
    let mut capture_config = build_capture_config(cli, config)?;

    let portrange = portrange(cli, config)?;

    apply_capture_filter(cli, config, source.as_ref(), portrange, &mut capture_config)?;

    // --autostop condition.
    let (autostop_duration, autostop_filesize_bytes) = match cli.capture_args.autostop {
        Some(ref cond) => {
            parse_autostop(cond).map_err(|e| PlanError::arg(format!("Invalid --autostop: {e}")))?
        }
        None => (None, None),
    };

    // --split output rotation.
    let (split_bytes, split_duration) = match cli.capture_args.split {
        Some(ref split) => {
            capture::writer::parse_split(split).map_err(|e| PlanError::arg(e.to_string()))?
        }
        None => (None, None),
    };
    if let Some(refusal) = split_keep_refusal(
        cli.capture_args.split_keep,
        cli.capture_args.split.is_some(),
    ) {
        return Err(refusal);
    }

    let matcher = build_matcher(cli, config)?;

    // Filter DSL expression (--filter or diagnostic aliases), falling back
    // to config.filter.expression.
    let filter_expr = build_filter_expr(cli, config)?;
    #[cfg(feature = "vcon")]
    let vcon_rules = vcon_rules(cli, config)?;
    #[cfg(not(feature = "vcon"))]
    let vcon_rules = Vec::new();

    let output_opts = build_output_options(cli, config);

    // Event exec engine.
    let event_exec = EventExecEngine::new(
        cli.exec_args.on_dialog_exec.clone(),
        cli.exec_args.on_quality_exec.clone(),
        cli.exec_args.exec_rate_limit,
        cli.rtp_args.quality_threshold,
        cli.exec_queue_depth(config),
    )
    .with_hook_env(
        HookEnv::from_process(&cli.exec_pass_env(config))
            .with_stdout_as_wire(cli.mcp_owns_stdout()),
    );

    let metrics_bind = parse_metrics_bind(cli)?;

    refuse_cores_without_their_outputs(cli, config);
    warn_degraded_run_shape(cli, config);
    warn_settings_with_no_effect(cli, config);
    if let Some(why) = output_holds_every_call_notice(cli, config) {
        stderr_line!("{why}");
    }
    warn_vcon_rules(&vcon_rules);
    if let Some(real) = unredacted_outputs(cli) {
        stderr_line!(
            "--redact changes only the vCon files this run writes. These options still give the \
             real numbers, names and addresses: {real}"
        );
    }

    let mode = select_run_mode(cli);
    #[cfg(feature = "vcon")]
    warn_live_rtp(&vcon_rules, &mode);
    refuse_by_mode(cli, config, &mode)?;

    // Immediate mode picks the kernel ring format, so it can only be answered
    // once the consumer is known — which is here, and not in
    // `build_capture_config`, which runs before the mode is decided.
    capture_config.immediate_mode = immediate_mode_for(&mode);

    // An unknown MCP tool or bundle name refuses the run here, in every
    // build, rather than when the MCP server starts.
    mcp_tool_selection(cli, config)?;

    // A file set is counted once it is judged (`resolve_planned_inputs`): an
    // archive holds more captures than its one name.
    let max_capture_sources = cli.max_capture_sources(config);
    if inputs.is_none()
        && let Some(msg) = capture_source_capacity_refusal(
            max_capture_sources,
            usize::from(cli.capture_args.device.is_some()),
            hep_sender_capacity(cli, config),
        )
    {
        return Err(PlanError::arg(msg));
    }

    Ok(RunPlan {
        source,
        inputs,
        capture_config,
        portrange,
        policy: CapturePolicy {
            split_bytes,
            split_duration,
            // 0 disables the bound rather than naming the open file among the
            // things to remove; see `PcapWriter::keep_last_splits`.
            split_keep: cli.capture_args.split_keep.filter(|&n| n > 0),
            autostop_duration,
            autostop_filesize_bytes,
            portrange,
        },
        matcher,
        filter_expr,
        vcon_rules,
        output_opts,
        event_exec,
        mode,
        metrics_bind,
        max_capture_sources,
    })
}

/// Refuse, for `--dump-config`, exactly what a run with these flags and this
/// file refuses: by planning that run and dropping the plan.
///
/// A list of the checks to repeat went stale twice, and `-D` then printed a
/// file with exit 0 that the next run refused. Planning opens no device and no
/// socket. What it logs is about the run that is not going to happen, so it is
/// kept off standard error; a refusal is returned.
///
/// # Errors
///
/// The `PlanError` of [`plan`].
pub fn refuse_what_a_run_would(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
        plan(cli, config).map(|_| ())
    })
}

/// The checks a run makes on its configuration alone, without opening a
/// capture, a device or a socket: the `[actions]` entries and their
/// `[action_limits]`, the `[security] alert` rules, the `[filters]` table,
/// `[pbx] addresses`, the port range, the `[filter] expression`, the MCP tool
/// selection and the `[[vcon.rule]]` table.
///
/// `plan` calls this before anything else it checks in the file. Each check is
/// the function `plan` reads its value from; none is a copy.
///
/// # Errors
///
/// The first `PlanError` any of them returns.
pub fn refuse_invalid_config(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    action_settings(cli, config)?;
    alert_rules(cli, config)?;
    named_filters(cli, config)?;
    pbx_addresses(config)?;
    portrange(cli, config)?;
    build_filter_expr(cli, config)?;
    mcp_tool_selection(cli, config)?;
    engine_selection(cli, config)?;
    #[cfg(feature = "vcon")]
    vcon_rules(cli, config)?;
    Ok(())
}

/// The relay engine rule: `--rtpengine-engine` rows and `[relay] engines`,
/// or `--rtpengine-trust-sdp-address`, refused by [`Cli::engine_selection`]
/// before anything opens.
///
/// # Errors
///
/// A `PlanError` with the exit code of where the refused setting came from.
fn engine_selection(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    cli.engine_selection(config).map(|_| ()).map_err(|e| {
        // A refused flag is an argument error, exit 2; a refused `[relay]` key
        // a config error, exit 1. `engine_selection` says which by the
        // error's kind, as `ws_port_range` does.
        let origin = crate::settings::Origin::of(matches!(e, crate::Error::CliValidation(_)));
        PlanError::refused(origin, e.to_string())
    })
}

/// The `[actions]` entries, and the `[action_limits]` every action passes
/// when any action is enabled. `--allow-action` values were checked when
/// parsed, and `[action_limits]` has no flags, so what is refused here came
/// from the file (exit 1).
///
/// Checked here rather than when the actions start, which is after the
/// capture opened: the limits are read only from the file, so a run that
/// cannot use them is refused before anything opens.
///
/// # Errors
///
/// A `PlanError` naming the key.
fn action_settings(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    let refused = |e| PlanError::refused(crate::settings::Origin::ConfigFile, e);
    if !cli.action_policy(config).map_err(refused)?.is_empty() {
        cli.action_limits(config).map_err(refused)?;
    }
    Ok(())
}

/// Every `--alert` / `[security] alert` rule, by [`check_alert_rule`].
///
/// # Errors
///
/// A `PlanError` with the exit code of where the rules came from.
fn alert_rules(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    let alerts = cli.alert_settings(config);
    let origin = crate::settings::Origin::of(!cli.security_args.alert.is_empty());
    for source in &alerts.sources {
        check_alert_rule(source.trim(), alerts.from)
            .map_err(|message| PlanError::refused(origin, message))?;
    }
    Ok(())
}

/// The SIP port range: `--portrange`, else `[capture] portrange`, else
/// `5060-5061`.
///
/// # Errors
///
/// A `PlanError` naming where an unparseable range came from.
fn portrange(cli: &Cli, config: &Config) -> Result<(u16, u16), PlanError> {
    let (portrange_str, portrange_source) = match (
        cli.capture_args.portrange.as_deref(),
        config.capture.portrange.as_deref(),
    ) {
        (Some(flag), _) => (flag, "--portrange"),
        (None, Some(key)) => (key, "[capture] portrange"),
        (None, None) => ("5060-5061", "the default port range"),
    };
    crate::config::parse_portrange(portrange_str).map_err(|e| {
        PlanError::refused(
            crate::settings::Origin::of(cli.capture_args.portrange.is_some()),
            format!("Invalid {portrange_source}: {e}"),
        )
    })
}

/// The MCP tool selection, refused for an unknown tool or bundle name.
///
/// # Errors
///
/// A `PlanError` with the resolver's message, which names the flag or key.
fn mcp_tool_selection(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    cli.mcp_tool_selection(config).map(|_| ()).map_err(|e| {
        PlanError::refused(
            crate::settings::Origin::of(cli.mcp_args.mcp_tools.is_some()),
            e,
        )
    })
}

/// Refuse `--api-console` on a run that starts no REST API.
///
/// Only the flag is refused. `[api] console = true` with no `--api` is not:
/// `--api` has no config key, so one file serves runs with and without the
/// API, and the key means "serve the console whenever the API is on".
///
/// # Arguments
///
/// * `api_compiled` — whether this build has the `api` feature;
///   `Compiled::THIS_BUILD.api` outside the tests.
///
/// # Errors
///
/// A `PlanError` with exit code 2 that names both flags and what to add.
fn console_without_api(cli: &Cli, api_compiled: bool) -> Result<(), PlanError> {
    // A build without the feature has no API to add. There the flag is
    // refused by `uncompiled_flag`.
    if api_compiled && cli.console_flag_without_api() {
        return Err(PlanError::arg(
            "--api-console needs the REST API, and this run does not start one. Add --api \
             ADDR (for example --api 127.0.0.1:8080), or remove --api-console"
                .to_string(),
        ));
    }
    Ok(())
}

/// Refuse a request sipnab cannot act on, before anything runs: a capture
/// file typed where a filter belongs, any value [`refuse_invalid_config`]
/// refuses, or a `--names` file that cannot be read.
///
/// # Errors
///
/// A `PlanError` naming the problem: exit code 2 for a flag, 1 for a
/// config-file value or an unreadable file.
fn refuse_unusable_requests(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    // `sipnab call.pcap`, typed the sngrep way, would read the file name as a
    // capture filter. Refused before any capture opens, naming the fix.
    if let Some(msg) =
        crate::capture::bpf_filter::forgot_input_flag(&cli.bpf_filter, std::path::Path::exists)
    {
        return Err(PlanError::arg(msg));
    }

    // Everything a run checks in the configuration alone, in the order `-D`
    // checks it: an `[actions]` entry naming nothing sipnab knows is refused
    // here, before anything runs, rather than read as "nothing enabled".
    refuse_invalid_config(cli, config)?;

    // A HEP flag whose side this run does not start. Asked here, with the
    // config file known, because `[hep] listen` starts the listener too.
    if let Some(refusal) = cli.hep_side_flags_problem(config) {
        return Err(PlanError::arg(refusal));
    }
    // A names file that cannot be read used to be warned about when names
    // were loaded, and the run went on without the names it asked for.
    for f in &cli.name_args.names {
        if let Err(e) = crate::config::readable_file(std::path::Path::new(f)) {
            return Err(PlanError::new(
                1,
                format!("--names {f:?} cannot be read: {e}"),
            ));
        }
    }
    Ok(())
}

/// Refuse an `--alert` rule naming a finding kind no detector fires under,
/// and a channel (a source without a `:`) that is not one of
/// [`crate::security::alerting::ALERT_CHANNELS`].
///
/// # Errors
///
/// The refusal message for a rule that does not parse or names an unknown
/// kind, or for an unknown channel; it starts with `from`, the setting the
/// value came from. The caller gives it the exit code of that origin.
fn check_alert_rule(source: &str, from: &str) -> Result<(), String> {
    if !source.contains(':') {
        // A channel. An unknown one used to be a warning at run time, so a
        // typo ran with no alert channel at all and exited 0.
        return if crate::security::alerting::ALERT_CHANNELS
            .contains(&source.to_ascii_lowercase().as_str())
        {
            Ok(())
        } else {
            Err(format!(
                "{from}: Unknown alert channel '{source}': expected one of {}, or a \
                 rule written name:threshold/window",
                crate::security::alerting::ALERT_CHANNELS.join(", ")
            ))
        };
    }
    let rule = crate::security::AlertRule::parse(source).map_err(|e| format!("{from}: {e}"))?;
    // The kinds the detectors fire under, from the one shared list: a
    // rule naming anything else parses and then never binds.
    let kinds = crate::security::findings::SECURITY_FINDING_KINDS;
    if !kinds.contains(&rule.name.as_str()) {
        return Err(format!(
            "{from}: Unknown alert rule '{}': expected one of {} (reg-flood is accepted for reg_flood)",
            rule.name,
            kinds.join(", ")
        ));
    }
    Ok(())
}

/// Declare the node name this process reports: `--node-name`, else
/// `[capture] node_name` from `config`, else the system host name.
///
/// Called by `main` before the run provenance record is written. The record
/// carries the node, and `set_node_name` writes a process-global `OnceLock`
/// whose first READ fixes the host name when nothing was set: declared any
/// later, the record and every vCon of the run carried the host name while
/// the command line or the config named the node.
///
/// `config` is `None` when the config file could not be read; the run stops
/// at the config step after the record is written, and the flag alone
/// decides the node until then.
///
/// # Side effects
///
/// Writes a process-global `OnceLock`; the first writer wins.
pub fn declare_node_name(cli: &Cli, config: Option<&Config>) {
    let fallback = Config::default();
    if let Some(name) = cli.node_name(config.unwrap_or(&fallback)) {
        crate::provenance::set_node_name(&name);
    }
}

/// Declare the process-wide settings every surface reads: the diagnosis
/// thresholds and the Prometheus histogram boundaries. The node name is
/// declared earlier, by [`declare_node_name`].
///
/// # Side effects
///
/// Writes process-global `OnceLock`s; the first writer wins, so this runs
/// before anything can read them.
fn declare_process_globals(cli: &Cli, config: &Config) {
    // The node name is not declared here: `main` declares it with
    // `declare_node_name` before the run provenance record, which reads it
    // first.

    // Same shape, same reason: both diagnosers are reached from the TUI, the
    // reports, `--json-dialogs`, the REST layer and the MCP tools, and every
    // one of those sites asked for "the default thresholds". Declared once
    // here, before any of them runs, so a `[diagnosis]` key cannot be honored
    // on one surface and ignored on another.
    crate::sip::diagnosis::set_signaling_thresholds(cli.signaling_thresholds(config));
    crate::rtp::diagnosis::set_asymmetry_thresholds(cli.asymmetry_thresholds(config));
    // The declared one-way delay, for the same reason: every surface that
    // scores MOS reads it through `MosDelay::from_capture`.
    crate::rtp::quality::set_declared_one_way_delay_ms(cli.declared_one_way_delay_ms(config));

    // [vcon] uuid_domain, read by every door that mints a container uuid.
    // `apply_config` has already refused a value that is not a host name.
    #[cfg(feature = "vcon")]
    if let Some(domain) = config
        .vcon
        .uuid_domain
        .as_deref()
        .and_then(|d| crate::output::vcon::UuidDomain::new(d).ok())
    {
        crate::output::vcon::set_uuid_domain(domain);
    }
    // [vcon] syntax, read by every door that writes a container.
    // `apply_config` has already refused any other value.
    #[cfg(feature = "vcon")]
    if config.vcon.syntax.as_deref() == Some(crate::config::VCON_SYNTAX_DEPRECATED) {
        crate::output::vcon::set_writer_syntax(crate::output::vcon_schema::Syntax::V0_4_0);
        tracing::warn!(
            "[vcon] syntax = \"0.4.0\": every vCon this process writes follows \
             draft-ietf-vcon-vcon-core-04, as sipnab 0.5.295 wrote it. The setting is \
             deprecated and will be removed: move the store to one that accepts 0.5.0, \
             then delete the key."
        );
    }

    // The Prometheus histogram boundaries are COMPOSED from the two sets just
    // declared, never written again. A literal bucket list beside a threshold
    // is a second copy of the same number, and the two had already parted
    // company: the post-dial-delay buckets stopped at 10 s while the threshold
    // they are meant to make queryable is 11.
    #[cfg(feature = "metrics")]
    crate::output::prometheus::set_histogram_buckets(
        crate::output::prometheus::HistogramBuckets::from_parts(
            &cli.signaling_thresholds(config),
            &cli.quality_bands(config),
        ),
    );
}

/// Warn about, or refuse, source flags given together that cannot all be
/// honored.
///
/// # Errors
///
/// A `PlanError` (exit code 2) for `-I` with `-L`, and for `--multi-device`
/// with `-L`.
fn refuse_conflicting_sources(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    // `-I` beating `-d` is a silent wrong answer, so say so.
    //
    // Both flags parse happily together and `-I` simply wins: sipnab reads the
    // file, never touches the interface, and the output is byte-identical to a
    // correct run. Someone adapting a documented pcap command to watch live
    // traffic naturally adds `-d` and leaves `-I` in place — and then an agent
    // answers questions about a stale capture with total confidence. For a
    // diagnostic tool that is the worst failure mode there is: not a crash, but
    // a confident wrong answer nobody has reason to doubt.
    //
    // A warning rather than an error, because the precedence is long-standing
    // and someone may be relying on it deliberately.
    if cli.has_input() && cli.capture_args.device.is_some() {
        tracing::warn!(
            "both --input/-I and --device/-d given: reading the FILE and ignoring the \
             interface. Drop -I to capture live traffic."
        );
    }

    // `-I` with `-L` is REFUSED where `-I` with `-d` is merely warned, and the
    // difference is a security property rather than a preference.
    //
    // Composing them is what an operator who typed both would expect, and it
    // is the one composition sipnab must not build. File packets parse as
    // `InputOrigin::Wire` and `security::scanner_kill::kill_response_eligible`
    // admits `Wire` unconditionally; that conflation is safe today ONLY because
    // `security::transmit_guard::TransmitPermit::for_source` refuses a `File`
    // run outright, so no file-origin packet ever reaches the kill path. Pair
    // `File` with `Hep` and the source-level refusal disappears while the
    // per-packet gate waves file-origin packets through — sipnab transmitting
    // at addresses out of somebody else's capture. Admitting a File member
    // needs a fourth `InputOrigin` first.
    //
    // Refused rather than left to silently prefer the file, because the silent
    // preference is what SRC1 is about: the operator believes a listener is up
    // and it is not.
    // The flag only: `[hep] listen` is not read in a run that reads files
    // (`Cli::hep_listen_with_origin`), so it cannot reach this refusal.
    if cli.has_input() && cli.hep_args.hep_listen.is_some() {
        return Err(PlanError::arg(
            "--input/-I and --hep-listen/-L cannot run together. This is a \
             security refusal, not a scheduling one: packets read from a file \
             carry historical addresses belonging to third parties who are not \
             part of this analysis, and sipnab keeps them off the active \
             response path by refusing to transmit for a FILE run at all. A \
             composite source would remove that refusal while the per-packet \
             gate still admitted them. Read the capture in its own run, and \
             point -L at a separate sipnab."
                .to_string(),
        ));
    }

    // `--multi-device` reinterprets the `-d` string as a comma-separated list,
    // and composing a device LIST with a HEP member is a reasonable thing to
    // want. It is refused here because it is unsafe before the endpoint index
    // carries a node dimension: `sdp_endpoints` is keyed on `(IpAddr, u16)`
    // with no node, so two mirrors advertising the same RFC 1918 socket
    // overwrite each other and a stream binds to whichever offer arrived last.
    // See `docs/design/simultaneous-capture-sources.md` §3.3 F2.
    if cli.capture_args.multi_device
        && matches!(
            cli.hep_listen_with_origin(config),
            Some((_, crate::settings::Origin::ConfigFile))
        )
    {
        return Err(PlanError::refused(
            crate::settings::Origin::ConfigFile,
            "--multi-device and the HEP listener that [hep] listen in the config file \
             starts cannot run together yet: one interface plus one HEP listener is \
             supported, a device list plus a listener is not. Drop --multi-device, or \
             run without the key (--no-config/-F reads no config file)."
                .to_string(),
        ));
    }
    if cli.capture_args.multi_device && cli.hep_args.hep_listen.is_some() {
        return Err(PlanError::arg(
            "--multi-device and --hep-listen/-L cannot run together yet. One \
             interface plus one HEP listener is supported; a device LIST plus a \
             listener is not, because sipnab correlates a HEP-delivered dialog \
             to a locally captured stream by SDP media endpoint alone and that \
             index carries no node dimension — two sources advertising the same \
             address and port would overwrite each other. Drop --multi-device, \
             or drop -L."
                .to_string(),
        ));
    }
    // `--multi-device` opens one live capture per interface; `-I` reads a
    // saved capture. Refused here, before `launch` asks the relay for anything,
    // rather than when the capture thread finds a file where it needs devices.
    if cli.capture_args.multi_device && cli.has_input() {
        return Err(PlanError::arg(
            "--multi-device and -I/--input cannot run together: --multi-device \
             captures live interfaces (-d), and -I reads a saved capture. Drop \
             --multi-device to read the file, or drop -I to capture the devices."
                .to_string(),
        ));
    }
    Ok(())
}

/// The one source the flags name, by precedence: `-I` file > `-d` device >
/// config device > uprobe > `--hep-listen`. `None` means auto-detect, which
/// `launch` resolves.
///
/// # Errors
///
/// A `PlanError` from resolving `-I` (exit code 1), an output that names an
/// input, an unusable uprobe target, or a malformed HEP listener setting.
fn plan_primary_source(
    cli: &Cli,
    config: &Config,
) -> Result<(Option<CaptureSource>, Option<NamedSet>), PlanError> {
    if cli.has_input() {
        let (source, named) = plan_file_source(cli, config)?;
        return Ok((Some(source), Some(named)));
    }
    plan_other_source(cli, config).map(|source| (source, None))
}

/// [`plan_primary_source`] for a run with no `-I`.
///
/// # Errors
///
/// As [`plan_primary_source`].
fn plan_other_source(cli: &Cli, config: &Config) -> Result<Option<CaptureSource>, PlanError> {
    if let Some(device) = cli
        .capture_args
        .device
        .as_ref()
        .or(config.capture.device.as_ref())
    {
        return Ok(Some(CaptureSource::Live {
            device: device.clone(),
        }));
    }
    if cli.tls_args.uprobe_tls || !cli.tls_args.uprobe_library.is_empty() {
        return Ok(Some(CaptureSource::Uprobe {
            targets: plan_uprobe_targets(cli).map_err(PlanError::arg)?,
            backend: match cli.tls_args.uprobe_backend.as_str() {
                "bpf" => capture::UprobeBackend::Bpf,
                // clap's parser admits only these two, so anything else here
                // would be a parser change rather than operator input.
                _ => capture::UprobeBackend::Tracefs,
            },
        }));
    }
    if cli.hep_listen(config).is_some() {
        return plan_hep_source(cli, config).map(Some);
    }
    Ok(None)
}

/// The `-I` source as `plan` leaves it: every file the inputs name, opened
/// when the run will judge them after confining itself, after refusing an
/// output that names one of them. No file's content is read here; the run
/// judges the set with [`resolve_planned_inputs`].
///
/// # Errors
///
/// Exit code 1 when `-I` names nothing or a pattern is malformed; exit code 2
/// when `-O` or `--vcon-out` names an input, or the set does not fit under
/// the open-file limit.
fn plan_file_source(cli: &Cli, config: &Config) -> Result<(CaptureSource, NamedSet), PlanError> {
    // Expand directories, globs and repeated -I into the files they name.
    // Naming happens here rather than in the reader so a bad path fails
    // before any thread starts. Reading what the files hold waits for the
    // run's confinement: see `resolve_planned_inputs`.
    let named = crate::capture::input_set::name_candidates(
        &cli.capture_args.input,
        &cli.input_resolve_options(),
    )
    .map_err(|e| PlanError {
        exit_code: 1,
        message: format!("-I/--input: {e:#}"),
    })?;
    let paths = named
        .paths()
        .map(std::path::Path::to_path_buf)
        .collect::<Vec<_>>();

    // Precondition, not a post-hoc error: an output that names an input is
    // refused here, before any writer exists. `-O` opens with truncation,
    // so a check made after the open has already destroyed the capture —
    // and a capture is routinely the only copy of an incident. Checked
    // against the whole named SET and the directories `-I` named, since
    // `-I` takes a directory or a glob.
    let protected = crate::capture::output_guard::ProtectedInputs::new(
        &cli.capture_args.input,
        &paths,
        cli.capture_args.recursive,
    );
    if let Some(ref out) = cli.capture_args.output {
        let split_active = cli.capture_args.split.is_some();
        protected
            .check(std::path::Path::new(out), "-O/--output", split_active)
            .map_err(PlanError::arg)?;
    }
    if let Some(ref out) = cli.capture_args.save_calls {
        protected
            .check(out, "--save-calls", false)
            .map_err(PlanError::arg)?;
    }
    // `--vcon-out` writes a file, so it reaches the same mistake by the
    // same route. A container written over the capture it describes
    // destroys the evidence the container is a summary of, and the run
    // would exit 0 having done it. Never rotates, so `split` is false.
    if let Some(ref out) = cli.output_args.vcon_out {
        protected
            .check(out, "--vcon-out", false)
            .map_err(PlanError::arg)?;
    }

    // A run that confines itself before it reads its set opens every file
    // now, while it can (`opens_set_up_front`).
    let open_now = opens_inputs_up_front(cli, config);
    if open_now {
        fit_set_under_open_file_limit(named.len())?;
    }
    Ok((
        CaptureSource::File { paths },
        NamedSet::new(named, open_now),
    ))
}

/// Judge the `-I` set `plan` named (`plan_file_source`): sniff, unwrap and
/// probe each file, by path or through the descriptor it was opened with,
/// and order the captures by first packet. Prints how many files the run
/// reads, and ends the archive password prompts.
///
/// # Errors
///
/// Exit code 1 when the set does not resolve, as `-I/--input: <why>`; exit
/// code 2 when the resolved set needs more capture sources than
/// `max_capture_sources`, or does not fit under the open-file limit.
///
/// # Side effects
///
/// Reads every file of the set, writes the archive members it unwraps to the
/// temporary directory, logs, and prints the `--report` vCon rows when no
/// file resolved.
pub fn resolve_planned_inputs(
    cli: &Cli,
    config: &Config,
    named: NamedSet,
) -> Result<crate::capture::input_set::OpenedSet, PlanError> {
    let opened = named.is_opened();
    // A drop user that cannot write the temporary directory cannot unpack:
    // the set is refused at its first archive, before anything is unpacked.
    let tmpdir_refusal =
        this_runs_tmpdir_refusal(effective_chroot(cli, config).map(std::path::Path::new));
    let resolved = named.resolve(&crate::capture::input_set::ResolveOptions {
        refuse_unwrap: tmpdir_refusal.is_some(),
        ..cli.input_resolve_options()
    });
    // From here on nothing waits on the terminal for an archive password.
    end_archive_prompts();
    let set = match resolved {
        Ok(set) => set,
        Err(e) => {
            if let (Some(refusal), Some(refused)) = (
                &tmpdir_refusal,
                e.downcast_ref::<crate::capture::input_set::UnwrapRefused>(),
            ) {
                return Err(refusal.at(&refused.path));
            }
            // Every file skipped: `--report` still prints the vCon
            // containers among them, each with its reason, before the run
            // fails as it does without `--report`.
            if e.is::<crate::capture::input_set::NoReadableCaptures>() {
                let report = super::batch::unread_input_report(cli);
                if !report.is_empty() {
                    super::batch::write_stdout(&report);
                }
            }
            return Err(PlanError {
                exit_code: 1,
                message: format!("-I/--input: {e:#}"),
            });
        }
    };
    if let Some(line) = reading_count_line(&set.inputs) {
        tracing::info!("{line}");
    }
    warn_decrypted_outputs(cli, &set.paths(), |p| {
        crate::capture::archive::is_decrypted_member(p)
    });
    if let Some(msg) = capture_source_capacity_refusal(
        cli.max_capture_sources(config),
        set.inputs.len(),
        hep_sender_capacity(cli, config),
    ) {
        return Err(PlanError::arg(msg));
    }
    if opened {
        fit_set_under_open_file_limit(set.inputs.len())?;
    }
    Ok(set)
}

/// Warn, once per output, that `-O` and `--vcon-out` receive data decrypted
/// from a password-protected archive, when a judged path (`paths`) is such a
/// member (`decrypted`). Which members were decrypted is known only once the
/// set is judged, so `plan`'s check of the outputs cannot say it.
fn warn_decrypted_outputs(
    cli: &Cli,
    paths: &[std::path::PathBuf],
    decrypted: impl Fn(&std::path::Path) -> bool,
) {
    if !paths.iter().any(|p| decrypted(p)) {
        return;
    }
    for (flag, out) in decrypted_output_targets(cli) {
        crate::capture::archive::warn_decrypted_export(flag, out);
    }
}

/// The outputs that write captured data from the `-I` set, each with the flag
/// that names it: `-O/--output`, `--save-calls` and `--vcon-out`. Pure.
fn decrypted_output_targets(cli: &Cli) -> Vec<(&'static str, &std::path::Path)> {
    let mut targets = Vec::new();
    if let Some(ref out) = cli.capture_args.output {
        targets.push(("-O/--output", std::path::Path::new(out.as_str())));
    }
    if let Some(ref out) = cli.capture_args.save_calls {
        targets.push(("--save-calls", out.as_path()));
    }
    if let Some(ref out) = cli.output_args.vcon_out {
        targets.push(("--vcon-out", out.as_path()));
    }
    targets
}

/// Whether a run confines itself (the privileged half: secrets, keylog,
/// chroot, privilege drop) before it judges its `-I` set and starts its
/// reader: every file run (`file_run`). A `--chroot` run included: the
/// members it unwraps are written, read and removed by path inside the new
/// root, under the temporary directory seen there. Pure.
fn judges_inputs_after_drop(file_run: bool) -> bool {
    file_run
}

/// The refusal a run that dropped to `dropped_to` gives at the first archive
/// or compressed capture of its set, before it unpacks anything, when that
/// user cannot create files in `tmpdir` (`writable`). `None` for a run that
/// did not drop, or whose drop user can. Pure.
fn unwrap_tmpdir_refusal(
    dropped_to: Option<&str>,
    tmpdir: &std::path::Path,
    writable: bool,
    chroot: Option<&std::path::Path>,
) -> Option<TmpdirRefusal> {
    let user = dropped_to?;
    (!writable).then(|| TmpdirRefusal {
        user: user.to_string(),
        tmpdir: tmpdir.to_path_buf(),
        chroot: chroot.map(std::path::Path::to_path_buf),
    })
}

/// A drop user that cannot create files in the temporary directory
/// ([`unwrap_tmpdir_refusal`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct TmpdirRefusal {
    /// The user the run dropped to.
    user: String,
    /// The directory archive members are unpacked into, as the run sees it.
    tmpdir: std::path::PathBuf,
    /// The run's `--chroot` directory, when it chrooted: `tmpdir` is then a
    /// path inside it.
    chroot: Option<std::path::PathBuf>,
}

impl TmpdirRefusal {
    /// The refusal of the run at `input`, the first file that needed
    /// unpacking: exit 1, naming the file, the directory (and the chroot it
    /// is inside), the user and both ways out.
    fn at(&self, input: &std::path::Path) -> PlanError {
        let user = &self.user;
        if let Some(dir) = &self.chroot {
            let dir = dir.display();
            return PlanError {
                exit_code: 1,
                message: format!(
                    "-I/--input: cannot unpack '{}': user '{user}' cannot create files in the \
                     temporary directory '{}' inside --chroot '{dir}', where sipnab unpacks an \
                     archive or a compressed capture after it drops root. Create '{dir}/tmp' \
                     writable by that user (mode 1777), or set TMPDIR to such a directory inside \
                     '{dir}'",
                    input.display(),
                    self.tmpdir.display()
                ),
            };
        }
        PlanError {
            exit_code: 1,
            message: format!(
                "-I/--input: cannot unpack '{}': user '{user}' cannot create files in the \
                 temporary directory '{}', where sipnab unpacks an archive or a compressed \
                 capture after it drops root. Set TMPDIR to a directory that user can write \
                 (TMPDIR=/tmp), or pass --user with a user who can write it",
                input.display(),
                self.tmpdir.display()
            ),
        }
    }
}

/// Whether this process may create files in `dir`: write and search
/// permission for its effective user, by `faccessat(2)`, which creates
/// nothing. After the drop that is the user dropped to. The check the
/// output refusals make ([`capture::writer::effective_access`]).
fn can_create_files_in(dir: &std::path::Path) -> bool {
    capture::writer::effective_access(dir, capture::writer::AccessWanted::WriteAndSearch).is_ok()
}

/// The refusal this process gives before it unpacks anything, when it
/// dropped privileges to a user that cannot write the temporary directory.
fn this_runs_tmpdir_refusal(chroot: Option<&std::path::Path>) -> Option<TmpdirRefusal> {
    let tmpdir = std::env::temp_dir();
    unwrap_tmpdir_refusal(
        privilege::dropped_to(),
        &tmpdir,
        can_create_files_in(&tmpdir),
        chroot,
    )
}

/// A judged `-I` set as the single reader takes it.
struct JudgedInputs {
    /// The captures, in read order.
    paths: Vec<std::path::PathBuf>,
    /// One open result per path, for a set opened up front.
    handed: Option<capture::file::OpenResults>,
}

/// Judge a single-reader run's `-I` set ([`resolve_planned_inputs`]) and say
/// which of its files leave the process ([`warn_file_transmitters`]).
///
/// # Errors
///
/// As [`resolve_planned_inputs`].
fn judge_planned_inputs(
    cli: &Cli,
    config: &Config,
    named: NamedSet,
    mode: &RunMode,
    vcon_rules: &[crate::app::batch::VconRule],
) -> Result<(CaptureSource, JudgedInputs), PlanError> {
    let up_front = named.is_opened();
    let (paths, handed) = resolve_planned_inputs(cli, config, named)?.into_reading(up_front);
    warn_file_transmitters(cli, vcon_rules, mode, &paths);
    Ok((
        CaptureSource::File {
            paths: paths.clone(),
        },
        JudgedInputs { paths, handed },
    ))
}

/// Judge a `--cores` run's `-I` set ([`resolve_planned_inputs`]), refuse a
/// stored vCon container in it, and say which of its files leave the
/// process.
///
/// # Errors
///
/// As [`resolve_planned_inputs`], and exit code 2 for a vCon container.
pub fn judge_cores_inputs(
    cli: &Cli,
    config: &Config,
    named: NamedSet,
    vcon_rules: &[crate::app::batch::VconRule],
) -> Result<(Vec<std::path::PathBuf>, Option<capture::file::OpenResults>), PlanError> {
    let up_front = named.is_opened();
    let (paths, files) = resolve_planned_inputs(cli, config, named)?.into_reading(up_front);
    // Through the descriptor a file was judged with, when it has one: the
    // path of a root-only file does not open for the user the run dropped to.
    refuse_cores_vcon_container(cli.limits_args.cores, &paths, |at, p| {
        match files.as_ref().and_then(|f| f.get(at)) {
            Some(Ok(file)) => capture::file::Member::opened(p, file).is_container(),
            Some(Err(_)) => false,
            None => crate::capture::vcon_input::is_container_file(p),
        }
    })?;
    warn_file_transmitters(cli, vcon_rules, &RunMode::CoresFile, &paths);
    Ok((paths, files))
}

/// The line a run over more than one capture file prints once its set is
/// judged: how many, and the first read. `None` for one file. Pure.
fn reading_count_line(resolved: &[crate::capture::input_set::ResolvedInput]) -> Option<String> {
    let first = resolved.first()?;
    (resolved.len() > 1).then(|| {
        format!(
            "Reading {} capture files in timestamp order (first: '{}')",
            resolved.len(),
            first.name()
        )
    })
}

/// Refuse a `--cores` set that holds a stored vCon container, naming it.
///
/// `--cores` shards captured frames across workers by host pair, and its
/// readers open captures with libpcap. A stored vCon container holds no
/// frames, so a set holding one would lose it. Refused before anything is
/// read, rather than half-read.
///
/// # Errors
///
/// Exit code 2 when `cores` is above 1 and `is_container` holds for a path
/// (given with its index in `paths`).
fn refuse_cores_vcon_container(
    cores: usize,
    paths: &[std::path::PathBuf],
    is_container: impl Fn(usize, &std::path::Path) -> bool,
) -> Result<(), PlanError> {
    if cores > 1
        && let Some((_, container)) = paths
            .iter()
            .enumerate()
            .find(|(at, p)| is_container(*at, p))
    {
        return Err(PlanError::arg(format!(
            "--cores reads capture files in parallel and cannot read the stored vCon \
             container '{}'. Drop --cores: a vCon is read on one core.",
            crate::capture::archive::source_name(container)
        )));
    }
    Ok(())
}

/// The HEP senders a run must leave room for in its capture-source table:
/// `[limits] max_tracked_peers` when it listens for HEP, none otherwise.
fn hep_sender_capacity(cli: &Cli, config: &Config) -> usize {
    if cli.hep_listen(config).is_some() {
        cli.tracked_peer_capacity(config)
    } else {
        0
    }
}

/// Whether this run opens its `-I` set when it plans: when it will drop
/// privileges or chroot before it judges the set ([`opens_set_up_front`]).
fn opens_inputs_up_front(cli: &Cli, config: &Config) -> bool {
    let will_drop = privilege::drop_skip(
        effective_user(cli, config),
        cli.no_priv_drop(config),
        privilege::is_root(),
    )
    .is_none();
    opens_set_up_front(will_drop, effective_chroot(cli, config).is_some())
}

/// The composite: HEP for signaling, the NIC for media.
///
/// `-d` and `-L` used to parse happily together and `-d` simply won, so the
/// listener evaporated with no diagnostic — the same defect class the
/// `-I`/`-d` warning in [`refuse_conflicting_sources`] names, one arm down and
/// with no warning at all. An operator running OpenSIPS has two ways to see
/// decrypted SIP: eCapture plus `--keylog`, which depends on symbol discovery
/// and a keylog channel staying healthy, and OpenSIPS's own HEP mirror, which
/// is already plaintext at the source and has nothing to be fragile about.
/// Choosing HEP cost every RTP stream, because a stream is only ever created
/// from real RTP packets. Raised by Dan Jenkins (@danjenkins); designed in
/// `docs/design/simultaneous-capture-sources.md`.
///
/// Only the Live arm composes. `-I` is refused earlier (a security refusal,
/// not a scheduling one) and a uprobe read carries no addressing to place
/// against the other member's traffic, so it warns instead. Composing the
/// CONFIG-file device as well as `-d`: both arms build the identical
/// `CaptureSource::Live` and nothing downstream can see which produced it, so
/// refusing one would make the same run behave differently depending on where
/// the device name was written.
///
/// # Errors
///
/// A malformed HEP listener setting, from [`plan_hep_source`].
fn compose_hep_with_live(
    cli: &Cli,
    config: &Config,
    source: Option<CaptureSource>,
) -> Result<Option<CaptureSource>, PlanError> {
    match source {
        Some(live @ CaptureSource::Live { .. }) if cli.hep_listen(config).is_some() => {
            let hep = plan_hep_source(cli, config)?;
            // The NIC first: it is the member that needs the BPF filter, the
            // one whose drops are counted, and the one an operator reading the
            // startup line is most likely to have mistyped.
            let composite = CaptureSource::Composite(vec![live, hep]);
            // Say the composite exists. A `-d eth0 -L :9060` run used to say
            // nothing about HEP at all, so the operator's belief that a
            // listener was up went uncontradicted.
            tracing::info!(
                "Capturing from two sources in one process: {}. HEP supplies \
                 signaling, the interface supplies media; they are correlated \
                 by SDP media endpoint, so a stream binds to a HEP-delivered \
                 dialog only when the mirrored SDP names the socket this host \
                 actually sees the RTP on.",
                composite.label()
            );
            Ok(Some(composite))
        }
        other => Ok(other),
    }
}

/// Refuse `-O` on a composite source.
///
/// `-O` cannot write a composite, and the failure it would produce is
/// non-deterministic rather than merely wrong. The writer initializes on the
/// FIRST packet's link type, and the members disagree: live capture yields
/// `DLT_EN10MB`, while a HEP packet carries `link_type = 0` and a `data`
/// buffer holding the bare transport payload — no Ethernet, no IP, no UDP.
/// That absence is deliberate (`capture::hep`: fabricating a `DLT_RAW`
/// header made `etherparse` read `INVITE`'s leading 0x49 as an IPv4 header
/// with IHL 9 and drop every HEP message silently). Classic pcap then
/// refuses whichever member arrived second, so which half of the run
/// survives depends on packet timing; pcapng is worse, appending a second
/// interface and writing bare SIP text as if it were a frame of the declared
/// link type, producing an export that decodes into something nobody sent.
///
/// # Errors
///
/// A `PlanError` (exit code 2) when `-O` is given with a composite.
fn refuse_composite_output(cli: &Cli, source: Option<&CaptureSource>) -> Result<(), PlanError> {
    if let Some(ref out) = cli.capture_args.output
        && matches!(source, Some(CaptureSource::Composite(_)))
    {
        return Err(PlanError::arg(format!(
            "-O/--output cannot write a run that captures from two sources. \
             '{out}' would be initialized from whichever member's first packet \
             arrived first, and the two disagree about the link layer: the \
             interface yields Ethernet frames, while HEP delivers a bare SIP \
             payload with no link, IP or transport header to write. Capture the \
             interface alone to write a pcap, or use --hep-send <ADDR> to \
             forward the signaling to a collector instead of writing it."
        )));
    }
    Ok(())
}

/// The flags to name when the kill path is refused offline.
fn kill_flags_named(cli: &Cli) -> &'static str {
    if cli.security_args.kill_target.is_empty() {
        "--kill-scanner"
    } else if cli.security_args.kill_scanner {
        "--kill-scanner / -K"
    } else {
        "-K/--kill-target"
    }
}

/// The scanner-kill half of [`warn_offline_transmitters`]: the offline
/// refusal for a run that asked for kill responses, and the detect-only
/// notice for a run that asked for none.
fn warn_kill_path(cli: &Cli, config: &Config, offline: bool) {
    // An operator who asked for a transmitting feature and is reading a file
    // gets told once, here, before any mode branches. The refusal itself is
    // structural (`security::transmit_guard::TransmitPermit` cannot be built
    // from a file source, so the kill worker cannot be spawned and its sends
    // cannot compile), but a structural refusal nobody is told about leaves
    // someone believing their scanner defense is armed. Said in `plan` rather
    // than at the spawn site because `plan` runs for every mode, including
    // `--cores` and the TUI, which never reach the spawn site at all.
    let kill_requested = kill_worker_wanted(cli, config);
    if kill_requested && offline {
        tracing::warn!(
            "{}",
            crate::security::transmit_guard::offline_refusal(kill_flags_named(cli))
        );
    }
    // Detect-only asked for no response, so the refusal above does not apply.
    // Said on every run, live or file, so the operator reads that the scanner
    // defense is detect-only rather than inferring it from the absence of the
    // "Scanner-kill worker started" line.
    // Not beside `-K`, which `plan` refuses next with its own message.
    if cli.scanner_detection(config)
        && cli.kill_scanner_detect_only(config)
        && cli.security_args.kill_target.is_empty()
    {
        tracing::info!("{}", crate::security::transmit_guard::DETECT_ONLY_NOTICE);
    }
}

/// Tell the operator, once and before any mode branches, which of the ways
/// sipnab can put a packet on the network this run will not use, or uses on a
/// file.
fn warn_offline_transmitters(cli: &Cli, config: &Config, source: Option<&CaptureSource>) {
    let offline = source
        .is_some_and(|s| crate::security::transmit_guard::TransmitPermit::for_source(s).is_none());

    warn_kill_path(cli, config, offline);

    // `--rtpengine-control` is the third way sipnab can put a packet on the
    // network, and it is refused offline for the same reason the kill path is.
    // The relay address is one the operator typed, but the run still has to be
    // live: a capture file's calls ended at some point in the past, so asking a
    // relay about them now describes a DIFFERENT set of calls that happen to be
    // up today — an answer that looks authoritative and is about somebody
    // else's traffic.
    //
    // Refused here rather than at the send, so the operator reads it before the
    // capture thread opens anything, and so a run that will never ask does not
    // look like one that asked and got nothing.
    if let Some(ref addr) = cli.rtp_args.rtpengine_control
        && offline
    {
        tracing::warn!(
            "--rtpengine-control {addr} asks a live relay which calls are up \
             right now, but this run is reading a capture FILE — offline \
             analysis never transmits. The calls in a file ended in the past; \
             the relay's answer would describe whatever is up TODAY, which is \
             other people's traffic. Passive decoding of any relay control \
             plane already in the capture still runs; capture live with \
             -d <device> to ask."
        );
    }
}

/// Say which judged capture files leave this process, once the `-I` set is
/// judged (`paths`, in read order) and before the capture thread reads any of
/// them: `--hep-send`'s signaling, and the audio of a `[[vcon.rule]]` with a
/// `live_rtp` target in a headless run (`mode`).
fn warn_file_transmitters(
    cli: &Cli,
    vcon_rules: &[crate::app::batch::VconRule],
    mode: &RunMode,
    paths: &[std::path::PathBuf],
) {
    // `--hep-send` is the other way a packet leaves, and it is not the same
    // question as the kill path. Its destination is one the operator typed,
    // so it is not refused on a file — replaying an archive into a collector
    // is a supported workflow. What it owes them is a sentence: pointed at
    // `-I customer.pcap`, the flag forwards that capture's signaling off the
    // machine, and its name says nothing about files.
    #[cfg(feature = "hep")]
    if let Some(ref addr) = cli.hep_args.hep_send
        && let Some(notice) = crate::capture::hep::file_export_notice(
            &crate::capture::hep::OperatorDestination::from_cli_flag(
                crate::capture::hep::HEP_SEND_FLAG,
                addr,
            ),
            paths,
        )
    {
        tracing::warn!("{notice}");
    }
    #[cfg(not(feature = "hep"))]
    let _ = cli;
    #[cfg(feature = "vcon")]
    if matches!(mode, RunMode::Batch) {
        for rule in vcon_rules {
            if let Some(target) = rule.live_rtp.as_ref()
                && let Some(notice) =
                    crate::output::live_rtp::file_notice(&rule.name, target, paths)
            {
                tracing::warn!("{notice}");
            }
        }
    }
    #[cfg(not(feature = "vcon"))]
    let _ = (vcon_rules, mode, paths);
}

/// Settle the capture's BPF filter: generate one for a live source that has
/// none, or say what the operator's own expression cannot see.
///
/// # Errors
///
/// An unusable `--capture-tunnels` value, from [`resolve_tunnel_ports`].
fn apply_capture_filter(
    cli: &Cli,
    config: &Config,
    source: Option<&CaptureSource>,
    portrange: (u16, u16),
    capture_config: &mut CaptureConfig,
) -> Result<(), PlanError> {
    // Auto-generate a BPF filter from the portrange for live captures when
    // no explicit filter was set. Critical for performance: without a BPF
    // filter, capturing on 'any' processes ALL traffic. `None` source means
    // auto-detect — which always yields a live device.
    // A composite counts as live: the BPF filter is a LIVE-MEMBER concern (the
    // HEP reader never reads `CaptureConfig::bpf_filter`), so answering `false`
    // here would open the NIC with no filter and hand every frame on the link
    // to the parser.
    let is_live = source.is_none_or(CaptureSource::has_live_member);

    // Whether this run analyzes media, which decides what the generated
    // filter admits. The same precedence every other reader of `no_rtp` uses.
    let media = !(cli.no_rtp(config));

    let context = [
        config_filter_file_notice(cli, config, is_live),
        // The fact no mechanism can fix (F4): a composite's two members
        // timestamp their packets from two clocks. Said once at startup rather
        // than beside each suspect figure, because the affected figures are
        // exactly the ones sipnab cannot tell are affected.
        two_clocks_warning(source),
        // Two sources with a signaling-only filter is a run that measures no
        // media and doubles every dialog; with media on, the generated filter
        // is media-only and neither happens. Emitted before the filter is
        // built so the operator reads it beside the "Auto-generated BPF
        // filter:" line it explains.
        composite_filter_warning(source, capture_config.bpf_filter.is_some(), media),
        // The OpenSIPS mapping deployment with the SIP on the wire: said here,
        // because otherwise its mappings stay pending with nothing to say why.
        th_mapping_filter_notice(
            source,
            capture_config.bpf_filter.is_some(),
            media,
            !cli.hep_allow(config).is_empty(),
        ),
    ];
    for msg in context.into_iter().flatten() {
        tracing::warn!("{msg}");
    }
    //
    // The filter is encapsulation-aware because the previous one was not, and
    // that is the worst shape a capture bug can take: `portrange 5060-5061`
    // matches 0 of the 32 PPPoE-encapsulated SIP frames in
    // `tests/pcap-samples/DTMFsipinfo.pcap`. The frames were discarded by the
    // KERNEL, so no userspace counter, metric or report could see them — the
    // operator got "No SIP traffic found" on a link carrying calls. See
    // `auto_bpf_filter` for why this cannot be written with libpcap's `vlan` /
    // `mpls` / `pppoes` qualifiers.
    let tunnel_ports = resolve_tunnel_ports(cli)?;
    if !is_live {
        return Ok(());
    }
    match capture_config.bpf_filter {
        None => {
            let composite = matches!(source, Some(CaptureSource::Composite(_)));
            install_generated_filter(
                capture_config,
                generated_capture_filter(portrange, &tunnel_ports, composite, media),
                &tunnel_ports,
            );
        }
        // Their expression, unmodified — but say what it cannot see.
        Some(ref filter) => warn_explicit_filter_limits(
            filter,
            source,
            &tunnel_ports,
            !cli.capture_args.no_reassembly,
        ),
    }
    Ok(())
}

/// Install the filter sipnab generated, saying what it is and which tunnel
/// ports it leaves out.
fn install_generated_filter(
    capture_config: &mut CaptureConfig,
    filter: String,
    tunnel_ports: &[u16],
) {
    tracing::info!("Auto-generated BPF filter: {filter}");
    if let Some(msg) = tunnel_omission_notice(tunnel_ports) {
        tracing::warn!("{msg}");
    }
    capture_config.bpf_filter = Some(filter);
    // The one place the default is generated, so this is where its
    // provenance is recorded (the TUI summarizes the default from it).
    capture_config.bpf_filter_generated = true;
}

/// The BPF filter sipnab generates for a live source with none of its own.
///
/// A composite's HEP listener already delivers the signaling, so its
/// interface takes only the media the mirror cannot carry. Taking the
/// signaling off the wire too would deliver every message twice.
fn generated_capture_filter(
    (lo, hi): (u16, u16),
    tunnel_ports: &[u16],
    composite: bool,
    media: bool,
) -> String {
    if composite && media {
        MEDIA_FILTER_ARM.to_string()
    } else {
        auto_capture_filter(lo, hi, tunnel_ports, media)
    }
}

/// Say what the operator's own BPF expression cannot see: encapsulated
/// traffic on the devices it applies to, later IP fragments when the run
/// reassembles them, and the tunnel ports `--capture-tunnels` would have
/// added.
fn warn_explicit_filter_limits(
    filter: &str,
    source: Option<&CaptureSource>,
    tunnel_ports: &[u16],
    reassembly: bool,
) {
    let devices = live_device_names(source);
    let devices: Vec<&str> = devices.iter().map(String::as_str).collect();
    if let Some(msg) = explicit_filter_notice(filter, &devices, reassembly) {
        tracing::warn!("{msg}");
    }
    if let Some(msg) = tunnel_ports_ignored_notice(tunnel_ports) {
        tracing::warn!("{msg}");
    }
}

/// The notice for `--capture-tunnels` given beside an explicit filter, which
/// sipnab does not edit; `None` when no tunnel ports were asked for.
fn tunnel_ports_ignored_notice(tunnel_ports: &[u16]) -> Option<String> {
    (!tunnel_ports.is_empty()).then(|| {
        format!(
            "--capture-tunnels is ignored: this run uses the BPF filter you \
             supplied, and sipnab does not edit it. Add the tunnel ports to \
             your own expression (e.g. `or udp port \
             {TUNNEL_PORTS_DEFAULT_LIST}`, one `udp port N` term each)."
        )
    })
}

/// The SIP matcher from the CLI filter flags, with config fallbacks.
///
/// # Errors
///
/// A `PlanError` (exit code 2) for a pattern that does not compile.
pub(crate) fn build_matcher(cli: &Cli, config: &Config) -> Result<SipMatcher, PlanError> {
    let m = &cli.matching_args;
    // The matcher is one setting composed from several patterns: a refusal
    // is the command line's when it gave any of them.
    let origin = crate::settings::Origin::of(
        m.from.is_some()
            || m.to.is_some()
            || m.match_expr.is_some()
            || m.contact.is_some()
            || m.ua.is_some(),
    );
    SipMatcher::new_with_overrides(
        cli,
        m.match_expr.as_deref(),
        cli.filter_from(config),
        cli.filter_to(config),
    )
    .map_err(|e| PlanError::refused(origin, format!("Invalid filter pattern: {e}")))
}

/// Output options.
fn build_output_options(cli: &Cli, config: &Config) -> OutputOptions {
    OutputOptions {
        color: match cli.color_mode(config).as_str() {
            "always" => ColorMode::Always,
            "never" => ColorMode::Never,
            _ => ColorMode::Auto,
        },
        delta_time: cli.delta_time(config),
        payload_limit: cli
            .output_args
            .payload_limit
            .or(config.display.payload_limit),
        show_empty: cli.output_args.show_empty,
        show_proto_number: cli.output_args.proto_number,
    }
}

/// Parsed --metrics bind address, validated here so a bad address fails at
/// plan time rather than after a capture is running.
///
/// The comment this replaces claimed "batch starts its own metrics server".
/// It did not — `start_metrics_server` had one call site, in tui_mode.rs —
/// and the claim is why the gap survived: a reader checking whether headless
/// was covered found a note saying it was. `servers::start_servers` now
/// starts it for both modes, so the `feature = "tui"` coupling is gone too.
///
/// # Errors
///
/// A `PlanError` (exit code 2) for an address that does not parse.
#[cfg(feature = "metrics")]
fn parse_metrics_bind(cli: &Cli) -> Result<Option<std::net::SocketAddr>, PlanError> {
    cli.listener_args
        .metrics
        .as_deref()
        .map(|addr_str| {
            crate::output::prometheus_server::parse_metrics_addr(addr_str)
                .map_err(|e| PlanError::arg(format!("Invalid --metrics address: {e}")))
        })
        .transpose()
}

/// No metrics server in this build, so there is no address to parse.
#[cfg(not(feature = "metrics"))]
fn parse_metrics_bind(_cli: &Cli) -> Result<Option<std::net::SocketAddr>, PlanError> {
    Ok(None)
}

/// The flags a `--cores N` run was given that its parallel reader does not
/// carry out.
///
/// The parallel reader rebuilds dialogs and streams per shard and prints the
/// whole-capture views. It writes no per-message stream or capture file,
/// decodes no DTMF, runs no exec hook, serves no REST or MCP, forwards no HEP,
/// decrypts nothing, does not replay, and does not confine itself. Each flag
/// below asks for one of those, and each used to be skipped without a word.
///
/// Empty unless `--cores` above 1 takes the parallel reader: `-I` without
/// `--multi-device`.
fn cores_unsupported_flags(cli: &Cli, config: &Config) -> Vec<&'static str> {
    if !(cli.limits_args.cores > 1 && cli.has_input() && !cli.capture_args.multi_device) {
        return Vec::new();
    }
    let out = &cli.output_args;
    let matching = &cli.matching_args;
    let tls = &cli.tls_args;
    let security = &cli.security_args;
    // `--json` picks the per-message stream's form, which the parallel reader
    // does not write, and also the form of a query flag's answer, which it
    // prints. Beside an active query it is carried out.
    let query_answer = cli.one_shots().iter().any(|s| s.active && s.owns_stdout);
    [
        ((out.json || out.json_pretty) && !query_answer, "--json"),
        (out.text_dump, "--text-dump"),
        (out.fail2ban, "--fail2ban"),
        (cli.capture_args.output.is_some(), "-O/--output"),
        (cli.capture_args.save_calls.is_some(), "--save-calls"),
        (out.hexdump, "--hexdump"),
        (out.group_by.is_some(), "--group-by"),
        (out.wireshark, "--wireshark"),
        (out.tshark_filter.is_some(), "--tshark-filter"),
        (matching.match_expr.is_some(), "--match"),
        (matching.from.is_some(), "--from"),
        (matching.to.is_some(), "--to"),
        (matching.contact.is_some(), "--contact"),
        (matching.ua.is_some(), "--ua"),
        (cli.dialog_args.tag.is_some(), "--tag"),
        (cli.mode_args.telephone_event, "--telephone-event"),
        (cli.exec_args.on_dialog_exec.is_some(), "--on-dialog-exec"),
        (cli.exec_args.on_quality_exec.is_some(), "--on-quality-exec"),
        (security.recommend_block.is_some(), "--recommend-block"),
        (security.evidence_out.is_some(), "--evidence-out"),
        (security.syslog, "--syslog"),
        (!security.allow_action.is_empty(), "--allow-action"),
        (cli.rtp_args.relay_compare.is_some(), "--relay-compare"),
        (cli.hep_args.hep_send.is_some(), "--hep-send"),
        (cli.listener_args.api.is_some(), "--api"),
        (cli.mcp_args.mcp, "--mcp"),
        (tls.srtp_keys.is_some(), "--srtp-keys"),
        (tls.dtls_keylog.is_some(), "--dtls-keylog"),
        (
            tls.keylog.is_some() || tls.keylog_fd.is_some() || tls.keylog_watch,
            "--keylog",
        ),
        (tls.tls_key.is_some(), "--tls-key"),
        (cli.capture_args.replay, "--replay"),
        (
            sandbox_mode(cli) != crate::sandbox::SandboxMode::Off,
            "--sandbox",
        ),
        (
            seccomp_mode(cli) != crate::seccomp::SeccompMode::Off,
            "--seccomp",
        ),
        (effective_chroot(cli, config).is_some(), "--chroot"),
    ]
    .into_iter()
    .filter_map(|(asked, flag)| asked.then_some(flag))
    .collect()
}

/// Descriptors a run keeps free beside the input files it opens up front:
/// the standard streams, the log, the workers' channels and the outputs.
const SET_FD_RESERVE: usize = 64;

/// What a run that opens every input file before it confines itself must do
/// about its open-file limit.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SetFdBudget {
    /// The set fits under the soft limit as it stands.
    Fits,
    /// The set fits once the soft limit is raised to this, which is at most
    /// the hard limit: a process may raise its soft limit that far without
    /// privilege.
    RaiseSoftTo(u64),
    /// The set does not fit under the hard limit. The refusal says why.
    Refuse(String),
}

/// What a run that opens `files` inputs up front, beside the
/// [`SET_FD_RESERVE`] descriptors it keeps for itself, must do under the soft
/// and hard open-file limits `soft` and `hard`. Pure.
fn set_fd_budget(files: usize, soft: u64, hard: u64) -> SetFdBudget {
    let needed = u64::try_from(files.saturating_add(SET_FD_RESERVE)).unwrap_or(u64::MAX);
    if needed <= soft {
        SetFdBudget::Fits
    } else if needed <= hard {
        SetFdBudget::RaiseSoftTo(needed)
    } else {
        SetFdBudget::Refuse(format!(
            "sipnab opens all {files} input file(s) before it drops root privileges or \
             chroots, beside {SET_FD_RESERVE} descriptors of its own, and this process may \
             hold at most {hard} open files. Raise the limit (ulimit -n), read fewer files \
             per run, or run as an ordinary user, which opens each file when it is read."
        ))
    }
}

/// Whether a run opens every file of its `-I` set before its source is
/// reported open ([`CaptureConfig::open_set_up_front`]): when it will drop
/// privileges (`will_drop`) or chroot (`chroots`) after that. Pure.
fn opens_set_up_front(will_drop: bool, chroots: bool) -> bool {
    will_drop || chroots
}

/// Whether a run reads the pcapng metadata of its input files before it
/// confines itself: when it opened its set up front because it will drop
/// privileges or chroot (`opened_up_front`), and it is a batch run in a build
/// that decrypts TLS, the one reader of the secrets embedded there. Pure.
fn reads_input_metadata_before_confinement(opened_up_front: bool, mode: &RunMode) -> bool {
    opened_up_front && matches!(mode, RunMode::Batch) && cfg!(feature = "tls")
}

/// The soft and hard limits on open files for this process, or no limit
/// when they cannot be read.
pub(crate) fn open_file_limits() -> (u64, u64) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only the struct it is given and has no other
    // effect; the struct is a valid, initialized local. On libc: rustix takes
    // the call as one that cannot fail, and when a filter on system calls
    // refuses it, rustix panics or answers with memory nobody filled in.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        (limit.rlim_cur, limit.rlim_max)
    } else {
        (u64::MAX, u64::MAX)
    }
}

/// Raise this process's soft limit on open files to `soft`, keeping the
/// hard limit `hard`.
///
/// # Errors
///
/// The kernel refused the new limit.
fn raise_open_file_soft_limit(soft: u64, hard: u64) -> std::io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    let given = |limit| (limit != u64::MAX).then_some(limit);
    let limits = Rlimit {
        current: given(soft),
        maximum: given(hard),
    };
    Ok(setrlimit(Resource::Nofile, limits)?)
}

/// Make room under this process's open-file limit for a set of `files`
/// inputs opened up front, raising the soft limit when the hard one allows.
/// One rule for the single-core reader and for `--cores`, which open their
/// sets up front for the same reason.
///
/// # Errors
///
/// Exit 2 when the set does not fit under the hard limit, exit 1 when the
/// soft limit could not be raised.
pub(crate) fn fit_set_under_open_file_limit(files: usize) -> Result<(), PlanError> {
    let (soft, hard) = open_file_limits();
    match set_fd_budget(files, soft, hard) {
        SetFdBudget::Fits => Ok(()),
        SetFdBudget::RaiseSoftTo(raised) => {
            raise_open_file_soft_limit(raised, hard).map_err(|e| {
                PlanError::new(
                    1,
                    format!(
                        "Failed to raise the open-file limit from {soft} to {raised} for \
                         {files} input file(s): {e}"
                    ),
                )
            })?;
            tracing::info!(
                "Raised the open-file limit from {soft} to {raised}: the {files} input \
                 file(s) are opened before the run confines itself"
            );
            Ok(())
        }
        SetFdBudget::Refuse(refusal) => Err(PlanError::arg(refusal)),
    }
}

/// Drop root privileges, then judge a `--cores` run's `-I` set and open it
/// for the readers, in that order.
///
/// `plan` opened every named file as root when the run will drop. This
/// drops to `--user` (or `nobody`), judges the set as that user through
/// those descriptors ([`judge_cores_inputs`]), and opens each capture for
/// the parallel readers from the descriptor it was judged with: no byte of
/// an input is read as root. A run that will not
/// drop (not root, or `--no-priv-drop`) judges the set and returns no
/// opened set: its readers open each file by path, as before.
///
/// # Returns
///
/// The judged set's paths in read order, and the opened set when the run
/// dropped.
///
/// # Errors
///
/// The drop failed (exit 1), an output is not writable by the user the run
/// dropped to, or the set does not judge ([`judge_cores_inputs`]).
pub fn prepare_cores_inputs(
    cli: &Cli,
    config: &Config,
    named: NamedSet,
    may_map: bool,
    vcon_rules: &[crate::app::batch::VconRule],
) -> Result<
    (
        Vec<std::path::PathBuf>,
        Option<crate::parallel::PreOpenedSet>,
    ),
    PlanError,
> {
    let Some(target) =
        privilege::resolve_drop_target(effective_user(cli, config), cli.no_priv_drop(config))
            .map_err(|e| PlanError::new(1, format!("Failed to drop privileges: {e}")))?
    else {
        let (paths, _) = judge_cores_inputs(cli, config, named, vcon_rules)?;
        return Ok((paths, None));
    };
    privilege::drop_to(&target)
        .map_err(|e| PlanError::new(1, format!("Failed to drop privileges: {e}")))?;
    unwritable_output_refusal(cli)?;
    let (paths, files) = judge_cores_inputs(cli, config, named, vcon_rules)?;
    let set = match files {
        Some(files) => crate::parallel::pre_open_opened(&paths, files, may_map),
        // A run that drops opened its set when it planned; a set that was
        // not is opened here, as the user the run dropped to.
        None => crate::parallel::pre_open_set(&paths, may_map),
    };
    Ok((paths, Some(set)))
}

/// Hand the directories this run extracted archive members into to what
/// comes after its confinement: to the user it drops to (`target`), or
/// removed now when it `chroots`. See
/// [`crate::capture::archive::ExtractionHandover`].
///
/// A failure is reported and the run goes on: every member is open already,
/// so only the removal at exit is lost, and a later run's sweep removes what
/// is left.
///
/// # Side effects
///
/// Changes the owner of, or removes, every extraction directory the run
/// holds, and logs a warning when that fails.
fn hand_over_extractions(chroots: bool, target: Option<&privilege::DropTarget>) {
    let handover =
        crate::capture::archive::extraction_handover(chroots, target.map(|t| (t.uid(), t.gid())));
    if let Err(e) = crate::capture::archive::hand_over_run_extractions(handover) {
        tracing::warn!(
            "Could not hand the extracted archive members over before confining the run \
             ({e}); they stay on disk until a later run removes them"
        );
    }
}

/// Refuse `--cores N` beside an output the parallel reader cannot produce.
///
/// The multi-core offline file path outranks the TUI/batch choice; MCP forces
/// batch (it owns stdio, the TUI must not start).
///
/// `--call-report` also lands in batch, but it does so because
/// `Cli::normalize` has already set `no_tui` — the implication is applied
/// once at the parse boundary rather than re-derived here. Deriving it
/// here instead would fix only this decision and leave the three output
/// gates in `app::batch` still reading `no_tui` as a proxy for "batch".
/// `--cores N` shards by host pair and rebuilds dialogs per shard. It has no
/// per-message stream to write, no writer for `-O`, and no replay clock — so
/// asking for any of those alongside it used to produce NOTHING, exit 0,
/// beside a summary that cheerfully reported the messages it had found.
/// Measured on one capture: `--json` 13,460 lines at `--cores 1` and 0 at
/// `--cores 4`; `--text-dump` 194,321 and 0; `-O` a 100 MB file and no file
/// at all. An empty output that exits 0 reads as "there was nothing to
/// report", which is the one conclusion the run had disproved.
///
/// Refusing is not the whole answer — these could be implemented, and #82
/// records what that would take. It is the honest answer until then, because
/// the alternative is a silent wrong result.
///
/// # Side effects
///
/// Exits the process with code 2 when refused.
fn refuse_cores_without_their_outputs(cli: &Cli, config: &Config) {
    let unsupported = cores_unsupported_flags(cli, config);
    if !unsupported.is_empty() {
        stderr_line!(
            "--cores {} does not do what {} asks for: the parallel reader \
             rebuilds dialogs per shard and prints only whole-capture views, \
             so it would skip them and still exit 0. Drop --cores for these, \
             or keep --cores and ask for a whole-capture view instead \
             (--json-dialogs, --report, --analyze, --call-report).",
            cli.limits_args.cores,
            unsupported.join(", ")
        );
        crate::capture::archive::release_run_and_exit(2);
    }
}

/// Whether a `--cores N` run asks for a whole-capture view, or is not a
/// `--cores N` file run at all.
///
/// The parallel reader prints no per-message lines, so a run naming none of
/// the views below read the whole capture, wrote nothing to stdout and exited
/// 0, which reads as "nothing to report". `has_export_rules` is whether the
/// config holds a `[[vcon.rule]]`, which writes containers on its own.
///
/// The list is every producer `batch::generate_reports` and the lint stage
/// run after a `--cores` read; a new one adds its flag here.
fn cores_asks_for_a_view(cli: &Cli, has_export_rules: bool) -> bool {
    if !(cli.limits_args.cores > 1 && cli.has_input() && !cli.capture_args.multi_device) {
        return true;
    }
    let out = &cli.output_args;
    out.report
        || out.json_dialogs
        || out.stun
        || out.json_stun
        || out.analyze
        || out.json_analyze
        || out.yang_analyze
        || out.call_report.is_some()
        || out.export_vcon.is_some()
        || out.export_vcon_when.is_some()
        || out.lint
        || has_export_rules
        || cli.one_shots().iter().any(|s| s.active)
}

/// Refuse a `--cores N` run that asks for no whole-capture view: see
/// `cores_asks_for_a_view`.
///
/// # Side effects
///
/// Exits the process with code 2 when refused.
pub fn refuse_cores_without_a_view(cli: &Cli, has_export_rules: bool) {
    if !cores_asks_for_a_view(cli, has_export_rules) {
        stderr_line!(
            "--cores {} asks for no view: the parallel reader prints no per-message \
             lines, so this run would read the capture, print nothing and still exit 0. \
             Ask for a whole-capture view (--report, --json-dialogs, --analyze, \
             --call-report), or drop --cores for per-message output.",
            cli.limits_args.cores
        );
        crate::capture::archive::release_run_and_exit(2);
    }
}

/// Warn about a run that is correct but less than was asked for.
fn warn_degraded_run_shape(cli: &Cli, config: &Config) {
    for msg in degraded_run_warnings(cli, config) {
        tracing::warn!("{msg}");
    }
}

/// The warnings for a run that is correct but less than was asked for, in
/// the order they are logged.
fn degraded_run_warnings(cli: &Cli, config: &Config) -> Vec<String> {
    // The one path `--metrics` still does not reach, said out loud rather than
    // left to be discovered by an empty Grafana panel.
    #[cfg(feature = "metrics")]
    let metrics_ignored = metrics_ignored_on_cores_warning(cli);
    #[cfg(not(feature = "metrics"))]
    let metrics_ignored = None;

    [
        // The complement of the `--cores` refusal: `--cores N` on a source the
        // parallel reader cannot take. Not fatal — the run is correct, just
        // single-threaded — but never silent again. See `cores_ignored_warning`.
        cores_ignored_warning(cli),
        metrics_ignored,
        // A truncating --snaplen feeding -O writes a short pcap that reads as
        // whole: the one place capture truncation leaves the tool and cannot be
        // inferred downstream. Warned, not refused — the analysis is complete.
        snaplen_truncation_warning(cli, config),
        // Unlike -O, a truncating --snaplen here reaches sipnab's own analysis:
        // --retain-audio buffers RTP payload for export_audio to decode, and a
        // snaplen tuned for signaling truncates that payload before retention
        // ever sees it.
        snaplen_audio_retention_warning(cli, config),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Every refusal that depends on the run's mode, which `plan` knows only
/// once it has chosen it, and the notice a TUI run with a `[[vcon.rule]]`
/// gives.
fn refuse_by_mode(cli: &Cli, config: &Config, mode: &RunMode) -> Result<(), PlanError> {
    refuse_unread_detection(cli, config, mode)?;
    // On stderr whatever the log level: a TUI run logs only errors, and this
    // line has to be on the terminal before the TUI takes it, and after.
    if let Some(notice) = tui_export_notice(cli, config, mode) {
        stderr_line!("{notice}");
    }
    Ok(())
}

/// The notice a run that starts the TUI gives for the export rules its
/// config file defines, or `None`.
///
/// The TUI loop runs no vCon exporter: no live sweep, no end-of-input
/// export, no enrichment and no `live_rtp` fork, and the reports the
/// exporter prints would land on the terminal the TUI owns. The export
/// flags have always sent a run headless for that reason
/// (`Cli::normalize`); a `[[vcon.rule]]` comes from the config file, which
/// is read after that decision, so the TUI started and the rule wrote
/// nothing and said nothing.
///
/// Said, and the run goes on: the plan logs it, the session opens with it on
/// the status line, and status line 1 marks it for the whole session. Not
/// refused, because the usual way to meet it is an interactive look at a
/// server whose `/etc/sipnab/sipnab.toml` holds the service's rules, and
/// `--no-config` would also drop the filters, thresholds and secrets that
/// look needs.
///
/// Decided by [`Cli::exports_vcon`], the one rule for "this run writes vCon
/// containers". In a TUI run only a config-file writer can make it true,
/// because an export flag already chose the headless mode.
#[must_use]
pub fn tui_export_notice(cli: &Cli, config: &Config, mode: &RunMode) -> Option<String> {
    if !mode.is_tui() || !cli.exports_vcon(config) {
        return None;
    }
    let names: Vec<String> = config
        .vcon
        .rule
        .iter()
        .map(|r| format!("'{}'", r.name))
        .collect();
    Some(format!(
        "[[vcon.rule]] {} writes no vCon container in this run: the terminal UI does not \
         run the exporter. Add -N (--no-tui) to write the rule's containers; the TUI goes on \
         without them",
        names.join(", ")
    ))
}

/// Refuse a security detection nothing in this mode will read.
///
/// # Errors
///
/// A `PlanError` (exit code 2) naming the unarmed detection or the unread
/// scanner pattern.
fn refuse_unread_detection(cli: &Cli, config: &Config, mode: &RunMode) -> Result<(), PlanError> {
    // Whether a detector will exist at all is a property of the MODE, so it
    // cannot be answered with the warnings above, which run before the mode is
    // decided. Kept beside the refusal further up for the same reason that one
    // is here: an operator who believes their scanner defense is armed has to
    // be told before the capture starts, not left to read an empty finding
    // list as quiet.
    // REFUSED, not warned. A warning was the first shape of this, and it is the
    // wrong one for a SECURITY feature: it scrolls off a busy terminal, and the
    // consequence of missing it is an operator who believes they are protected
    // and is not. Every other outcome here is recoverable by reading the output
    // again; this one is not, because the output is empty either way.
    //
    // It also makes the flags agree with each other. `--fail2ban` and the other
    // OUTPUT flags already require `-N` (`src/cli.rs`), so a run that asked for
    // fail2ban output without it never started. The DETECTION flags accepted
    // the same mistake silently, which is the sharper end of the same rule.
    if let Some(msg) = security_detection_unarmed_refusal(cli, config, mode) {
        return Err(PlanError {
            exit_code: 2,
            message: msg,
        });
    }

    // The same rule one flag further in: a scanner PATTERN whose detector
    // nothing builds. Refused here rather than in `Cli::validate` because the
    // config file can arm the detector and `validate` does not read it.
    if let Some(msg) = scanner_pattern_unread_refusal(cli, config) {
        return Err(PlanError {
            exit_code: 2,
            message: msg,
        });
    }

    // `-K` answers a named source and detect-only answers nothing; see
    // `kill_target_detect_only_refusal` for why neither may win silently.
    if let Some(msg) = kill_target_detect_only_refusal(cli, config) {
        return Err(PlanError {
            exit_code: 2,
            message: msg,
        });
    }
    Ok(())
}

/// The refusal for a run with more capture sources than the capture-source
/// table holds, or `None` when they fit.
///
/// Every capture source the run can have must fit the capture-source
/// table, or packets from the ones that do not lose their pointer back to
/// where they came from: each input file, and with --hep-listen every HEP
/// sender the roster can track. Traced processes (uprobe) have no fixed
/// count and are not part of the check.
///
/// # Arguments
///
/// * `max_capture_sources` — the table's size.
/// * `inputs` — input files, or 1 for a `-d` device.
/// * `hep_senders` — HEP senders the roster can track; 0 without `-L`.
fn capture_source_capacity_refusal(
    max_capture_sources: usize,
    inputs: usize,
    hep_senders: usize,
) -> Option<String> {
    let needed = inputs + hep_senders;
    if max_capture_sources >= needed {
        return None;
    }
    Some(format!(
        "max_capture_sources is {max_capture_sources}, but this run can have {needed} \
         capture sources ({inputs} input(s){}); raise --max-capture-sources / [limits] \
         max_capture_sources to at least {needed}{}",
        if hep_senders > 0 {
            format!(" and up to {hep_senders} HEP senders, max_tracked_peers")
        } else {
            String::new()
        },
        if hep_senders > 0 {
            ", or lower max_tracked_peers"
        } else {
            ""
        },
    ))
}

/// The running capture: its thread handle and the packet channel receiver.
pub struct Launched {
    /// Capture-thread handle (joined by the consuming mode at EOF).
    pub handle: capture::CaptureHandle,
    /// Receiving side of the packet channel.
    pub rx: capture::channel::PacketRx,
    /// Every capture file the run reads, judged and in read order.
    ///
    /// `source` is MOVED into the capture thread, so anything downstream that
    /// needs the whole set has to receive it separately — and several things
    /// do. Features that reached for `cli.primary_input()` got the first `-I`
    /// ARGUMENT, which after chronological reordering is often not even the
    /// first file read, and for `-I /pcaps` is a directory. Empty for live and
    /// HEP sources, which read no files (#48).
    pub input_files: Vec<std::path::PathBuf>,
    /// The same files, to be read once more when whole calls are saved.
    /// `None` for a live or HEP source.
    pub second_read: Option<capture::file::SecondRead>,
    /// The scanner-kill worker process, started in the privileged window when
    /// this run answers scanners (a live source, batch mode, and
    /// `--kill-scanner`, `[security] kill_scanner` or `-K`). It holds every
    /// kill-path send descriptor; this process holds none. `None` when the
    /// defense is off for this run, or could not be started (already logged).
    pub kill_worker: Option<crate::process_isolation::ScannerKillHandle>,
    /// Streaming keylog source — a FIFO named by `--keylog`, or the descriptor
    /// given to `--keylog-fd` — opened in the privileged window, before a
    /// `--chroot` or a privilege drop could put it out of reach.
    ///
    /// `None` for a regular-file `--keylog`, which `TlsDecryptor` opens itself
    /// so its eager first parse and its later polling agree on one offset.
    #[cfg(feature = "tls")]
    pub keylog_source: Option<crate::capture::keylog_source::KeylogSource>,
    /// Everything `--rtpengine-control` produced (RE4): what the relay said at
    /// startup, and the reconciler to keep asking with.
    ///
    /// Carried rather than re-derived because the two live modes build their
    /// own stream stores in two different files, and a snapshot that reached
    /// one of them and not the other would attribute a call in the TUI and
    /// leave it an orphan headless. The reconciler cannot be rebuilt at all
    /// without losing the bounds it accumulated -- see [`ReadyReconciler`].
    pub relay: RelayControl,
    /// Runtime BPF-filter reconfigure for a single/fanout live capture: the
    /// shared control the TUI stamps a new filter on, and the channel the
    /// capture loops report install outcomes on. `None` for file/uprobe/HEP and
    /// `--multi-device` sources, where a runtime re-apply is not wired.
    pub reconfigure_control: Option<std::sync::Arc<crate::capture::reconfigure::FilterControl>>,
    /// Outcomes of runtime filter installs, drained by the TUI. Paired with
    /// `reconfigure_control` (both `Some` or both `None`).
    pub reconfigure_outcomes:
        Option<crossbeam_channel::Receiver<crate::capture::reconfigure::FilterApplyOutcome>>,
}

/// Open the keylog source, if this run has one, while still privileged.
///
/// A FIFO or `--keylog-fd` becomes a live stream. An ordinary `--keylog` file
/// is opened too, and read from its start by the decryptor: a proxy's keylog is
/// usually readable by the proxy's user alone, and a file left for the
/// decryptor to open after the privilege drop could not be read at all (found
/// reproducing issue #301).
///
/// Returns `None` when no keylog was requested. A stream that fails to open is
/// reported and downgraded to `None` rather than killed: the run can still
/// capture. An ordinary file that fails to open returns `None` quietly, and the
/// decryptor's own attempt reports the failure with its cause, so the operator
/// reads one error rather than two.
#[cfg(feature = "tls")]
fn open_privileged_keylog_source(cli: &Cli) -> Option<crate::capture::keylog_source::KeylogSource> {
    if let Some(fd) = cli.tls_args.keylog_fd {
        return adopt_keylog_fd(fd);
    }
    let path = std::path::Path::new(cli.tls_args.keylog.as_deref()?);
    if crate::capture::keylog_source::KeylogSource::is_fifo(path) {
        open_keylog_fifo(path)
    } else {
        open_keylog_file(path)
    }
}

/// Adopt `--keylog-fd` as a live keylog stream; reported and `None` when the
/// descriptor is not readable.
#[cfg(feature = "tls")]
fn adopt_keylog_fd(fd: i32) -> Option<crate::capture::keylog_source::KeylogSource> {
    match crate::capture::keylog_source::KeylogSource::from_fd(fd) {
        Ok(s) => {
            tracing::info!("TLS decryption: reading keylog lines from inherited fd {fd}");
            Some(s)
        }
        Err(e) => {
            tracing::error!("--keylog-fd {fd} is not a readable descriptor: {e}");
            None
        }
    }
}

/// Open an ordinary `--keylog` file now, for the decryptor to read from its
/// start; `None`, quietly, when it cannot be opened (the decryptor's own
/// attempt reports that).
#[cfg(feature = "tls")]
fn open_keylog_file(path: &std::path::Path) -> Option<crate::capture::keylog_source::KeylogSource> {
    match crate::capture::keylog_source::KeylogSource::open_file_now(path) {
        Ok(s) => {
            tracing::debug!(
                "TLS decryption: opened keylog {} while privileged",
                path.display()
            );
            Some(s)
        }
        Err(e) => {
            tracing::debug!("{e:#}; the decryptor will report it");
            None
        }
    }
}

/// Open a FIFO `--keylog` as a live stream; reported and `None` when it
/// cannot be opened.
#[cfg(feature = "tls")]
fn open_keylog_fifo(path: &std::path::Path) -> Option<crate::capture::keylog_source::KeylogSource> {
    match crate::capture::keylog_source::KeylogSource::open_auto(path) {
        Ok(s) => {
            tracing::info!(
                "TLS decryption: {} is a FIFO, reading it as a live stream",
                path.display()
            );
            Some(s)
        }
        Err(e) => {
            tracing::error!("Cannot open keylog FIFO {}: {e}", path.display());
            None
        }
    }
}

/// A live reconciler, past its startup snapshot, ready to serve RE4's second
/// trigger.
///
/// Carried rather than rebuilt because rebuilding would lose everything that
/// bounds it: which sockets have already been asked about, which calls have
/// already been read, and how much of the transaction ceiling is left. A
/// second reconciler would start with a full budget and re-ask every question
/// the first one had already answered.
pub struct ReadyReconciler {
    /// One reconciler per listed engine, each holding its port index and its
    /// remaining budget.
    pub reconciler: crate::relay::reconcile::Reconcilers<ControlClient>,
    /// The run's permission to transmit, without which neither question is
    /// callable.
    pub permit: TransmitPermit,
}

/// What `--relay-stats` should do, decided from the flag and the run's context.
///
/// Pure, so the decision is tested without a relay or a socket: the fetch that
/// follows a `Fetch` is the only part that transmits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayStatsAction {
    /// Not asked for.
    Skip,
    /// Asked, but no relay was named to ask -- `--rtpengine-control` absent.
    /// Maps to ST-S4's `not_configured`.
    NotConfigured,
    /// Asked, a relay named, but this run may not transmit (a file-backed run).
    /// Maps to ST-S4's `not_permitted`.
    NotPermitted,
    /// Fetch statistics from the relay at this address.
    Fetch(String),
}

/// Decide what `--relay-stats` does from whether it was asked, whether a relay
/// was named, and whether this run may transmit.
///
/// The order is deliberate: no relay is reported before no permit, because an
/// operator who named no relay has a different fix (name one) than one whose
/// run cannot transmit (capture live).
#[must_use]
pub fn relay_stats_action(
    asked: bool,
    relay_addr: Option<&str>,
    may_transmit: bool,
) -> RelayStatsAction {
    if !asked {
        return RelayStatsAction::Skip;
    }
    match relay_addr {
        None => RelayStatsAction::NotConfigured,
        Some(_) if !may_transmit => RelayStatsAction::NotPermitted,
        Some(addr) => RelayStatsAction::Fetch(addr.to_owned()),
    }
}

/// What `--relay-stats-interval` should do, decided from the interval and the
/// run's context (ST4 / C5).
///
/// The poll transmits on a timer, so the same gate the one-shot forms use
/// applies -- a relay must be named and the run must hold a transmit permit --
/// plus the interval itself, which a one-shot ask has no equivalent of. Pure, so
/// the "nothing polls by default", "no relay is refused", and "a file-backed run
/// may not poll" decisions are tested without a relay, a socket, or a thread.
/// The thread that follows a `Poll` is the only part that transmits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayPollPlan {
    /// No interval was given -- nothing polls by default.
    Idle,
    /// An interval, but no relay named to poll -- `--rtpengine-control` absent.
    /// Maps to ST-S4's `not_configured`, exactly as the one-shot ask does.
    NotConfigured,
    /// An interval and a relay named, but this run may not transmit (it reads a
    /// file). Maps to ST-S4's `not_permitted`.
    NotPermitted,
    /// Poll the relay at this address every `secs` seconds.
    Poll {
        /// The interval in seconds, as the operator configured it.
        secs: u64,
        /// The relay address the operator named, carried verbatim.
        addr: String,
    },
}

/// Decide what `--relay-stats-interval` does from the interval, whether a relay
/// was named, and whether this run may transmit.
///
/// Nothing polls unless an interval was given: absent an interval this is
/// `Idle`, and no packet leaves. When an interval IS given the gating rule is
/// exactly the one-shot ask's -- [`relay_stats_action`] with `asked = true` --
/// so the two never drift: a poll with no relay is `NotConfigured` and a poll a
/// file-backed run may not make is `NotPermitted`, in that order. Only when a
/// relay is named and a permit is held does it become a `Poll` carrying the
/// interval and the address.
#[must_use]
pub fn relay_poll_plan(
    interval: Option<u64>,
    relay_addr: Option<&str>,
    may_transmit: bool,
) -> RelayPollPlan {
    let Some(secs) = interval else {
        return RelayPollPlan::Idle; // Nothing polls by default.
    };
    match relay_stats_action(true, relay_addr, may_transmit) {
        RelayStatsAction::NotConfigured => RelayPollPlan::NotConfigured,
        RelayStatsAction::NotPermitted => RelayPollPlan::NotPermitted,
        RelayStatsAction::Fetch(addr) => RelayPollPlan::Poll { secs, addr },
        // `asked` is `true` above, so a poll ask is never `Skip`. Treat it as
        // idle rather than panic, so a future change to the shared rule cannot
        // turn a refusal into a crash.
        RelayStatsAction::Skip => RelayPollPlan::Idle,
    }
}

/// Why a relay ask that `relay_stats_action` decided on will not transmit.
#[derive(Debug)]
pub(crate) enum RelayAskBlocked {
    /// Nothing to say: the ask was not made, or (unreachable) a `Fetch` came
    /// without the permit it implies.
    Silent,
    /// No relay was named -- `--rtpengine-control` absent.
    NotConfigured,
    /// This run may not transmit (a file-backed run).
    NotPermitted,
    /// The named relay is not an address and port.
    BadAddress {
        /// The `--rtpengine-control` value, verbatim.
        addr: String,
        /// Why it did not parse.
        error: std::net::AddrParseError,
    },
}

/// A relay ask cleared to transmit: the address as the operator wrote it,
/// the socket it parsed to, and the permit that makes the ask callable.
#[derive(Debug)]
struct RelayAsk {
    /// The `--rtpengine-control` value, verbatim, for messages.
    addr: String,
    /// Where the ask goes.
    socket: std::net::SocketAddr,
    /// The run's permission to transmit.
    permit: TransmitPermit,
}

/// Turn a [`RelayStatsAction`] and the run's permit into an ask that may
/// transmit, or the reason it may not.
///
/// Pure, so the gate both `--relay-stats` and `--relay-compare` pass through
/// is tested without a relay. Each caller words the refusals for its own
/// flag.
///
/// # Errors
///
/// The [`RelayAskBlocked`] reason when nothing may be sent.
fn relay_ask(
    action: RelayStatsAction,
    permit: Option<TransmitPermit>,
) -> Result<RelayAsk, RelayAskBlocked> {
    let addr = match action {
        RelayStatsAction::Skip => return Err(RelayAskBlocked::Silent),
        RelayStatsAction::NotConfigured => return Err(RelayAskBlocked::NotConfigured),
        RelayStatsAction::NotPermitted => return Err(RelayAskBlocked::NotPermitted),
        RelayStatsAction::Fetch(addr) => addr,
    };
    // Unreachable: `Fetch` is only produced when `permit.is_some()`.
    let Some(permit) = permit else {
        return Err(RelayAskBlocked::Silent);
    };
    match addr.parse::<std::net::SocketAddr>() {
        Ok(socket) => Ok(RelayAsk {
            addr,
            socket,
            permit,
        }),
        Err(error) => Err(RelayAskBlocked::BadAddress { addr, error }),
    }
}

/// Report why `--relay-stats` asked nothing, on stderr so the reason for
/// exit 2 survives `SIPNAB_LOG=off`.
fn report_relay_stats_blocked(blocked: &RelayAskBlocked) {
    match blocked {
        RelayAskBlocked::Silent => {}
        RelayAskBlocked::NotConfigured => {
            stderr_line!(
                "--relay-stats needs a relay to ask. Name one with \
                 --rtpengine-control <addr>, for example \
                 --rtpengine-control 127.0.0.1:22222."
            );
        }
        RelayAskBlocked::NotPermitted => {
            stderr_line!(
                "--relay-stats will not ask a relay on a run that reads a file: \
                 asking transmits, and a file's addresses are historical and \
                 belong to third parties. Ask from a live capture (-d <device>)."
            );
        }
        RelayAskBlocked::BadAddress { addr, error: e } => {
            stderr_line!(
                "--rtpengine-control {addr} is not an address and port ({e}); \
                 nothing was asked."
            );
        }
    }
}

/// Report why `--relay-stats-interval` polls nothing, on stderr so the reason
/// for exit 2 survives `SIPNAB_LOG=off`.
pub(crate) fn report_relay_poll_blocked(blocked: &RelayAskBlocked) {
    match blocked {
        RelayAskBlocked::Silent => {}
        RelayAskBlocked::NotConfigured => {
            stderr_line!(
                "--relay-stats-interval needs a relay to poll. Name one with \
                 --rtpengine-control <addr>."
            );
        }
        RelayAskBlocked::NotPermitted => {
            stderr_line!(
                "--relay-stats-interval will not poll a relay on a run that reads a \
                 file: polling transmits. Poll from a live capture (-d <device>)."
            );
        }
        RelayAskBlocked::BadAddress { addr, error: e } => {
            stderr_line!(
                "--rtpengine-control {addr} is not an address and port ({e}); \
                 nothing was asked."
            );
        }
    }
}

/// A relay question a run can be given, in the order they are judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayQuestion {
    /// `--relay-stats`, `--relay-stats-call` or `--relay-stats-list`.
    Stats,
    /// `--relay-stats-interval`.
    Poll,
    /// `--relay-compare`.
    Compare,
}

/// The relay questions `cli` asks, in the order [`first_unaskable`] judges
/// them.
fn relay_questions_asked(cli: &Cli) -> Vec<RelayQuestion> {
    let r = &cli.rtp_args;
    let mut asked = Vec::new();
    if r.relay_stats || r.relay_stats_call.is_some() || r.relay_stats_list {
        asked.push(RelayQuestion::Stats);
    }
    if r.relay_stats_interval.is_some() {
        asked.push(RelayQuestion::Poll);
    }
    if r.relay_compare.is_some() {
        asked.push(RelayQuestion::Compare);
    }
    asked
}

/// The first of `asked` that cannot be asked as written, and why.
///
/// Pure. Every relay question passes the one gate [`relay_stats_action`]
/// decides, so a question with no relay named, on a run that may not
/// transmit, or naming something that is not an address and port, is refused
/// here for all of them alike; `None` when every question can be asked.
fn first_unaskable(
    asked: &[RelayQuestion],
    relay_addr: Option<&str>,
    may_transmit: bool,
) -> Option<(RelayQuestion, RelayAskBlocked)> {
    let first = *asked.first()?;
    let blocked = match relay_stats_action(true, relay_addr, may_transmit) {
        RelayStatsAction::Skip => return None,
        RelayStatsAction::NotConfigured => RelayAskBlocked::NotConfigured,
        RelayStatsAction::NotPermitted => RelayAskBlocked::NotPermitted,
        RelayStatsAction::Fetch(addr) => match addr.parse::<std::net::SocketAddr>() {
            Ok(_) => return None,
            Err(error) => RelayAskBlocked::BadAddress { addr, error },
        },
    };
    Some((first, blocked))
}

/// Refuse a relay question this run cannot ask, before any capture opens:
/// exit 2, with the reason on stderr; `None` when there is none to refuse.
///
/// RELAY-STATS-FILE-EXIT-0: `--relay-stats`, `--relay-stats-interval` and
/// `--relay-compare` used to log the refusal and go on to read the file, so a
/// run that could not answer its question exited 0 with the reason only in the
/// log. `--relay-holdings` already refused the same case with exit 2 on
/// stderr; this is that rule for every relay question. The permit is decided
/// from the planned source as `run_relay_listing` decides it.
#[must_use]
pub fn refuse_unaskable_relay_questions(cli: &Cli, planned: Option<&CaptureSource>) -> Option<i32> {
    let asked = relay_questions_asked(cli);
    if asked.is_empty() {
        return None;
    }
    let detected;
    let source = match planned {
        Some(source) => source,
        None => {
            detected = auto_detect_source();
            &detected
        }
    };
    let may_transmit = TransmitPermit::for_source(source).is_some();
    let (question, blocked) = first_unaskable(
        &asked,
        cli.rtp_args.rtpengine_control.as_deref(),
        may_transmit,
    )?;
    match question {
        RelayQuestion::Stats => report_relay_stats_blocked(&blocked),
        RelayQuestion::Poll => report_relay_poll_blocked(&blocked),
        RelayQuestion::Compare => report_relay_compare_blocked(&blocked),
    }
    Some(2)
}

/// Answer `--relay-holdings` and return the exit code, when it was asked;
/// `None` otherwise.
///
/// Runs after the plan and before the capture opens: the permit is decided
/// from the planned source (device auto-detection included, as `launch`
/// does), through the same gate `--relay-stats` passes, and the run ends with
/// the answer. A refusal is the invocation's to fix, so it exits 2.
#[must_use]
pub fn run_relay_holdings(
    cli: &Cli,
    config: &Config,
    planned: Option<&CaptureSource>,
) -> Option<i32> {
    if !cli.gate_args.relay_holdings {
        return None;
    }
    Some(run_relay_listing(
        cli,
        config,
        planned,
        "--relay-holdings",
        crate::app::queries::relay_holdings,
    ))
}

/// Answer `--relay-sessions` and return the exit code, when it was asked;
/// `None` otherwise. The same gate, order and refusals as
/// [`run_relay_holdings`].
#[must_use]
pub fn run_relay_sessions(
    cli: &Cli,
    config: &Config,
    planned: Option<&CaptureSource>,
) -> Option<i32> {
    if !cli.gate_args.relay_sessions {
        return None;
    }
    Some(run_relay_listing(
        cli,
        config,
        planned,
        "--relay-sessions",
        crate::app::queries::relay_sessions,
    ))
}

/// The answer to a relay question asked before the capture opens: decide the
/// permit from the planned source, ask through `answer`, or report why
/// nothing was asked (exit 2).
fn run_relay_listing(
    cli: &Cli,
    config: &Config,
    planned: Option<&CaptureSource>,
    flag: &str,
    answer: fn(
        &Cli,
        &(dyn crate::relay::reconcile::ReadOnlyRelay + Sync),
        Option<&crate::relay::engines::EngineRouting>,
        &TransmitPermit,
    ) -> i32,
) -> i32 {
    use crate::rtpengine::control::{ControlClient, DEFAULT_CONTROL_TIMEOUT};

    let detected;
    let source = match planned {
        Some(source) => source,
        None => {
            detected = auto_detect_source();
            &detected
        }
    };
    let permit = TransmitPermit::for_source(source);
    let action = relay_stats_action(
        true,
        cli.rtp_args.rtpengine_control.as_deref(),
        permit.is_some(),
    );
    match relay_ask(action, permit) {
        Ok(ask) => {
            // Planning refused an unusable engine rule, so an error cannot
            // reach here.
            let selection = cli.engine_selection(config).ok().flatten();
            let routing = crate::app::relay_engines::routing(cli, selection.as_ref());
            // Started as root, the run changes user here: everything it
            // reads from files is read, and nothing was sent to a relay.
            if let Err(refusal) = confine_early_exit(cli, config, flag, &[]) {
                crate::early_exit::report(&refusal);
                return 2;
            }
            let client = ControlClient::new(ask.socket, DEFAULT_CONTROL_TIMEOUT);
            answer(cli, &client, routing.as_deref(), &ask.permit)
        }
        Err(blocked) => {
            report_relay_listing_blocked(flag, &blocked);
            2
        }
    }
}

/// Report why `flag` (`--relay-holdings`, `--relay-sessions`) asked nothing,
/// on stderr so the reason for exit 2 survives `SIPNAB_LOG=off`.
fn report_relay_listing_blocked(flag: &str, blocked: &RelayAskBlocked) {
    match blocked {
        // Clap requires `--rtpengine-control` beside the flag, so neither is
        // reached from a command line; both mean there is no relay to ask.
        RelayAskBlocked::Silent | RelayAskBlocked::NotConfigured => {
            stderr_line!(
                "{flag} needs a relay to ask. Name one with \
                 --rtpengine-control <addr>, for example \
                 --rtpengine-control 127.0.0.1:22222."
            );
        }
        RelayAskBlocked::NotPermitted => {
            stderr_line!(
                "{flag} will not ask a relay on a run that reads a file: \
                 asking transmits. Ask from a live source (-d <device> or -L <addr>)."
            );
        }
        RelayAskBlocked::BadAddress { addr, error: e } => {
            stderr_line!(
                "--rtpengine-control {addr} is not an address and port ({e}); \
                 nothing was asked."
            );
        }
    }
}

/// Report why `--relay-compare` asked nothing, on stderr so the reason for
/// exit 2 survives `SIPNAB_LOG=off`.
fn report_relay_compare_blocked(blocked: &RelayAskBlocked) {
    match blocked {
        RelayAskBlocked::Silent => {}
        RelayAskBlocked::NotConfigured => {
            stderr_line!(
                "--relay-compare needs a relay to ask. Name one with \
                 --rtpengine-control <addr>."
            );
        }
        RelayAskBlocked::NotPermitted => {
            stderr_line!(
                "--relay-compare will not ask a relay on a run that reads a file: \
                 asking transmits. Compare from a live capture (-d <device>)."
            );
        }
        RelayAskBlocked::BadAddress { addr, error: e } => {
            stderr_line!("--rtpengine-control {addr} is not an address and port ({e}).");
        }
    }
}

/// How one `--relay-stats` answer is printed: which rendering, for which
/// request, in which output form.
struct RelayStatsRendering<'a> {
    /// The `--rtpengine-control` value, for messages.
    addr: &'a str,
    /// The label the formatter heads the output with.
    label: &'a str,
    /// When the relay was asked.
    obtained_at: chrono::DateTime<chrono::Utc>,
    /// `--relay-stats-list`: print the names the relay knows, not values.
    listing: bool,
    /// The Call-ID of a per-call (C2) fetch; `None` for a relay-wide or
    /// name-list request.
    per_call: Option<&'a str>,
    /// `--json`.
    json: bool,
    /// `--json-pretty`.
    json_pretty: bool,
}

/// Ask the relay for its own statistics and print them, when `--relay-stats`
/// was given (ST1/C1).
///
/// The pure decision is [`relay_stats_action`]; this performs it. A `Fetch`
/// transmits, so it is reached only with a permit in hand, and its result is
/// tiered `relay_reported`, resolved to the three-state wire form, and printed
/// through the CLI's statistics formatter.
fn report_relay_statistics(cli: &Cli, config: &Config, source: Option<&CaptureSource>) {
    use crate::rtpengine::control::{ControlClient, DEFAULT_CONTROL_TIMEOUT};

    let permit = source.and_then(TransmitPermit::for_source);
    let asked = cli.rtp_args.relay_stats
        || cli.rtp_args.relay_stats_call.is_some()
        || cli.rtp_args.relay_stats_list;
    let action = relay_stats_action(
        asked,
        cli.rtp_args.rtpengine_control.as_deref(),
        permit.is_some(),
    );
    let ask = match relay_ask(action, permit) {
        Ok(ask) => ask,
        Err(blocked) => {
            report_relay_stats_blocked(&blocked);
            return;
        }
    };
    let addr = ask.addr.as_str();
    let client = ControlClient::new(ask.socket, DEFAULT_CONTROL_TIMEOUT);
    let obtained_at = chrono::Utc::now();
    // Three renderings over two fetches. C3 (list) and C1 (relay-wide values)
    // both read the relay-wide `statistics` reply; C2 (per-call) reads one
    // call. List is a MODE over the relay-wide reply, so it takes precedence
    // over a Call-ID: naming a call and asking for the name list at once is
    // answered as the name list, since the call's key set is the relay's.
    let listing = cli.rtp_args.relay_stats_list;
    // Only a per-call fetch (C2) can be refused for the call; a relay-wide or
    // name-list request reads the relay's own `statistics`. `list` takes
    // precedence over a Call-ID above, so a listing fetch is never per-call.
    let per_call = if listing {
        None
    } else {
        cli.rtp_args.relay_stats_call.as_deref()
    };
    // The relay's own counters come from every listed engine, each printed
    // as its own table or document. Planning refused an unusable engine rule,
    // so an error cannot reach here.
    if per_call.is_none() && !listing {
        let selection = cli.engine_selection(config).ok().flatten();
        if let Some(routing) = crate::app::relay_engines::routing(cli, selection.as_ref())
            && routing.listing_engines().len() > 1
        {
            // Every engine is asked at once, so an engine that does not
            // answer costs one control timeout, not one per engine; the
            // tables print in the engines' order.
            let sockets = routing.listing_engines();
            let clients: Vec<ControlClient> = sockets
                .iter()
                .map(|&socket| ControlClient::new(socket, DEFAULT_CONTROL_TIMEOUT))
                .collect();
            let answers = crate::rtpengine::control::statistics_of_each(
                clients.iter().collect(),
                &ask.permit,
            );
            for (socket, fetched) in sockets.into_iter().zip(answers) {
                // The address as the operator typed it names the default
                // engine, as it always has.
                let engine_addr = if socket == ask.socket {
                    addr.to_string()
                } else {
                    socket.to_string()
                };
                let label = format!("rtpengine at {engine_addr}");
                show_relay_statistics(
                    fetched,
                    &RelayStatsRendering {
                        addr: &engine_addr,
                        label: &label,
                        obtained_at: chrono::Utc::now(),
                        listing,
                        per_call,
                        json: cli.output_args.json,
                        json_pretty: cli.output_args.json_pretty,
                    },
                );
            }
            return;
        }
    }
    let (fetched, label) = match per_call {
        // A question about one call goes to the engine its newest ng offer
        // or SDP names. This run asks before it reads any traffic, so with an
        // engine rule it is the engine whose list names the call, else the
        // default engine, and the label says why.
        Some(call_id) => match fetch_call_statistics(cli, config, &ask, call_id) {
            Some(fetched) => fetched,
            None => return,
        },
        None => (
            client.statistics(&ask.permit),
            format!("rtpengine at {addr}"),
        ),
    };
    show_relay_statistics(
        fetched,
        &RelayStatsRendering {
            addr,
            label: &label,
            obtained_at,
            listing,
            per_call,
            json: cli.output_args.json,
            json_pretty: cli.output_args.json_pretty,
        },
    );
}

/// Print one relay's `--relay-stats` answer, or log why there is none.
fn show_relay_statistics(
    fetched: anyhow::Result<crate::relay::types::ControlReply>,
    r: &RelayStatsRendering<'_>,
) {
    let addr = r.addr;
    match fetched {
        Ok(crate::relay::types::ControlReply::Statistics(pairs)) => {
            // ST7: a machine-readable form that AGREES with the table, chosen the
            // same way the per-message path chooses -- pretty first, else
            // compact, else text.
            print_relay_statistics(&pairs, r);
        }
        Ok(other) => {
            tracing::error!("relay at {addr} answered {other:?}, not statistics");
        }
        Err(e) => tracing::error!("{}", relay_stats_fetch_failure(addr, &e)),
    }
}

/// What to say when a `--relay-stats` fetch brought back no usable reply.
fn relay_stats_fetch_failure(addr: &str, e: &anyhow::Error) -> String {
    match crate::relay::types::fetch_error_outcome(e) {
        // ST-S4 condition 7: a reply arrived and could not be trusted (a
        // mismatched cookie, or one that could not be decoded). Discarded, not
        // interpreted, and reported as the answer's own problem -- suspect --
        // not as no answer at all.
        crate::stats_vocab::StatisticsOutcome::Suspect => {
            format!("relay at {addr}: {e}; the reply was discarded and not read (suspect).")
        }
        // Unreachable: over UDP, a timeout is indistinguishable from a down
        // relay, a filtered port or a lost reply, so it claims none of them.
        _ => format!(
            "relay at {addr} did not answer the statistics request ({e}); \
             asked, nothing came back."
        ),
    }
}

/// Print a `statistics` reply as the request asked for it: a per-call
/// refusal, the name list (C3), or the values (C1/C2).
fn print_relay_statistics(pairs: &[(String, String)], r: &RelayStatsRendering<'_>) {
    // ST-S4 condition 4: a `result: error` per-call reply is the relay's
    // own refusal, not statistics. Read it as a refusal carrying the
    // relay's reason -- never tier it into counter rows (`result ->
    // error`) -- the same rule REST applies.
    if let Some(call_id) = r.per_call
        && let crate::stats_vocab::PerCallReply::Refused(reason) =
            crate::stats_vocab::classify_per_call_reply(pairs)
    {
        tracing::error!(
            "relay at {} refused the statistics request for call \
             {call_id}: {reason}",
            r.addr
        );
        return;
    }
    let tiered = crate::stats_vocab::relay_reported(pairs);
    if r.listing {
        print_relay_stat_names(&tiered, r);
    } else {
        print_relay_stat_values(&tiered, r);
    }
}

/// C3: the names the relay knows, listed (rtpengine enumerates them in the
/// reply), never their values.
fn print_relay_stat_names(
    tiered: &[crate::stats_vocab::TieredStatistic],
    r: &RelayStatsRendering<'_>,
) {
    use crate::output::relay_statistics as fmt;
    let names = crate::stats_vocab::known_names(tiered);
    let src = crate::stats_vocab::NameSource::Listed;
    if r.json || r.json_pretty {
        outln!(
            "{}",
            fmt::maybe_pretty(
                fmt::format_relay_stat_names_json(&names, src, r.label, r.obtained_at),
                r.json_pretty
            )
        );
    } else {
        emit_text(&fmt::format_relay_stat_names(
            &names,
            src,
            r.label,
            r.obtained_at,
        ));
    }
}

/// C1/C2: the relay's values, resolved to the three-state wire form.
fn print_relay_stat_values(
    tiered: &[crate::stats_vocab::TieredStatistic],
    r: &RelayStatsRendering<'_>,
) {
    use crate::output::relay_statistics as fmt;
    let wire = crate::stats_vocab::resolve_for_wire(tiered);
    if r.json || r.json_pretty {
        outln!(
            "{}",
            fmt::maybe_pretty(
                fmt::format_relay_statistics_json(
                    &wire,
                    r.label,
                    r.obtained_at,
                    fmt::FetchOrigin::Asked,
                ),
                r.json_pretty
            )
        );
    } else {
        emit_text(&fmt::format_relay_statistics(
            &wire,
            r.label,
            r.obtained_at,
            fmt::FetchOrigin::Asked,
        ));
    }
}

/// The relay to ask about one call on a CLI run, by the rule every relay
/// surface uses ([`crate::relay::engines::call_target_listed`]): the
/// `--rtpengine-control` relay at `ask`, or with an engine rule the engine
/// `evidence` names, or for a call sipnab has seen nothing for, the engine
/// whose `list` names `call_id`.
fn cli_call_target(
    cli: &Cli,
    config: &Config,
    ask: &RelayAsk,
    call_id: &str,
    evidence: &crate::relay::engines::CallEvidence,
) -> crate::relay::engines::CallTarget {
    use crate::rtpengine::control::{ControlClient, DEFAULT_CONTROL_TIMEOUT};
    let default: std::sync::Arc<dyn crate::relay::reconcile::ReadOnlyRelay + Send + Sync> =
        std::sync::Arc::new(ControlClient::new(ask.socket, DEFAULT_CONTROL_TIMEOUT));
    // Planning refused an unusable engine rule, so an error cannot reach here.
    let selection = cli.engine_selection(config).ok().flatten();
    let routing = crate::app::relay_engines::routing(cli, selection.as_ref());
    crate::relay::engines::call_target_listed(
        &default,
        routing.as_deref(),
        evidence,
        call_id,
        &crate::relay::engines::EngineLists::new(
            &ask.permit,
            crate::relay::reconcile::DEFAULT_LIST_LIMIT,
        ),
    )
}

/// `label`, followed by why the engine was chosen when an engine rule chose
/// it.
fn labeled(label: String, reason: Option<String>) -> String {
    match reason {
        Some(why) => format!("{label}, {why}"),
        None => label,
    }
}

/// `--relay-stats-call`'s fetch and its label. The run asks before it reads
/// any traffic, so neither the call's ng offer nor its SDP is known and an
/// engine rule names the default engine; `None`, after logging why, when the rule names none.
fn fetch_call_statistics(
    cli: &Cli,
    config: &Config,
    ask: &RelayAsk,
    call_id: &str,
) -> Option<(anyhow::Result<crate::relay::types::ControlReply>, String)> {
    let addr = ask.addr.as_str();
    match cli_call_target(
        cli,
        config,
        ask,
        call_id,
        &crate::relay::engines::CallEvidence::default(),
    ) {
        crate::relay::engines::CallTarget::Ask {
            relay,
            control,
            reason,
        } => Some((
            relay.call_statistics(&ask.permit, call_id),
            labeled(
                format!(
                    "rtpengine at {}, call {call_id}",
                    control.map_or_else(|| addr.to_string(), |c| c.to_string())
                ),
                reason,
            ),
        )),
        crate::relay::engines::CallTarget::Unknown(unknown) => {
            tracing::error!("--relay-stats-call {call_id}: {unknown}");
            None
        }
    }
}

/// Compare the relay's own per-call RTP packet count against sipnab's
/// measurement, and print it (ST7 / C4).
///
/// Runs AFTER capture, from the post-capture section of `batch::run`, when
/// sipnab's measured tally for the call is final; the relay is asked once, now.
/// It gates exactly like `report_relay_statistics` -- naming a call does not
/// change whether the run may transmit -- and reuses [`relay_stats_action`] for
/// that decision, since asking the relay is what transmits.
///
/// The comparison is a comparison, never an aggregate: sipnab's count and the
/// relay's `totals.RTP.packets` are shown side by side, each labeled with its
/// tier, and the two are never summed. A relay that does not hold the call, or
/// a reply with no per-call RTP total, is reported as an unavailable relay side
/// rather than compared against a fabricated zero -- the ST-S4 discipline: zero
/// and absent are different answers.
pub fn report_relay_comparison(
    cli: &Cli,
    config: &Config,
    source: &CaptureSource,
    call_id: &str,
    stream_store: &crate::rtp::stream_store::StreamStore,
    dialog_store: &crate::sip::dialog_store::DialogStore,
) {
    let permit = TransmitPermit::for_source(source);
    let action = relay_stats_action(
        true,
        cli.rtp_args.rtpengine_control.as_deref(),
        permit.is_some(),
    );
    let ask = match relay_ask(action, permit) {
        Ok(ask) => ask,
        Err(blocked) => {
            report_relay_compare_blocked(&blocked);
            return;
        }
    };
    // The engine this call's newest ng offer or SDP names, when an engine
    // rule is configured: the capture has drained, so both are in the dialog
    // store.
    let sightings = crate::relay::engines::call_sightings(dialog_store, call_id);
    let (client, control, reason) = match cli_call_target(cli, config, &ask, call_id, &sightings) {
        crate::relay::engines::CallTarget::Ask {
            relay,
            control,
            reason,
        } => (relay, control, reason),
        crate::relay::engines::CallTarget::Unknown(unknown) => {
            tracing::error!("--relay-compare: call {call_id}: {unknown}");
            return;
        }
    };
    let addr_owned = control.map_or_else(|| ask.addr.clone(), |c| c.to_string());
    let addr = addr_owned.as_str();

    // sipnab's own side, from the RTP it actually captured for the call. A
    // stream is created only when a packet arrives, so a call with any linked
    // stream has measured >= 1; NO linked stream means sipnab captured no RTP
    // for this call -- absent, NOT a measured zero (ST9). The two must not
    // render the same, so the absent case travels as `None`, never `Some(0)`.
    let sipnab_side = stream_store
        .streams_for(call_id)
        .next()
        .is_some()
        .then(|| stream_store.measured_packet_count_for(call_id));

    let label = labeled(format!("rtpengine at {addr}"), reason);
    let comparison = RelayComparisonRendering {
        addr,
        call_id,
        label: &label,
        obtained_at: chrono::Utc::now(),
        json: cli.output_args.json,
        json_pretty: cli.output_args.json_pretty,
    };

    match client.call_statistics(&ask.permit, call_id) {
        Ok(crate::relay::types::ControlReply::Statistics(pairs)) => {
            compare_relay_statistics(&pairs, sipnab_side, &comparison);
        }
        Ok(other) => {
            tracing::error!("relay at {addr} answered {other:?}, not per-call statistics");
        }
        Err(e) => tracing::error!(
            "{}",
            relay_compare_fetch_failure(&comparison, sipnab_side.unwrap_or(0), &e)
        ),
    }
}

/// What to say when a `--relay-compare` fetch brought back no usable reply,
/// beside the count sipnab measured.
fn relay_compare_fetch_failure(
    r: &RelayComparisonRendering<'_>,
    measured: u64,
    e: &anyhow::Error,
) -> String {
    let (addr, call_id) = (r.addr, r.call_id);
    match crate::relay::types::fetch_error_outcome(e) {
        // ST-S4 condition 7: a reply arrived and could not be trusted.
        crate::stats_vocab::StatisticsOutcome::Suspect => format!(
            "relay at {addr}: {e}; the reply for call {call_id} was discarded and not \
             read (suspect). sipnab measured {measured} RTP packet(s)."
        ),
        _ => format!(
            "relay at {addr} did not answer the per-call statistics request for \
             call {call_id} ({e}); sipnab measured {measured} RTP packet(s), but the \
             relay's side did not arrive."
        ),
    }
}

/// How one `--relay-compare` answer is printed.
struct RelayComparisonRendering<'a> {
    /// The `--rtpengine-control` value, for messages.
    addr: &'a str,
    /// The call being compared.
    call_id: &'a str,
    /// The label the formatter heads the output with.
    label: &'a str,
    /// When the relay was asked.
    obtained_at: chrono::DateTime<chrono::Utc>,
    /// `--json`.
    json: bool,
    /// `--json-pretty`.
    json_pretty: bool,
}

/// Compare a per-call `statistics` reply against sipnab's own count and print
/// the outcome.
fn compare_relay_statistics(
    pairs: &[(String, String)],
    sipnab_side: Option<u64>,
    r: &RelayComparisonRendering<'_>,
) {
    use crate::stats_vocab::{CompareOutcome, ready_comparison};

    let relay_side = match relay_side_of_comparison(pairs, r.addr, r.call_id) {
        Ok(v) => v,
        Err(refusal) => {
            tracing::error!("{refusal}");
            return;
        }
    };
    match ready_comparison(relay_side, sipnab_side) {
        CompareOutcome::Compared(comparison) => print_relay_comparison(&comparison, r),
        gap => {
            if let Some(msg) = comparison_gap(&gap, r.addr, r.call_id) {
                tracing::warn!("{msg}");
            }
        }
    }
}

/// The relay's per-call RTP packet total from a `statistics` reply: `None`
/// when the relay does not hold the call.
///
/// # Errors
///
/// What to report instead of comparing: the relay's own refusal, or a total
/// too large to compare.
fn relay_side_of_comparison(
    pairs: &[(String, String)],
    addr: &str,
    call_id: &str,
) -> Result<Option<u64>, String> {
    use crate::stats_vocab::{
        PerCallReply, RelayCompareValue, classify_per_call_reply, relay_compare_value,
        relay_reported,
    };

    // ST-S4 condition 4: a `result: error` reply is a refusal, carrying
    // the relay's own reason. Report it as one BEFORE deciding the call
    // is absent -- otherwise `Unknown call-id` and `No call-id in
    // message` both collapse into "does not hold call", dropping the
    // distinction the operator needs.
    if let PerCallReply::Refused(reason) = classify_per_call_reply(pairs) {
        return Err(format!(
            "relay at {addr} refused the per-call statistics request for \
             call {call_id}: {reason}; nothing to compare."
        ));
    }
    let tiered = relay_reported(pairs);
    // The call-level RTP total, both directions, as the relay counts it.
    // Absent when the relay does not hold the call (rtpengine answers
    // `Unknown call-id`, which carries no `totals.RTP.packets`); SUSPECT
    // (ST-S4 condition 11) when the relay reports a value too large for
    // u64 -- carried as its digits, never coerced to absent, which would
    // read as "does not hold the call".
    match relay_compare_value(&tiered, "totals.RTP.packets") {
        RelayCompareValue::Overflow(digits) => Err(format!(
            "relay at {addr} reported {digits} RTP packet(s) for call \
             {call_id}, a value too large to compare; the answer is suspect, \
             carried as received and not truncated."
        )),
        RelayCompareValue::Counted(n) => Ok(Some(n)),
        RelayCompareValue::Absent => Ok(None),
    }
}

/// What to say when only one side of a comparison, or neither, is present;
/// `None` for an outcome that was compared.
fn comparison_gap(
    outcome: &crate::stats_vocab::CompareOutcome,
    addr: &str,
    call_id: &str,
) -> Option<String> {
    use crate::stats_vocab::CompareOutcome;

    match outcome {
        CompareOutcome::Compared(_) => None,
        // The call IS on the relay, but sipnab captured no media for
        // it. The default filter admits RTP on any port, so either the
        // operator's own filter left it out or this interface never
        // carried it. Say that rather than showing 0 vs a big number.
        CompareOutcome::SipnabHasNoRtp { relay_value } => Some(format!(
            "relay at {addr} reports {relay_value} RTP packet(s) for call \
             {call_id}, but sipnab captured no RTP for it, so there is nothing \
             to compare. If you expected media, check that the interface carries \
             the relay's media and that no filter of your own leaves it out: the \
             default filter admits RTP on any port."
        )),
        CompareOutcome::RelayDoesNotHoldCall { sipnab_value } => Some(format!(
            "sipnab measured {sipnab_value} RTP packet(s) for call {call_id}, \
             but relay at {addr} does not hold it, so there is nothing from the \
             relay to compare against."
        )),
        CompareOutcome::NeitherSide => Some(format!(
            "neither does relay at {addr} hold call {call_id} nor did sipnab \
             capture RTP for it; nothing to compare."
        )),
    }
}

/// Print a comparison both sides of which are present.
fn print_relay_comparison(
    comparison: &crate::stats_vocab::TierComparison,
    r: &RelayComparisonRendering<'_>,
) {
    use crate::output::relay_statistics as fmt;
    if r.json || r.json_pretty {
        outln!(
            "{}",
            fmt::maybe_pretty(
                fmt::format_relay_comparison_json(comparison, r.call_id, r.label, r.obtained_at,),
                r.json_pretty
            )
        );
    } else {
        emit_text(&fmt::format_relay_comparison(
            comparison,
            r.call_id,
            r.label,
            r.obtained_at,
        ));
    }
}

/// Everything `--rtpengine-control` produced during launch.
#[derive(Default)]
pub struct RelayControl {
    /// What the relay said at startup, stamped with when it said it.
    pub snapshot: crate::relay::reconcile::RelaySnapshot,
    /// The reconciler to keep asking with, absent when nothing was asked.
    pub ready: Option<ReadyReconciler>,
}

/// Ask the relay which calls are up, when this run asked us to (RE4).
///
/// RE4's FIRST trigger, and the only place it fires. It happens here, in the
/// privileged window before the capture opens, for two reasons: the answer
/// should describe the calls the capture is about to see rather than the ones
/// that were up some seconds earlier, and taking it before any packet arrives
/// means the packet path never makes a network call -- the snapshot is
/// registered as media endpoints, and a stream that turns up later is
/// attributed from memory.
///
/// Returns the sockets the relay accounted for. Empty covers every way of
/// having nothing to say -- the flag was not given, the run is offline, the
/// address does not parse, the relay did not answer -- and an empty snapshot
/// is applied exactly like a full one, so no caller has to branch on it.
///
/// Never fails the run. A capture is still worth reading when the relay is
/// down; refusing to start over an enrichment would be the wrong trade, and
/// the summary line says what was and was not learned.
fn relay_startup_snapshot(
    cli: &Cli,
    config: &Config,
    source: Option<&CaptureSource>,
) -> RelayControl {
    use crate::relay::reconcile::Reconciler;
    use crate::rtpengine::control::{ControlClient, DEFAULT_CONTROL_TIMEOUT};
    use crate::security::transmit_guard::TransmitPermit;

    let Some(addr) = cli.rtp_args.rtpengine_control.as_deref() else {
        return RelayControl::default();
    };
    // A permit is the structural gate, not a courtesy check: without one there
    // is no way to call `list` or `query` at all. `plan` has already told the
    // operator why an offline run will not ask, so this stays quiet rather
    // than saying it a second time.
    let Some(permit) = source.and_then(TransmitPermit::for_source) else {
        return RelayControl::default();
    };
    let socket = match addr.parse::<std::net::SocketAddr>() {
        Ok(socket) => socket,
        Err(e) => {
            tracing::error!(
                "--rtpengine-control {addr} is not an address and port ({e}). \
                 It names the relay's ng control port, for example \
                 127.0.0.1:22222. Nothing was asked, so streams this relay \
                 handles stay unattributed."
            );
            return RelayControl::default();
        }
    };

    // Every engine the run lists: `--rtpengine-control`, then each other
    // engine an engine map row or an ng engine row names, so a call that was
    // up before sipnab started is named whichever engine carries it. Planning
    // refused an unusable engine rule, so an error cannot reach here.
    let selection = cli.engine_selection(config).ok().flatten();
    let engines = crate::app::relay_engines::routing(cli, selection.as_ref())
        .map_or_else(|| vec![socket], |r| r.listing_engines());
    let mut reconciler = crate::relay::reconcile::Reconcilers::new(
        engines
            .into_iter()
            .map(|e| Reconciler::new(ControlClient::new(e, DEFAULT_CONTROL_TIMEOUT)))
            .collect(),
    );
    // The instant the relay answered, which is what the endpoint expiry clock
    // in the stream store measures from -- not the instant a store was built.
    let taken_at = chrono::Utc::now();
    for summary in reconciler.at_startup(&permit) {
        tracing::info!("{summary}");
    }
    // TAKE rather than copy: what startup learned is applied here, once. The
    // reconciler then hands over only what a later refresh teaches it, so a
    // socket is never registered twice under two different times.
    RelayControl {
        snapshot: reconciler.take_new_links(taken_at),
        ready: Some(ReadyReconciler { reconciler, permit }),
    }
}

/// Perform the side-effectful launch sequence exactly as main() did:
/// resolve device auto-detection, create the packet channel, start the
/// capture thread, wait for the source-open handshake, then chroot, drop
/// privileges, and apply the remaining runtime hardening. Exits the
/// process on failure (these are unrecoverable environment errors).
///
/// # Arguments
///
/// * `cli` / `config` — parsed flags and loaded configuration.
/// * `source` — the planned capture source; `None` triggers device
///   auto-detection here.
/// * `capture_config` — capture parameters (BPF, snaplen, memory budget)
///   handed to the capture thread.
///
/// # Returns
///
/// A `Launched` bundle: the capture-thread handle, the packet receiver,
/// and the scanner-kill worker process when this run answers scanners.
///
/// # Side effects
///
/// In order: fails fast on flags whose feature is not compiled in; creates
/// the bounded packet channel; spawns the capture thread (single- or
/// multi-device) and blocks on its readiness handshake; starts the
/// scanner-kill worker process (after opening a CAP_NET_RAW raw socket for
/// spoofed responses) while still privileged and before any chroot or
/// sandbox; chroots when configured (root only); drops privileges
/// (setgroups/setgid/setuid); initializes syslog for `--syslog`; validates
/// the remaining feature-gated flags and `--pcap-export-mode`; and
/// disables core dumps when decryption keys are loaded. Every failure path
/// prints the refusal on stderr and exits the process (code 1 for
/// environment errors, 2 for argument/feature errors).
pub fn launch(
    cli: &Cli,
    config: &Config,
    source: Option<CaptureSource>,
    inputs: Option<NamedSet>,
    capture_config: &CaptureConfig,
    mode: &RunMode,
    vcon_rules: &[crate::app::batch::VconRule],
) -> Launched {
    // 13a. Feature gates that must fail fast, BEFORE any capture device is
    // opened: without them the flag silently degrades (--mcp used to run a
    // plain batch capture with no server; --hep-listen used to error late at
    // capture spawn with a generic failure and exit 1; the TLS and API flags
    // were refused only after the capture had opened). See `uncompiled_flag`.
    if let Some(msg) = uncompiled_flag(cli, config, Compiled::THIS_BUILD) {
        let code = report_uncompiled(&mut std::io::stderr().lock(), msg);
        crate::capture::archive::release_run_and_exit(code);
    }

    let source = source.unwrap_or_else(auto_detect_source);

    // Whether this run may put a packet on the network at all — decided from
    // the source that was actually resolved (auto-detection included), before
    // it is moved into the capture thread. See `security::transmit_guard`.
    // It depends on the kind of source alone, so a file set not yet judged
    // decides it as the judged set would.
    let transmit_permit = crate::security::transmit_guard::TransmitPermit::for_source(&source);

    // 13b. A file run that will drop privileges confines itself first and
    //      judges its `-I` set as the user it dropped to: no byte of an input
    //      is read, unwrapped or parsed as root.
    //      Every named file was opened as root when the run planned, so a
    //      root-only input is still read, through that descriptor. A
    //      `--chroot` run chroots first too, and unwraps inside the new root.
    let after_drop = judges_inputs_after_drop(inputs.is_some());
    let (transmit_permit, privileged) = if after_drop {
        match confine_privileged(cli, config, mode, transmit_permit, &[]) {
            Ok(confined) => (None, Some(confined)),
            Err(e) => e.exit(),
        }
    } else {
        (transmit_permit, None)
    };

    // 13c. Judge the `-I` set `plan` named: what the capture thread reads.
    let (source, judged) = match inputs {
        Some(named) => match judge_planned_inputs(cli, config, named, mode, vcon_rules) {
            Ok((source, judged)) => (source, Some(judged)),
            Err(e) => e.exit(),
        },
        None => {
            end_archive_prompts();
            (source, None)
        }
    };

    // RE4's startup snapshot, taken from the RESOLVED source for the same
    // reason `may_transmit` is: `-d any` and device auto-detection mean the
    // source the caller planned is not always the one that opened, and asking
    // the relay is exactly as gated as any other transmit.
    let relay = relay_startup_snapshot(cli, config, Some(&source));

    // `--relay-stats`: print the relay's own counters, gated exactly as the
    // snapshot above is. Prints and returns; the run proceeds.
    report_relay_statistics(cli, config, Some(&source));

    // A run that drops privileges or chroots once its source is open opened
    // its whole `-I` set first, so a file it reaches after that is still read
    // (`CaptureConfig::open_set_up_front`): the reader takes those
    // descriptors (`CaptureConfig::handed_set`).
    let (input_files, handed) = match judged {
        Some(JudgedInputs { paths, handed }) => (paths, handed),
        None => (Vec::new(), None),
    };
    let reads_metadata = reads_input_metadata_before_confinement(handed.is_some(), mode);
    if reads_metadata
        && after_drop
        && let Some(files) = &handed
    {
        crate::capture::pcapng_meta::read_opened_before_use(&input_files, files);
    }
    #[cfg(feature = "tui")]
    let saves_from_tui = matches!(mode, RunMode::Tui);
    #[cfg(not(feature = "tui"))]
    let saves_from_tui = false;
    let capture_config = &CaptureConfig {
        open_set_up_front: handed.is_some(),
        handed_set: handed.map_or_else(
            capture::file::HandedSet::default,
            capture::file::HandedSet::new,
        ),
        // A save of whole calls reads the set again, however late it comes.
        keep_set_open: capture_config.keep_set_open
            || saves_from_tui
            || (cli.mcp_args.mcp && cli.mcp_args.mcp_allow_export),
        ..capture_config.clone()
    };
    let second_read = match &source {
        CaptureSource::File { paths } => Some(capture::file::SecondRead::new(
            paths.clone(),
            capture_config.clone(),
        )),
        _ => None,
    };

    // The input files whose pcapng metadata, the TLS secrets embedded in it
    // among it, is read before the reader starts: through the descriptors the
    // set was judged with when the run judged it after the drop, before the
    // run confines itself otherwise.
    let read_in_advance = match &source {
        CaptureSource::File { paths } if reads_metadata && !after_drop => paths.clone(),
        _ => Vec::new(),
    };

    let reconfigure = RuntimeReconfigure::for_source(cli, &source);
    let (capture, (reconfigure_control, reconfigure_outcomes)) =
        start_capture_thread(cli, source, capture_config, reconfigure);

    let confined = match privileged {
        Some(confined) => confine_unprivileged(cli, config).map(|()| confined),
        None => confine_after_capture_start(cli, config, mode, transmit_permit, &read_in_advance),
    };
    let confined = match confined {
        Ok(c) => c,
        Err(e) => capture.abort(e),
    };

    Launched {
        handle: capture.handle,
        rx: capture.rx,
        input_files,
        second_read,
        kill_worker: confined.kill_worker,
        #[cfg(feature = "tls")]
        keylog_source: confined.keylog_source,
        relay,
        reconfigure_control,
        reconfigure_outcomes,
    }
}

/// What the privileged window yielded beside the capture thread.
struct Confined {
    /// The scanner-kill worker process, when this run answers scanners.
    kill_worker: Option<crate::process_isolation::ScannerKillHandle>,
    /// The keylog source opened while privileged.
    #[cfg(feature = "tls")]
    keylog_source: Option<crate::capture::keylog_source::KeylogSource>,
}

/// Everything `launch` does once the capture source is open, in order: start
/// the scanner-kill worker, chroot, open the keylog, drop privileges, start
/// syslog, refuse flags this build cannot honor, protect key material, bound
/// the reachable files, and record syscalls.
///
/// # Errors
///
/// The first step that failed, with its message and exit code (1 for an
/// environment error, 2 for a flag this build cannot honor). The caller stops
/// the capture thread and exits.
fn confine_after_capture_start(
    cli: &Cli,
    config: &Config,
    mode: &RunMode,
    transmit_permit: Option<TransmitPermit>,
    read_in_advance: &[std::path::PathBuf],
) -> Result<Confined, PlanError> {
    let confined = confine_privileged(cli, config, mode, transmit_permit, read_in_advance)?;
    confine_unprivileged(cli, config)?;
    Ok(confined)
}

/// The privileged half of [`confine_after_capture_start`], in order: start
/// the scanner-kill worker, read the secret files and `read_in_advance`'s
/// pcapng metadata, hand the extracted members over, chroot, open the keylog,
/// and drop privileges. A file run that judges its set after the drop runs
/// this before its capture thread starts ([`judges_inputs_after_drop`]).
///
/// # Errors
///
/// As [`confine_after_capture_start`].
fn confine_privileged(
    cli: &Cli,
    config: &Config,
    mode: &RunMode,
    transmit_permit: Option<TransmitPermit>,
    read_in_advance: &[std::path::PathBuf],
) -> Result<Confined, PlanError> {
    // 16-kill. Start the scanner-kill worker process BEFORE the chroot and
    //         both sandboxes below. It is this binary re-executed, and each of
    //         those can stop an exec: a chroot hides the binary and its loader,
    //         a Landlock ruleset need not grant execute on it, and an
    //         enforcing seccomp list derived from a capture need not allow
    //         execve at all. Started here, it is also started before the
    //         privilege drop, so it drops its own privileges (to the same
    //         target user, never keeping root) -- and this process closes every
    //         send descriptor it gave it before a single captured byte is
    //         parsed.
    //
    //         Its raw socket is opened first, while this process still holds
    //         CAP_NET_RAW, and only when --kill-spoof permits it.
    let kill_worker = match kill_worker_permit(cli, config, mode, transmit_permit) {
        Some(permit) => {
            let raw_kill_sock = open_raw_kill_socket(cli, &permit)?;
            spawn_kill_worker(cli, config, raw_kill_sock, permit)
        }
        None => None,
    };

    // 15d. Resolve the drop user BEFORE the chroot. The lookup reads the
    //      password database, and the new root normally holds none: resolved
    //      after the chroot, every `--chroot` run stopped with "User 'nobody'
    //      not found" (OPS-8). The drop at 16a uses this target and makes no
    //      lookup of its own.
    let drop_target =
        privilege::resolve_drop_target(effective_user(cli, config), cli.no_priv_drop(config))
            .map_err(|e| PlanError::new(1, format!("Failed to drop privileges: {e}")))?;

    // 15c. Read every secret and credential file BEFORE the chroot and the
    //      drop below. A root run drops to `--user` (or `nobody`), and maybe
    //      into a chroot, and a root-only (0600) signing key, token, Basic
    //      auth file or TLS key cannot be read after that: the run used to
    //      stop with exit 2 at the first one (OPS-11). The files are read
    //      here, in one phase, and `secret_files` answers for them from then
    //      on. `read_secrets_then_confine` is what holds the order.
    // 15f. Read the pcapng metadata of the input files BEFORE the chroot and
    //      the drop, for the same reason as 15c: the batch run reads the TLS
    //      secrets embedded in its input after this point, and a root-only
    //      capture, or one the new root does not hold, used to yield none
    //      without a word. Empty unless the run
    //      opened its set up front and reads those secrets.
    crate::capture::pcapng_meta::read_before_confinement(read_in_advance);

    let (secrets, keylog_source) =
        read_secrets_then_confine(this_runs_advance_read(cli, config), || {
            // 15e. Hand the extracted archive members over BEFORE the chroot
            //      and the drop: to the user the run drops to, so it can remove
            //      them at exit, or removed now when the run chroots, after
            //      which their path does not resolve. Every member is open by
            //      now (`CaptureConfig::open_set_up_front`).
            hand_over_extractions(
                effective_chroot(cli, config).is_some(),
                drop_target.as_ref(),
            );

            // 16. Chroot BEFORE dropping privileges (chroot requires root).
            // Correct POSIX sequence: chroot → chdir("/") → setgroups → setgid → setuid
            if let Some(chroot_dir) = effective_chroot(cli, config) {
                privilege::do_chroot(std::path::Path::new(chroot_dir))
                    .map_err(|e| PlanError::new(1, format!("Failed to chroot: {e}")))?;
            }

            // 15b. Open the keylog source while still privileged, for the same reason
            // the raw kill socket is opened before the drop: after 16a this process may have
            // dropped to an unprivileged user and chrooted, and the producer's pipe
            // usually lives somewhere it can then no longer reach (`/run/...`).
            //
            // An inherited descriptor (`--keylog-fd`) needs no privilege at all, but is
            // adopted here too so both spellings reach the decryptor by one path.
            //
            // A regular-file `--keylog` is opened here as well, and the decryptor then
            // reads it through this source instead of opening the path itself, so each
            // secret still loads once. Left for after the drop, a keylog private to the
            // proxy that wrote it could not be read at all.
            // Without the `tls` feature `--keylog-fd` was refused at 13a.
            #[cfg(feature = "tls")]
            let keylog_source = open_privileged_keylog_source(cli);

            // 16a. Drop privileges now that capture devices are open and chroot
            // is applied (D15), to the target resolved at 15d.
            if let Some(target) = &drop_target {
                privilege::drop_to(target)
                    .map_err(|e| PlanError::new(1, format!("Failed to drop privileges: {e}")))?;
            }
            // 16a-caps. A non-root run keeps the capabilities `--setup-caps`
            // or a unit granted it, since it has no root to drop. Nothing past
            // this point opens a capture socket or the raw kill socket, so
            // this thread empties its sets, and every thread it starts from
            // here inherits the empty ones. Each capture thread empties its
            // own once it holds its socket.
            privilege::shed_thread_capabilities()
                .map_err(|e| PlanError::new(1, format!("Failed to give up capabilities: {e}")))?;
            #[cfg(feature = "tls")]
            let confined: PrivilegedKeylog = keylog_source;
            #[cfg(not(feature = "tls"))]
            let confined: PrivilegedKeylog = ();
            Ok(confined)
        })?;
    crate::secret_files::install(secrets);
    #[cfg(not(feature = "tls"))]
    let () = keylog_source;
    Ok(Confined {
        kill_worker,
        #[cfg(feature = "tls")]
        keylog_source,
    })
}

/// The half of [`confine_after_capture_start`] after the drop, in order:
/// refuse an output the dropped user cannot create and an unreadable
/// revocation list, start syslog, protect key material, bound the reachable
/// files, and record syscalls.
///
/// # Errors
///
/// As [`confine_after_capture_start`].
fn confine_unprivileged(cli: &Cli, config: &Config) -> Result<(), PlanError> {
    // 16a'. Every output created later must be creatable by the user this
    // process now runs as, or the run ends here rather than at the first
    // packet or the first finished call.
    unwritable_output_refusal(cli)?;

    // 16a''. A revocation list is re-read whenever it changes, so it cannot be
    // read once before the drop, and the verifier refuses every token until
    // it has read the list once, so a list the dropped user cannot read would
    // lock every client out. Refuse the run instead.
    revocation_file_refusal(cli)?;

    // 16b. Initialize syslog if --syslog is set
    if cli.security_args.syslog {
        crate::security::alerting::init_syslog();
    }

    // 16e. `--pcap-export-mode` needs no check: its type is
    // `PcapExportMode`, so clap refused any other value at parse time. The
    // flags whose feature is not compiled in were refused at 13a.

    // 16g. --api-tls-cert/--api-tls-key consistency is checked with the
    // config file, in `load_config` (`Cli::tls_settings_problem`), because
    // either half may come from `[api] tls_cert` / `tls_key`.

    // 17. Disable core dumps if any decryption keys are loaded (D19)
    if has_decrypt_keys(cli) {
        protect_key_material(cli.tls_args.allow_coredump)?;
    }

    // 18. Bound which files the rest of this run can reach.
    //
    // HERE, and not earlier, for two reasons that pull the same way. Landlock
    // needs no privilege, so it does not have to precede the drop. And
    // everything before this point opens things a ruleset would have to grant:
    // libpcap reads `/sys/class/net` to open a device, chroot needs the old
    // root, the keylog is opened while still privileged. Installing after all
    // of it means the ruleset names the paths a CAPTURE needs rather than the
    // paths a startup needs.
    //
    // What this does NOT confine, stated because a sandbox nobody can describe
    // is one nobody can rely on: a Landlock domain applies to the calling
    // thread and to threads created after it. The capture thread was started
    // at step 15 and keeps the access it had. Its remaining work is a read
    // from an already-open ring, so the code that parses hostile bytes — every
    // line of it downstream of the packet channel — is inside the domain, and
    // the thread outside it does no filesystem work at all.
    let sandbox_status = install_path_sandbox(cli, config);
    crate::sandbox::requirement_verdict(sandbox_mode(cli), &sandbox_status)
        .map_err(|refusal| PlanError::new(1, refusal))?;

    // 19. Record what this run asks the kernel for, if asked to.
    //
    // After the path sandbox, and last of all: `log` denies nothing, and
    // `enforce` must not deny a call a later startup step needs, so neither
    // can affect what any other step is allowed to do. Placing it here also means the
    // records describe a CAPTURE — the syscalls a steady-state run makes —
    // rather than the wider set a startup needs, which is the set an allowlist
    // has to cover.
    //
    // A seccomp filter behaves exactly like Landlock unless told otherwise --
    // the calling thread and its future children, not the siblings that
    // already exist -- so `install` passes `SECCOMP_FILTER_FLAG_TSYNC`. Without
    // it the capture thread started at step 15 would stay outside the filter
    // and the instrument would record everything except the thread running
    // libpcap, which is the thread it exists to characterize. Measured, not
    // assumed: `seccomp_child_test` fails if the flag is dropped.
    //
    // `--seccomp enforce` ends the run here when no enforcing filter is in
    // force, exactly as `--sandbox required` does above: a run that asked for
    // a control and did not get one must not capture as if it had.
    let seccomp_status = install_syscall_logging(cli);
    crate::seccomp::requirement_verdict(seccomp_mode(cli), &seccomp_status)
        .map_err(|refusal| PlanError::new(1, refusal))?;
    Ok(())
}

/// What the confinement step hands back: the keylog source opened while
/// privileged, in a build that has one.
#[cfg(feature = "tls")]
type PrivilegedKeylog = Option<crate::capture::keylog_source::KeylogSource>;
/// What the confinement step hands back: nothing, without `tls`.
#[cfg(not(feature = "tls"))]
type PrivilegedKeylog = ();

/// The files the advance read reads: `files`, plus, when the run puts the
/// host's CA bundle out of its own reach (`loses_bundle`: it chroots, or
/// confines itself to the paths it names), the bundle that `pin` finds
/// before that.
///
/// A TLS client with no CA file of its own (`--hep-send-transport tls`
/// without `--hep-tls-ca`, an HTTPS `[vcon_fetch]` store without `ca`) trusts
/// the host's bundle. After a chroot both its lookup and its read ran inside
/// the new root, which normally holds no bundle, and the run stopped with "no
/// system CA bundle found". Inside a path sandbox the read is denied. Any
/// other run keeps reading the bundle when its client is built, as before.
fn advance_read_paths(
    mut files: Vec<std::path::PathBuf>,
    loses_bundle: bool,
    pin: impl FnOnce() -> Option<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    if loses_bundle && let Some(bundle) = pin() {
        files.push(bundle);
    }
    files
}

/// [`advance_read_paths`] for this run: its secret files, and the host's CA
/// bundle when it chroots or asks for a path sandbox.
fn this_runs_advance_read(cli: &Cli, config: &Config) -> Vec<std::path::PathBuf> {
    #[cfg(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api"))]
    let pin = crate::tls_files::pin_host_ca_bundle;
    #[cfg(not(any(feature = "hep", feature = "vcon", feature = "g729", feature = "api")))]
    let pin = || None;
    advance_read_paths(
        secret_file_paths(cli, config),
        effective_chroot(cli, config).is_some()
            || sandbox_mode(cli) != crate::sandbox::SandboxMode::Off,
        pin,
    )
}

/// Read `paths`, THEN run `confine`: the chroot and the privilege drop.
///
/// The order is the point of the function. Every file in `paths` is read
/// while the process still has the credentials and the root it started with;
/// `confine` may then take both away. Reversed, a root-only (0600) file is
/// unreadable by the time it is read, which is OPS-11.
///
/// # Errors
///
/// Whatever `confine` returns. A file that cannot be read is not an error
/// here: it is kept, and reported by the reader that needs it.
fn read_secrets_then_confine<T, E>(
    paths: Vec<std::path::PathBuf>,
    confine: impl FnOnce() -> Result<T, E>,
) -> Result<(crate::secret_files::SecretFiles, T), E> {
    let secrets = crate::secret_files::SecretFiles::read_all(paths);
    let confined = confine()?;
    Ok((secrets, confined))
}

/// One secret or credential file a run names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFile {
    /// The setting that named it: the flag, for a setting with a flag (also
    /// when the value came from its config key), else `[section] key`.
    pub setting: String,
    /// The file, as the setting resolved.
    pub path: std::path::PathBuf,
    /// Whether the run reads it in the advance read before its privilege
    /// drop ([`secret_file_paths`]). The others are read while the run is
    /// planned, which is already before the drop, or by a command that does
    /// not drop.
    pub read_before_drop: bool,
}

/// Every secret or credential file a run names, under the setting that
/// named it.
///
/// One table for two uses: [`secret_file_paths`] reads the
/// `read_before_drop` rows before the privilege drop, and the fleet
/// inventory reports every row's inode and modification time
/// (`output::inventory::SecretFileStamp`), so a rotated key shows across a
/// restart without any value derived from its contents.
///
/// Each path is the setting's resolved value: the flag, else its config key
/// where one exists. A path that this run will not use is harmless here: it is
/// read and never asked for.
///
/// Decided elsewhere, and why:
///
/// - `--hep-auth-file` for `--hep-listen`, `[sip] th_callid_secret_file`,
///   `--archive-password-file` and the vCon signing keys are read while the
///   run is planned, which is already before the drop, so they are listed
///   with `read_before_drop` false. `--hep-auth-file` is read in advance
///   anyway, because the HEP sender and the MCP server read it again after
///   the drop.
/// - `--keylog` and `--keylog-fd` are opened before the drop by
///   `open_privileged_keylog_source`, and a watched keylog is reopened by
///   path later, so it is not read once here. It is not listed: a key log
///   grows while the run reads it, so its inode and time say nothing about a
///   rotation.
/// - `--api-revoked-file` and `--mcp-revoked-file` are re-read whenever they
///   change, so they cannot be read once. `revocation_file_refusal` stops the
///   run when the user it dropped to cannot read one. They hold token ids,
///   not secrets, and are not listed.
/// - `[vcon_fetch]` files (the credential, the decryption key, the client
///   certificate and its key, and the three CA files), which `--api-allow-vcon-fetch` and `--mcp-allow-vcon-fetch`
///   read when the servers start, are read in advance like the others. The
///   credential's permission rule depends on which user reads it, so the
///   advance read keeps each file's owner and mode, and
///   `privilege::read_private_file` judges them as the user the run is by
///   then: the dropped user, who used to open the file itself. The rule
///   accepts and refuses the same files as before; a root-only file is now
///   read. `signer_ca = "system"` names the host's bundle, not a file.
#[must_use]
pub fn secret_files(cli: &Cli, config: &Config) -> Vec<SecretFile> {
    use std::path::PathBuf;
    let (api_cert, api_key) = cli.api_tls_files(config);
    let (mcp_cert, mcp_key) = cli.mcp_tls_files(config);
    let (metrics_cert, metrics_key) = cli.metrics_tls_files(config);
    let (hep_cert, hep_key) = cli.hep_tls_files(config);
    let (hep_ca, hep_extra_ca) = cli.hep_tls_trust(config);
    let fwd = &cli.vcon_forward_args;
    let fetch = &cli.vcon_fetch_args;
    let api_client_ca = cli.api_client_auth(config).ca;
    let mcp_client_ca = cli.mcp_client_auth(config).ca;
    let flag_or_key = |flag: &Option<PathBuf>, key: &Option<PathBuf>| flag.clone().or(key.clone());
    let ca_file = |flag: &Option<PathBuf>, key: &Option<PathBuf>| {
        flag_or_key(flag, key).filter(|p| p.as_os_str() != crate::config::SIGNER_CA_SYSTEM)
    };
    let (opens, opens_keys) = (&cli.capture_args, &config.vcon_input);
    let advance: [(&str, Option<PathBuf>); 36] = [
        (
            "--api-signing-key-file",
            cli.listener_args
                .api_signing_key_file
                .clone()
                .map(PathBuf::from),
        ),
        (
            "--mcp-signing-key-file",
            cli.mcp_args.mcp_signing_key_file.clone().map(PathBuf::from),
        ),
        (
            "--mcp-token-file",
            cli.mcp_args.mcp_token_file.clone().map(PathBuf::from),
        ),
        ("--api-tls-cert", api_cert.map(PathBuf::from)),
        ("--api-tls-key", api_key.map(PathBuf::from)),
        ("--mcp-tls-cert", mcp_cert.map(PathBuf::from)),
        ("--mcp-tls-key", mcp_key.map(PathBuf::from)),
        ("--api-tls-client-ca", api_client_ca.map(PathBuf::from)),
        ("--mcp-tls-client-ca", mcp_client_ca.map(PathBuf::from)),
        ("--metrics-tls-cert", metrics_cert.map(PathBuf::from)),
        ("--metrics-tls-key", metrics_key.map(PathBuf::from)),
        ("--tls-key", cli.tls_args.tls_key.clone().map(PathBuf::from)),
        (
            "--srtp-keys",
            cli.tls_args.srtp_keys.clone().map(PathBuf::from),
        ),
        (
            "--dtls-keylog",
            cli.tls_args.dtls_keylog.clone().map(PathBuf::from),
        ),
        (
            "--metrics-auth-file",
            cli.listener_args.metrics_auth_file.clone(),
        ),
        ("--hep-auth-file", cli.hep_args.hep_auth_file.clone()),
        ("--hep-tls-cert", hep_cert),
        ("--hep-tls-key", hep_key),
        ("--hep-tls-ca", hep_ca),
        ("--hep-tls-extra-ca", hep_extra_ca),
        ("--redact-key-file", cli.output_args.redact_key_file.clone()),
        // The fleet member reads its token after the drop, on its own thread.
        (
            "--fleet-report-token-file",
            cli.listener_args
                .fleet_report_token_file
                .clone()
                .or(config.fleet.report_token_file.clone()),
        ),
        // And what it trusts the center by, and presents to it.
        (
            "--fleet-report-ca-file",
            flag_or_key(
                &cli.listener_args.fleet_report_ca_file,
                &config.fleet.report_ca_file,
            ),
        ),
        (
            "--fleet-report-client-cert-file",
            flag_or_key(
                &cli.listener_args.fleet_report_client_cert_file,
                &config.fleet.report_client_cert_file,
            ),
        ),
        (
            "--fleet-report-client-key-file",
            flag_or_key(
                &cli.listener_args.fleet_report_client_key_file,
                &config.fleet.report_client_key_file,
            ),
        ),
        // And its spool key, which seals the call records that wait.
        (
            "[fleet] spool_key_file",
            config.fleet.spool_key_file.clone(),
        ),
        // `--api-allow-vcon-fetch` and `--mcp-allow-vcon-fetch` build their
        // fetcher when the servers start, after the drop.
        (
            "--vcon-fetch-auth-file",
            flag_or_key(&fetch.vcon_fetch_auth_file, &config.vcon_fetch.auth_file),
        ),
        (
            "--vcon-fetch-decrypt-key",
            flag_or_key(
                &fetch.vcon_fetch_decrypt_key,
                &config.vcon_fetch.decrypt_key,
            ),
        ),
        (
            "--vcon-fetch-ca",
            flag_or_key(&fetch.vcon_fetch_ca, &config.vcon_fetch.ca),
        ),
        (
            "--vcon-fetch-extra-ca",
            flag_or_key(&fetch.vcon_fetch_extra_ca, &config.vcon_fetch.extra_ca),
        ),
        (
            "--vcon-fetch-client-cert",
            flag_or_key(
                &fetch.vcon_fetch_client_cert,
                &config.vcon_fetch.client_cert,
            ),
        ),
        (
            "--vcon-fetch-client-key",
            flag_or_key(&fetch.vcon_fetch_client_key, &config.vcon_fetch.client_key),
        ),
        (
            "--vcon-fetch-signer-ca",
            ca_file(&fetch.vcon_fetch_signer_ca, &config.vcon_fetch.signer_ca),
        ),
        // Read when the first container is, which an MCP tool can open long
        // after the drop.
        ("--vcon-key", flag_or_key(&opens.vcon_key, &opens_keys.key)),
        (
            "--vcon-signer-ca",
            ca_file(&opens.vcon_signer_ca, &opens_keys.signer_ca),
        ),
        (
            "--vcon-x5u-ca",
            ca_file(&opens.vcon_x5u_ca, &opens_keys.x5u_ca),
        ),
    ];
    let planned: [(&str, Option<PathBuf>); 8] = [
        (
            "--archive-password-file",
            cli.archive_args.archive_password_file.clone(),
        ),
        (
            "[sip] th_callid_secret_file",
            config.sip.th_callid_secret_file.clone(),
        ),
        (
            "--vcon-forward-auth-file",
            flag_or_key(&fwd.vcon_forward_auth_file, &config.vcon_forward.auth_file),
        ),
        (
            "--vcon-forward-client-cert",
            flag_or_key(
                &fwd.vcon_forward_client_cert,
                &config.vcon_forward.client_cert,
            ),
        ),
        (
            "--vcon-forward-client-key",
            flag_or_key(
                &fwd.vcon_forward_client_key,
                &config.vcon_forward.client_key,
            ),
        ),
        (
            "--vcon-forward-scitt-auth-file",
            flag_or_key(
                &fwd.vcon_forward_scitt_auth_file,
                &config.vcon_forward.scitt_auth_file,
            ),
        ),
        (
            "--vcon-forward-scitt-sign-key",
            flag_or_key(
                &fwd.vcon_forward_scitt_sign_key,
                &config.vcon_forward.scitt_sign_key,
            ),
        ),
        ("[vcon] sign_key", config.vcon.sign_key.clone()),
    ];
    let rules = config.vcon.rule.iter().filter_map(|r| {
        r.sign_key
            .clone()
            .map(|p| (format!("[[vcon.rule]] {} sign_key", r.name), p))
    });
    let enrich = config.vcon.enrich.iter().filter_map(|e| {
        e.auth_file
            .clone()
            .map(|p| (format!("[[vcon.enrich]] {} auth_file", e.name), p))
    });
    let row = |read_before_drop: bool| {
        move |(setting, path): (&str, Option<PathBuf>)| {
            path.map(|path| SecretFile {
                setting: setting.to_string(),
                path,
                read_before_drop,
            })
        }
    };
    advance
        .into_iter()
        .filter_map(row(true))
        .chain(planned.into_iter().filter_map(row(false)))
        .chain(rules.chain(enrich).map(|(setting, path)| SecretFile {
            setting,
            path,
            read_before_drop: false,
        }))
        .collect()
}

/// Every secret or credential file a run reads once, at startup, and so
/// reads before its privilege drop: the `read_before_drop` rows of
/// [`secret_files`], whose notes say why each file is or is not one.
#[must_use]
pub fn secret_file_paths(cli: &Cli, config: &Config) -> Vec<std::path::PathBuf> {
    secret_files(cli, config)
        .into_iter()
        .filter(|f| f.read_before_drop)
        .map(|f| f.path)
        .collect()
}

/// Stop the run when this process, as the user it now runs as, cannot read a
/// configured `--api-revoked-file` or `--mcp-revoked-file`.
///
/// # Errors
///
/// Exit code 2, naming the flag, the path and the reason.
fn revocation_file_refusal(cli: &Cli) -> Result<(), PlanError> {
    let lists = [
        (
            "--api-revoked-file",
            cli.listener_args.api_revoked_file.as_deref(),
        ),
        (
            "--mcp-revoked-file",
            cli.mcp_args.mcp_revoked_file.as_deref(),
        ),
    ];
    for (flag, path) in lists {
        let Some(path) = path else { continue };
        let opened = std::fs::File::open(path).map(drop);
        if let Some(refusal) = revocation_refusal(flag, path, privilege::dropped_to(), &opened) {
            return Err(PlanError::new(2, refusal));
        }
    }
    Ok(())
}

/// The refusal for a revocation list that `open` could not open, or `None`.
///
/// A missing file is accepted, as it always was: no list yet means nothing is
/// revoked. Any other failure is refused, because the verifier reads a list it
/// cannot open as empty, and a revoked token would then be accepted.
fn revocation_refusal(
    flag: &str,
    path: &str,
    dropped_to: Option<&str>,
    open: &std::io::Result<()>,
) -> Option<String> {
    let e = open.as_ref().err()?;
    if e.kind() == std::io::ErrorKind::NotFound {
        return None;
    }
    let who = dropped_to.map_or_else(
        || "this process".to_string(),
        |user| format!("user '{user}', which this run dropped privileges to,"),
    );
    Some(format!(
        "{flag} '{path}': {e}. {who} cannot read it, and sipnab refuses \
         every token until it has read the list once. Make it readable by that \
         user (for example root:<its group> 0640)"
    ))
}

/// Keep loaded key material out of core files and swap.
///
/// Core dumps are disabled unless `--allow-coredump` was given. Memory is
/// locked either way, and reported either way, because a low RLIMIT_MEMLOCK
/// is common and an operator who is told nothing cannot tell a locked run
/// from an unlocked one. A failed lock is not fatal -- see
/// `privilege::lock_key_memory`.
///
/// # Errors
///
/// Exit code 1 when core dumps cannot be disabled.
fn protect_key_material(allow_coredump: bool) -> Result<(), PlanError> {
    apply_core_dump_policy(allow_coredump)?;
    lock_key_memory_and_report();
    Ok(())
}

/// Disable core dumps unless `--allow-coredump` was given.
///
/// # Errors
///
/// Exit code 1 when core dumps cannot be disabled.
fn apply_core_dump_policy(allow_coredump: bool) -> Result<(), PlanError> {
    if !allow_coredump {
        privilege::disable_core_dumps()
            .map_err(|e| PlanError::new(1, format!("Failed to disable core dumps: {e}")))?;
    }
    Ok(())
}

/// Which optional subsystems a build carries, for [`uncompiled_flag`].
#[derive(Debug, Clone, Copy)]
struct Compiled {
    /// The `mcp` feature: the MCP server.
    mcp: bool,
    /// The `mcp-http` feature: MCP over HTTP (`--mcp-transport http`).
    mcp_http: bool,
    /// The `hep` feature: HEP send, listen and parse.
    hep: bool,
    /// The `tls` feature: TLS and SRTP decryption.
    tls: bool,
    /// The `api` feature: the REST API server.
    api: bool,
}

impl Compiled {
    /// This build.
    const THIS_BUILD: Self = Self {
        mcp: cfg!(feature = "mcp"),
        mcp_http: cfg!(feature = "mcp-http"),
        hep: cfg!(feature = "hep"),
        tls: cfg!(feature = "tls"),
        api: cfg!(feature = "api"),
    };
}

/// One flag a build without its feature refuses: whether this run gave it,
/// with the feature absent, and the refusal [`report_uncompiled`] prints.
///
/// A function rather than a bare tuple so `tests/error_reference_test.rs`
/// reads each refusal off its call, as it reads an `error!`.
const fn uncompiled_when(refused: bool, message: &'static str) -> (bool, &'static str) {
    (refused, message)
}

/// The refusal for a flag whose feature `compiled` lacks, or `None`.
///
/// Every flag the run itself uses is checked here, once, before any capture
/// device is opened: a refused flag must not first read the input, open a
/// device, chroot or drop privileges. The first that applies is the one
/// reported. The one-shot commands (`--mint-token`, the vCon commands) refuse
/// in their own handlers, which run before any capture is planned.
///
/// # Arguments
///
/// * `compiled` — the features to judge against; [`Compiled::THIS_BUILD`]
///   outside the tests.
fn uncompiled_flag(cli: &Cli, config: &Config, compiled: Compiled) -> Option<&'static str> {
    let (no_mcp, no_hep, no_tls, no_api) =
        (!compiled.mcp, !compiled.hep, !compiled.tls, !compiled.api);
    let tls = &cli.tls_args;
    let listener = &cli.listener_args;
    let gates: [(bool, &str); 19] = [
        uncompiled_when(
            no_mcp && cli.mcp_args.mcp,
            "--mcp requires the 'mcp' feature (not compiled in)",
        ),
        uncompiled_when(
            !compiled.mcp_http
                && cli.mcp_args.mcp
                && matches!(cli.mcp_args.mcp_transport, crate::cli::McpTransport::Http),
            "--mcp-transport http requires the mcp-http feature; rebuild with \
             --features mcp-http (or full).",
        ),
        uncompiled_when(
            no_hep && cli.hep_args.hep_listen.is_some(),
            "--hep-listen requires the 'hep' feature (not compiled in)",
        ),
        uncompiled_when(
            no_hep && cli.hep_args.hep_listen.is_none() && cli.hep_listen(config).is_some(),
            "[hep] listen in the config file requires the 'hep' feature (not compiled in)",
        ),
        uncompiled_when(
            no_tls && tls.keylog_fd.is_some(),
            "--keylog-fd requires the 'tls' feature (not compiled in)",
        ),
        uncompiled_when(
            no_hep && cli.hep_args.hep_send.is_some(),
            "HEP support requires --features hep",
        ),
        uncompiled_when(
            no_hep && cli.hep_parse(config),
            "HEP support requires --features hep",
        ),
        uncompiled_when(
            no_tls && tls.tls_key.is_some(),
            "--tls-key requires the 'tls' feature (not compiled in)",
        ),
        uncompiled_when(
            no_tls && tls.keylog.is_some(),
            "--keylog requires the 'tls' feature (not compiled in)",
        ),
        uncompiled_when(
            no_tls && tls.keylog_watch,
            "--keylog-watch requires the 'tls' feature (not compiled in)",
        ),
        uncompiled_when(
            no_tls && tls.srtp_keys.is_some(),
            "--srtp-keys requires the 'tls' feature (not compiled in)",
        ),
        uncompiled_when(
            no_api && listener.api.is_some(),
            "--api requires the 'api' feature (not compiled in)",
        ),
        uncompiled_when(
            no_api && listener.api_console == Some(true),
            "--api-console requires the 'api' feature (not compiled in)",
        ),
        uncompiled_when(
            no_api && listener.api_key.is_some(),
            "--api-key requires the 'api' feature (not compiled in)",
        ),
        uncompiled_when(
            no_api && listener.api_tls_cert.is_some(),
            "--api-tls-cert requires the 'api' feature (not compiled in)",
        ),
        uncompiled_when(
            no_api && listener.api_tls_key.is_some(),
            "--api-tls-key requires the 'api' feature (not compiled in)",
        ),
        uncompiled_when(
            no_api && listener.api_tls_client_ca.is_some(),
            "--api-tls-client-ca requires the 'api' feature (not compiled in)",
        ),
        uncompiled_when(
            no_api && listener.api_tls_client_auth.is_some(),
            "--api-tls-client-auth requires the 'api' feature (not compiled in)",
        ),
        uncompiled_when(
            no_tls && tls.dtls_keylog.is_some(),
            "--dtls-keylog requires the 'tls' feature (not compiled in)",
        ),
    ];
    gates
        .into_iter()
        .find_map(|(refused, message)| refused.then_some(message))
}

/// Print the refusal of a flag whose feature this build lacks, and return
/// its exit code, 2.
///
/// Every such refusal goes through here: the launch check
/// ([`uncompiled_flag`]), the one-shot commands and `--vcon-validate`. The
/// line goes to `out` (stderr, everywhere but the tests) and never through
/// `tracing`: the refusal decides the exit code, so `SIPNAB_LOG=off` must not
/// hide it, and a log line beside it would print it twice.
pub(crate) fn report_uncompiled(out: &mut dyn std::io::Write, message: &str) -> i32 {
    // As `stderr_line!`: a stderr that cannot be written leaves nothing else
    // to tell, and the exit code still says the run was refused.
    let _ = writeln!(out, "{message}");
    2
}

/// Refuse, before the first packet, an output the run would create later and
/// the user it now runs as cannot create.
///
/// Called right after the privilege drop. `-O` is opened on the first packet,
/// `--export-vcon-dir` and `--vcon-out` when a call ends or at the end of the
/// run, and `--redact-map` at the end. Without this check a run dropped to
/// `nobody` read packets until the first of those moments and then exited 1;
/// with it the same refusal, worded the same way, ends the run at startup.
/// Each output keeps being created after the drop, by the drop user, as
/// documented: this only asks the kernel whether that user could.
///
/// # Errors
///
/// The first output that cannot be created, with exit code 1 (an I/O error
/// in the exit-code table), described by
/// [`crate::capture::writer::describe_output_error`].
fn unwritable_output_refusal(cli: &Cli) -> Result<(), PlanError> {
    use crate::capture::writer::{OutputKind, check_output_creatable, describe_output_error};
    let o = &cli.output_args;
    let outputs: [(Option<std::path::PathBuf>, OutputKind, &str); 6] = [
        (
            cli.capture_args.save_calls.clone(),
            OutputKind::File,
            "Failed to create output file",
        ),
        (
            cli.capture_args
                .output
                .as_deref()
                .map(std::path::PathBuf::from),
            OutputKind::File,
            "Failed to create output file",
        ),
        (
            o.export_vcon_dir.clone(),
            OutputKind::Dir,
            "Could not create the vCon directory",
        ),
        (
            cli.call_query_args.export_mermaid_dir.clone(),
            OutputKind::Dir,
            "Could not create --export-mermaid-dir",
        ),
        (
            o.vcon_out.clone(),
            OutputKind::ReplacedFile,
            "Could not write --vcon-out",
        ),
        (
            o.redact_map.clone(),
            OutputKind::NewFile,
            "Could not create --redact-map",
        ),
    ];
    for (path, kind, what) in outputs {
        let Some(path) = path else { continue };
        if let Err(e) = check_output_creatable(&path, kind) {
            let err = anyhow::Error::from(e).context(format!("{what} '{}'", path.display()));
            return Err(PlanError::new(
                1,
                describe_output_error(&err, privilege::dropped_to()),
            ));
        }
    }
    Ok(())
}

/// Whether this run loads decryption keys into process memory.
///
/// `--keylog-fd` counts: the secrets arrive over a pipe instead of from a
/// path, but they land in the same process memory, so a core file would
/// expose exactly what core dumps are disabled to protect.
fn has_decrypt_keys(cli: &Cli) -> bool {
    cli.tls_args.tls_key.is_some()
        || cli.tls_args.keylog.is_some()
        || cli.tls_args.keylog_fd.is_some()
        || cli.tls_args.srtp_keys.is_some()
        || cli.tls_args.dtls_keylog.is_some()
}

/// Lock key material into RAM and say whether it worked.
fn lock_key_memory_and_report() {
    match privilege::lock_key_memory() {
        privilege::MemoryLock::Locked => {
            tracing::info!(
                "Key material locked into RAM (decryption active); it cannot reach swap"
            );
        }
        privilege::MemoryLock::Unlocked(reason) => {
            tracing::warn!("Key material is NOT locked into RAM: {reason}");
        }
    }
}

/// The capture source when none was planned: the default network interface.
///
/// # Side effects
///
/// Exits the process (code 1) when no device can be found, naming the
/// devices that exist.
fn auto_detect_source() -> CaptureSource {
    match capture::device::find_default_device() {
        Ok(device) => {
            tracing::info!("Auto-detected capture device: {}", device);
            CaptureSource::Live { device }
        }
        Err(e) => {
            let devices = capture::device::list_devices();
            if devices.is_empty() {
                tracing::error!(
                    "No capture device found. Use -d <device> or -I <file>\n  \
                     Try: sudo sipnab"
                );
            } else {
                tracing::error!(
                    "{}\n  Available devices: {}\n  Try: sipnab -d {}",
                    e,
                    devices.join(", "),
                    devices[0]
                );
            }
            crate::capture::archive::release_run_and_exit(1);
        }
    }
}

/// The running capture thread and its packet receiver, held together until
/// `launch` hands them over, so every startup failure after the thread
/// started stops it the same way.
struct StartedCapture {
    /// Capture-thread handle.
    handle: capture::CaptureHandle,
    /// Receiving side of the packet channel.
    rx: capture::channel::PacketRx,
}

impl StartedCapture {
    /// Report `failure`, stop and join the capture thread, then exit the
    /// process with the failure's code.
    fn abort(self, failure: PlanError) -> ! {
        failure.exit_after(|| capture::stop_and_join(self.handle, self.rx))
    }
}

/// Runtime BPF-filter re-apply, for the one kind of source that supports it.
///
/// Available on a single or fanout LIVE device only (not `--multi-device`, not
/// a file/uprobe/HEP source). The shared control is built just for that case;
/// elsewhere the TUI shows the editor as validate-only rather than pretending
/// an apply that no loop would run.
struct RuntimeReconfigure {
    /// The control the TUI stamps a new filter on.
    control: std::sync::Arc<crate::capture::reconfigure::FilterControl>,
    /// The capture loop's end: the same control and the outcome sender.
    handle: crate::capture::reconfigure::ReconfigureHandle,
    /// Where the TUI reads install outcomes.
    outcomes: crossbeam_channel::Receiver<crate::capture::reconfigure::FilterApplyOutcome>,
}

impl RuntimeReconfigure {
    /// The reconfigure parts for `source`, or `None` where a runtime re-apply
    /// is not wired.
    fn for_source(cli: &Cli, source: &CaptureSource) -> Option<Self> {
        if cli.capture_args.multi_device || !matches!(source, CaptureSource::Live { .. }) {
            return None;
        }
        let control = std::sync::Arc::new(crate::capture::reconfigure::FilterControl::new());
        let (otx, orx) = crossbeam_channel::unbounded();
        let handle = crate::capture::reconfigure::ReconfigureHandle {
            control: std::sync::Arc::clone(&control),
            outcomes: otx,
        };
        Some(Self {
            control,
            handle,
            outcomes: orx,
        })
    }
}

/// The TUI's ends of a [`RuntimeReconfigure`]: the control and the outcome
/// receiver, both `Some` or both `None`.
type ReconfigureEnds = (
    Option<std::sync::Arc<crate::capture::reconfigure::FilterControl>>,
    Option<crossbeam_channel::Receiver<crate::capture::reconfigure::FilterApplyOutcome>>,
);

/// Create the packet channel, start the capture thread, and wait for it to
/// confirm its source is open.
///
/// # Returns
///
/// The started capture, and the TUI's ends of the runtime reconfigure.
///
/// # Side effects
///
/// Exits the process when the thread cannot start (code 1, or 2 for
/// `--multi-device` without a live device) or its source does not open
/// (code 1).
fn start_capture_thread(
    cli: &Cli,
    source: CaptureSource,
    capture_config: &CaptureConfig,
    reconfigure: Option<RuntimeReconfigure>,
) -> (StartedCapture, ReconfigureEnds) {
    // 14. Create the packet channel: a capped, auto-shrinking queue. Occupancy
    //     grows under load up to the cap and the (unbounded) storage frees its
    //     segments when idle. Capacity is derived from the memory budget.
    //
    //     A file source gets the batched shape: its reader sends whole batches
    //     (one channel item per FILE_BATCH packets), so the slot pool is
    //     divided to keep the in-flight PACKET bound the capacity names. A
    //     live source keeps per-packet slots — its packets must be visible
    //     the moment they arrive, so nothing batches them.
    let capacity = capture_config.channel_capacity();
    let (tx, rx) = match &source {
        CaptureSource::File { .. } => capture::channel::packet_channel_batched(capacity),
        _ => capture::channel::packet_channel(capacity),
    };

    // 15. Start the capture thread (multi-device aware).
    //     Use a rendezvous channel so the capture thread can signal that the
    //     device/file/socket is open before we drop privileges.
    let (ready_tx, ready_rx) = crossbeam_channel::bounded::<Result<(), String>>(1);

    let (ends, reconfigure_handle): (ReconfigureEnds, _) = match reconfigure {
        Some(r) => ((Some(r.control), Some(r.outcomes)), Some(r.handle)),
        None => ((None, None), None),
    };

    let handle = match spawn_capture_thread(
        cli,
        source,
        capture_config,
        CaptureChannels {
            tx,
            ready_tx,
            reconfigure: reconfigure_handle,
        },
    ) {
        Ok(h) => h,
        Err(e) => e.exit(),
    };
    let capture = StartedCapture { handle, rx };

    // 15a. Wait for the capture thread to confirm the device/file/socket is open.
    //      This must happen BEFORE privilege drop so we don't lose CAP_NET_RAW.
    match ready_rx.recv() {
        Ok(Ok(())) => {
            tracing::debug!("Capture source opened successfully");
        }
        Ok(Err(e)) => {
            let message = capture_open_failure(&e, &capture.handle.source);
            capture.abort(PlanError::new(1, message));
        }
        Err(_) => capture.abort(PlanError::new(
            1,
            "Capture thread exited before signaling ready".to_string(),
        )),
    }
    (capture, ends)
}

/// The capture thread's ends of its channels.
struct CaptureChannels {
    /// Where the thread sends packets.
    tx: capture::channel::PacketTx,
    /// Where the thread reports that its source opened, or why not.
    ready_tx: crossbeam_channel::Sender<Result<(), String>>,
    /// The runtime reconfigure the thread's loop polls, when wired.
    reconfigure: Option<crate::capture::reconfigure::ReconfigureHandle>,
}

/// Spawn the capture thread for `source` (multi-device aware).
///
/// # Errors
///
/// Exit code 2 for `--multi-device` without a live device; exit code 1 when
/// the thread cannot start.
fn spawn_capture_thread(
    cli: &Cli,
    source: CaptureSource,
    capture_config: &CaptureConfig,
    channels: CaptureChannels,
) -> Result<capture::CaptureHandle, PlanError> {
    if !cli.capture_args.multi_device {
        return capture::start_capture(
            source,
            capture_config.clone(),
            channels.tx,
            Some(channels.ready_tx),
            channels.reconfigure,
        )
        .map_err(|e| PlanError::new(1, format!("Failed to start capture: {e}")));
    }
    let CaptureSource::Live { device } = &source else {
        return Err(PlanError::arg(
            "--multi-device requires a live capture device (-d)".to_string(),
        ));
    };
    capture::start_multi_capture(
        device,
        capture_config.clone(),
        channels.tx,
        Some(channels.ready_tx),
    )
    .map_err(|e| PlanError::new(1, format!("Failed to start multi-device capture: {e}")))
}

/// What to say when the capture source failed to open with `e`.
///
/// A permission error names what to grant capture rights on and how; any
/// other failure is reported as it came.
fn capture_open_failure(e: &str, source: &CaptureSource) -> String {
    capture_open_failure_in(e, source, &CaptureEnvironment::of_this_process())
}

/// [`capture_open_failure`] for a process in `env`.
///
/// The permission hint names the cause `env` shows, because the general
/// remedies do not work everywhere: under NoNewPrivs (systemd
/// `NoNewPrivileges=yes`, a container's `no-new-privileges`) the kernel
/// ignores file capabilities and set-user-ID, so `--setup-caps`, `setcap`
/// and `sudo` all leave the capture refused; and `CAP_NET_RAW` missing from
/// the bounding set cannot be gained by anything inside the process. Where
/// `env` shows neither, the general hint stands, with the container-side
/// grant in front when the process runs in a container.
fn capture_open_failure_in(e: &str, source: &CaptureSource, env: &CaptureEnvironment) -> String {
    if !crate::capture::live::is_permission_error(e) {
        return format!("Capture source failed to open: {e}");
    }
    if matches!(source, CaptureSource::Uprobe { .. }) {
        return tls_probe_permission_hint(env);
    }
    let target = permission_denied_target(source);
    let mut causes = Vec::new();
    if env.net_raw_outside_bounding {
        causes.push(format!(
            "CAP_NET_RAW is not in this process's capability bounding set{}, so \
             nothing inside it (setcap, sudo, root) can gain it. Add it where the \
             process is started:\n  \
             # a container:\n  \
             docker run --cap-add=NET_RAW <image>\n  \
             # a systemd unit:\n  \
             CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN",
            env.container
                .as_deref()
                .map(|marker| format!(" (container: {marker})"))
                .unwrap_or_default(),
        ));
    }
    if env.no_new_privs {
        causes.push(
            "This process runs with NoNewPrivs set (systemd NoNewPrivileges=yes, or \
             a container started with no-new-privileges), so the kernel ignores file \
             capabilities and set-user-ID: sipnab --setup-caps, setcap and sudo \
             cannot take effect. Grant the capabilities to the process instead:\n  \
             # a systemd unit:\n  \
             AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN\n  \
             CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN\n  \
             # or start it as root"
                .to_string(),
        );
    }
    if !causes.is_empty() {
        return format!("Permission denied on '{target}'. {}", causes.join("\n"));
    }
    if let Some(marker) = env.container.as_deref() {
        return format!(
            "Permission denied on '{target}'. This process runs in a container \
             ({marker}) as a user that holds no capture capability. In a \
             container a non-root user gets a capability only through file \
             capabilities on the binary (cap_net_raw,cap_net_admin+p), which the \
             sipnab image's binary carries and this one does not. Run that \
             image, or start this container as root with the capabilities \
             granted. sipnab drops to nobody once the capture is open:\n  \
             docker run --user root --cap-add=NET_RAW --cap-add=NET_ADMIN <image>"
        );
    }
    format!(
        "Permission denied on '{target}'. Grant capture capabilities once \
         (Linux), then re-run without sudo:\n  \
         sipnab --setup-caps\n  \
         # or run this invocation under sudo:\n  \
         sudo sipnab\n  \
         # equivalent manual step:\n  \
         sudo setcap cap_net_raw,cap_net_admin+ep $(which sipnab)"
    )
}

/// The permission hint for a `--uprobe-tls` run in `env`.
///
/// Attaching a probe needs root. The interface hint does not apply: the
/// capabilities `--setup-caps` and `setcap` grant (`cap_net_raw`,
/// `cap_net_admin`) open a capture on an interface and do not let a process
/// attach a probe. Under NoNewPrivs `sudo` cannot take effect either, so the
/// hint then says to start the process as root.
fn tls_probe_permission_hint(env: &CaptureEnvironment) -> String {
    const HEAD: &str = "Permission denied attaching TLS probes (--uprobe-tls). \
         Attaching a probe needs root: the capabilities that sipnab --setup-caps \
         grants (cap_net_raw, cap_net_admin) do not cover it.";
    if env.no_new_privs {
        return format!(
            "{HEAD} This process runs with NoNewPrivs set (systemd \
             NoNewPrivileges=yes, or a container started with no-new-privileges), \
             so sudo cannot take effect. Start the process as root."
        );
    }
    format!(
        "{HEAD} Run this invocation as root:\n  \
         sudo sipnab -N --uprobe-tls"
    )
}

/// What this process's own state says about why it may not capture: the
/// inputs of [`capture_open_failure_in`]'s hint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CaptureEnvironment {
    /// `NoNewPrivs: 1` in `/proc/self/status`.
    no_new_privs: bool,
    /// `CAP_NET_RAW` is missing from the `CapBnd` bounding set; `false` when
    /// the set holds it or cannot be read.
    ///
    /// `CAP_NET_RAW` alone: it is what opening a capture needs. Docker's
    /// default bounding set has no `CAP_NET_ADMIN`, and root captures on
    /// `lo` in such a container, so its absence is not a cause.
    net_raw_outside_bounding: bool,
    /// The container marker found ([`container_marker`]), if any.
    container: Option<String>,
}

/// `CAP_NET_RAW`'s bit in a `/proc/<pid>/status` capability mask
/// (`linux/capability.h`).
const CAP_NET_RAW_BIT: u32 = 13;

impl CaptureEnvironment {
    /// The environment a `/proc/self/status` text and a container marker
    /// describe.
    ///
    /// A missing or unreadable line claims nothing: no `NoNewPrivs` line is
    /// not NoNewPrivs, and a `CapBnd` that is not hexadecimal names no
    /// missing capability, so the hint is never built from a guess.
    ///
    /// # Arguments
    ///
    /// * `status` — the text of `/proc/self/status`, `None` when it could not
    ///   be read.
    /// * `container` — the container marker found, if any.
    fn from_status(status: Option<&str>, container: Option<String>) -> Self {
        let field = |name: &str| {
            status?
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
                .map(str::trim)
        };
        let no_new_privs = field("NoNewPrivs") == Some("1");
        let net_raw_outside_bounding = field("CapBnd")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .is_some_and(|bounding| bounding & (1u64 << CAP_NET_RAW_BIT) == 0);
        Self {
            no_new_privs,
            net_raw_outside_bounding,
            container,
        }
    }

    /// The environment of this process.
    ///
    /// # Side effects
    ///
    /// Reads `/proc/self/status` as the process started
    /// ([`crate::privilege::status_before_block`]: sipnab sets `NoNewPrivs`
    /// on itself before the capture opens), checks for `/.dockerenv` and
    /// `/run/.containerenv`, and reads the `container` environment variable.
    fn of_this_process() -> Self {
        let status = crate::privilege::status_before_block();
        let marker = container_marker(
            std::path::Path::new("/.dockerenv").exists(),
            std::path::Path::new("/run/.containerenv").exists(),
            std::env::var_os("container").as_deref(),
        );
        Self::from_status(status.as_deref(), marker)
    }
}

/// The marker that shows this process runs in a container, as the hint
/// names it, or `None`.
///
/// # Arguments
///
/// * `dockerenv` — whether `/.dockerenv` exists (Docker).
/// * `containerenv` — whether `/run/.containerenv` exists (Podman).
/// * `container_var` — the `container` environment variable, which Podman,
///   LXC and systemd-nspawn set; an empty value is not a marker.
fn container_marker(
    dockerenv: bool,
    containerenv: bool,
    container_var: Option<&std::ffi::OsStr>,
) -> Option<String> {
    if dockerenv {
        return Some("/.dockerenv".to_string());
    }
    if containerenv {
        return Some("/run/.containerenv".to_string());
    }
    container_var
        .filter(|v| !v.is_empty())
        .map(|v| format!("container={}", v.to_string_lossy()))
}

/// What a permission-denied message names as the thing to grant capture
/// rights on.
///
/// A composite names its INTERFACE members only. The message tells the
/// operator which device to grant capture rights on, and a HEP listener needs
/// none — naming it would send them to run `setcap` for a UDP socket that
/// opened fine.
fn permission_denied_target(source: &CaptureSource) -> String {
    match source {
        CaptureSource::Live { device } => device.clone(),
        CaptureSource::Composite(members) => {
            let devices: Vec<&str> = members
                .iter()
                .filter_map(|m| match m {
                    CaptureSource::Live { device } => Some(device.as_str()),
                    _ => None,
                })
                .collect();
            if devices.is_empty() {
                source.label()
            } else {
                devices.join(", ")
            }
        }
        _ => "capture source".to_string(),
    }
}

/// The permit to start the scanner-kill worker with, or `None` when this run
/// starts none.
///
/// A worker runs in batch mode, when the defense is wanted, and only with a
/// transmit permit. Reading a capture file grants no transmit permit, so no
/// worker is started and no raw socket is opened -- which also keeps
/// `--kill-spoof raw -I file.pcap` from failing the run over a socket it was
/// never going to use. The operator has already been told (in `plan`) that the
/// kill response is off for this run. Debug-level here: one warning per run,
/// not one per decision point.
fn kill_worker_permit(
    cli: &Cli,
    config: &Config,
    mode: &RunMode,
    transmit_permit: Option<TransmitPermit>,
) -> Option<TransmitPermit> {
    if !(matches!(mode, RunMode::Batch) && kill_worker_wanted(cli, config)) {
        return None;
    }
    if transmit_permit.is_none() {
        tracing::debug!("Scanner-kill: offline run, not starting a worker process");
    }
    transmit_permit
}

/// Open the scanner-kill raw socket when `--kill-spoof` permits one.
///
/// # Errors
///
/// Exit code 1 when `--kill-spoof raw` demands the socket and it cannot be
/// opened. Under the default the failure is a warning and the worker falls
/// back to an ephemeral source port.
fn open_raw_kill_socket(
    cli: &Cli,
    permit: &TransmitPermit,
) -> Result<Option<crate::process_isolation::RawKillSocket>, PlanError> {
    if cli.security_args.kill_spoof == crate::cli::KillSpoof::Ephemeral {
        return Ok(None);
    }
    match crate::process_isolation::RawKillSocket::open(permit) {
        Ok(sock) => {
            tracing::info!("Scanner-kill: source-spoofing enabled (raw socket)");
            Ok(Some(sock))
        }
        Err(e) if cli.security_args.kill_spoof == crate::cli::KillSpoof::Raw => {
            Err(PlanError::new(
                1,
                format!(
                    "--kill-spoof raw requires a raw socket but it could not be opened: {e}. \
                     Grant CAP_NET_RAW (sipnab --setup-caps / run under sudo) or use \
                     --kill-spoof ephemeral."
                ),
            ))
        }
        Err(e) => {
            tracing::warn!(
                "Scanner-kill: raw socket unavailable ({e}); falling back to ephemeral \
                 source port. Kill responses will come from sipnab's own port."
            );
            Ok(None)
        }
    }
}

/// What the run asked for, as the seccomp module models it.
fn seccomp_mode(cli: &Cli) -> crate::seccomp::SeccompMode {
    match cli.security_args.seccomp.unwrap_or_default() {
        crate::cli::SeccompModeArg::Off => crate::seccomp::SeccompMode::Off,
        crate::cli::SeccompModeArg::Log => crate::seccomp::SeccompMode::Log,
        crate::cli::SeccompModeArg::Enforce => crate::seccomp::SeccompMode::Enforce,
    }
}

/// Install the logging filter and report what happened, either way.
///
/// Never fatal, in any mode. There is no `required` here because there is
/// nothing to require: a filter that allows every call protects nothing, so
/// refusing to capture without one would trade a real capture for a placebo.
/// The refusal an operator can ask for is `--sandbox required`, which governs
/// a control that actually denies.
fn install_syscall_logging(cli: &Cli) -> crate::seccomp::SeccompStatus {
    let mode = seccomp_mode(cli);
    if mode == crate::seccomp::SeccompMode::Off {
        return crate::seccomp::SeccompStatus::Disabled;
    }
    let status = crate::seccomp::install(mode);
    let line = crate::seccomp::startup_line(&status);
    // `warn` in BOTH arms, and that is not a copy-paste slip. A run that is
    // logging every syscall is a run flooding the kernel log, which an
    // operator has to be told about as loudly as a run that failed to.
    tracing::warn!("{line}");
    status
}

/// What the run asked for, as the sandbox module models it.
fn sandbox_mode(cli: &Cli) -> crate::sandbox::SandboxMode {
    cli.security_args.sandbox.unwrap_or_default().into()
}

/// Collect the paths this run needs, install the ruleset, and report either
/// way.
///
/// Reporting is not optional. A sandbox that quietly did not install looks
/// exactly like one that did, so the line goes out whenever a sandbox was
/// asked for -- at `info` when it is in force, at `warn` when it is not,
/// because the second is the one an operator must not scroll past.
fn install_path_sandbox(cli: &Cli, config: &Config) -> crate::sandbox::LandlockStatus {
    use crate::app::run_paths;
    let mode = sandbox_mode(cli);
    if mode == crate::sandbox::SandboxMode::Off {
        return crate::sandbox::LandlockStatus::Disabled;
    }
    // A kernel that cannot confine the run gets nothing prepared for it.
    let status = match crate::sandbox::kernel_abi() {
        Ok(_) => confine_to_named_paths(cli, config),
        Err(status) => status,
    };
    let line = crate::sandbox::startup_line(&status);
    if status.is_enforced() {
        tracing::info!("{line}");
        let programs = run_paths::programs(cli, config);
        if !programs.is_empty() {
            tracing::warn!(
                "the path sandbox lets this run start no other program, so these cannot run: {}",
                programs.join(", ")
            );
        }
    } else {
        tracing::warn!("{line}");
    }
    status
}

/// Prepare what the ruleset must name, then install it.
///
/// # Side effects
///
/// Creates the directories the run's writers would create later, and one for
/// the archives it may unpack, since a rule needs a directory that exists.
/// Confines this thread and those it starts from here on.
fn confine_to_named_paths(cli: &Cli, config: &Config) -> crate::sandbox::LandlockStatus {
    use crate::app::run_paths;
    // `--seccomp enforce` reads its allowlist AFTER this ruleset installs
    // (step 19), so the list must be one of the files the ruleset lets it
    // read.
    let allowlist = (seccomp_mode(cli) == crate::seccomp::SeccompMode::Enforce)
        .then(|| std::env::var_os(crate::seccomp::ALLOWLIST_ENV))
        .flatten()
        .map(std::path::PathBuf::from);
    run_paths::create_missing(&run_paths::written(cli, config));
    if run_paths::opens_archives_later(cli)
        && let Err(e) = crate::capture::archive::extract_inside_run_dir()
    {
        tracing::warn!("archives opened later in this run cannot be unpacked: {e}");
    }
    // The inventory reads the running binary, which the ruleset does not
    // name.
    #[cfg(any(feature = "api", feature = "mcp"))]
    crate::output::inventory::digest_running_image();
    crate::sandbox::install(&sandbox_paths(
        cli,
        config,
        &crate::capture::archive::run_extraction_dirs(),
        allowlist.as_deref(),
    ))
}

/// Which paths a run legitimately needs: what it reads from the start, and
/// what [`crate::app::run_paths`] says it writes and reads later.
///
/// `extracted` is where `-I` unpacked archive members. Passed in rather than
/// read from the run's holder here, so the plan is a function of its
/// arguments and a test of it cannot see another test's extraction.
///
/// `seccomp_allowlist` is the file `--seccomp enforce` reads after the
/// ruleset is in force; `None` when the run does not enforce one. Passed in,
/// not read from the environment here, for the same reason.
pub(crate) fn sandbox_paths(
    cli: &Cli,
    config: &Config,
    extracted: &[std::path::PathBuf],
    seccomp_allowlist: Option<&std::path::Path>,
) -> crate::sandbox::SandboxPaths {
    use crate::app::run_paths;
    let mut paths = crate::sandbox::SandboxPaths::default();

    for input in &cli.capture_args.input {
        paths.inputs.push(std::path::PathBuf::from(input));
    }
    // Members `-I` extracted from an archive are read from here, and the run
    // deletes them on its way out, so the directory is writable rather than
    // read-only. It holds nothing but sipnab's own copies.
    paths.output_dirs.extend(extracted.iter().cloned());
    paths.output_dirs.extend(
        run_paths::written(cli, config)
            .into_iter()
            .map(|one| one.dir),
    );
    #[cfg(feature = "tls")]
    if let Some(keylog) = cli.tls_args.keylog.as_ref() {
        paths.read_files.push(std::path::PathBuf::from(keylog));
    }
    #[cfg(feature = "tls")]
    if let Some(key) = cli.tls_args.tls_key.as_ref() {
        paths.read_files.push(std::path::PathBuf::from(key));
    }
    if let Some(list) = seccomp_allowlist {
        paths.read_files.push(list.to_path_buf());
    }
    paths.read_files.extend(run_paths::read_late(cli, config));
    #[cfg(feature = "plugins")]
    paths.plugins.extend(cli.output_args.plugin.iter().cloned());
    if run_paths::resolves_names(cli, config) {
        paths.resolver_files =
            crate::sandbox::resolver_paths(std::path::Path::new("/etc/resolv.conf"));
    }
    // The same directory the panic hook writes to, resolved the one way it
    // is resolved anywhere: a second reading of the config would be a second
    // answer the first time a default changed.
    paths.crash_dir = Some(crate::crash::CrashPolicy::from_config(&config.crash).report_dir);
    paths
}

/// Initialize the tracing/log subscriber from `SIPNAB_LOG` and the CLI's
/// quiet/TUI flags, writing to stderr (stdout stays reserved for MCP's
/// JSON-RPC wire and per-message output).
///
/// # Side effects
///
/// Installs the global tracing subscriber and the `log`-to-`tracing`
/// bridge for the rest of the process; both installs are best-effort
/// (errors from double initialization are ignored). Reads the
/// `SIPNAB_LOG` environment variable.
pub fn init_logging(cli: &Cli) {
    init_logging_at(default_log_level(cli));
}

/// The logging [`init_logging`] sets up, at `default_level` unless
/// `SIPNAB_LOG` says otherwise: also for the commands that parse no capture
/// command line, such as `sipnab fleet serve`.
pub fn init_logging_at(default_level: &str) {
    // The tracing subscriber writes to stderr — preserves the stdio MCP
    // invariant that stdout is the JSON-RPC wire.
    // tracing-log routes any remaining `log::*` events from third-party deps
    // through the same subscriber.
    let env_filter = tracing_subscriber::EnvFilter::try_from_env("SIPNAB_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level));
    let subscriber = crate::output::cli_print::stderr_log_subscriber(env_filter);
    // The bridge stops at the most verbose level the subscriber can print.
    // `LogTracer::init` set the `log` crate's level to trace, so every
    // `log::trace!` a dependency reached (mio registers each socket, rustls
    // each handshake step) built a record and asked the subscriber, which
    // dropped it: about 75 instructions a call, against 7 for the loop that
    // made it, measured 2026-11-26.
    let bridge = log_bridge_level(tracing::Subscriber::max_level_hint(&subscriber));
    let _ = tracing::subscriber::set_global_default(subscriber);
    let _ = tracing_log::LogTracer::builder()
        .with_max_level(bridge)
        .init();
}

/// The level the `log`-to-`tracing` bridge lets through: the most verbose
/// level the subscriber can print, `hint`, so no record it would print is
/// stopped and none it would drop is built.
///
/// # Arguments
///
/// * `hint` — the subscriber's `max_level_hint`, the most verbose of its
///   filter's directives; `None` when it cannot bound them (a directive that
///   filters on a field value), which keeps every level.
fn log_bridge_level(hint: Option<tracing::level_filters::LevelFilter>) -> log::LevelFilter {
    use tracing_log::AsLog as _;
    hint.map_or(log::LevelFilter::Trace, |level| level.as_log())
}

/// The tracing level a run logs at when `SIPNAB_LOG` does not say.
///
/// One rule for both processes: the scanner-kill worker is handed this level,
/// so it is exactly as quiet as the run that started it.
fn default_log_level(cli: &Cli) -> &'static str {
    // TUI mode: suppress log output to avoid corruption of the alternate screen.
    // Logs are only visible in CLI mode (-N) or when SIPNAB_LOG is explicitly set.
    // The vCon forwarder draws no TUI either: it is a headless process whose
    // log lines are its whole report. Neither does `-D`, whose warnings about
    // keys it did not accept are half of its answer.
    let tui_active = !cli.mode_args.no_tui
        && !cli.config_args.dump_config
        && cli.vcon_forward_args.vcon_forward.is_none()
        && cli.vcon_forward_args.vcon_spool_status.is_none()
        && cli.vcon_resign_args.vcon_resign.is_none()
        && cli.vcon_fetch_args.vcon_fetch.is_empty();
    if cli.mode_args.quiet {
        "warn"
    } else if tui_active && std::env::var("SIPNAB_LOG").is_err() {
        "error"
    } else {
        "info"
    }
}

/// The account this run drops to: `--user`, else `[privilege] user`.
///
/// Shared by the privilege drop and the scanner-kill worker, which becomes the
/// same account (or `nobody`) when it starts as root.
#[must_use]
pub fn effective_user<'a>(cli: &'a Cli, config: &'a Config) -> Option<&'a str> {
    cli.privilege_args
        .user
        .as_deref()
        .or(config.privilege.user.as_deref())
}

/// The directory this run chroots into before it drops privileges:
/// `--chroot`, else `[privilege] chroot`.
#[must_use]
pub fn effective_chroot<'a>(cli: &'a Cli, config: &'a Config) -> Option<&'a str> {
    cli.privilege_args
        .chroot
        .as_deref()
        .or(config.privilege.chroot.as_deref())
}

/// Whether this run asks for kill responses at all: `--kill-scanner`,
/// `[security] kill_scanner`, or any `-K` target, and never under
/// `--kill-scanner-detect-only` / `[security] kill_scanner_detect_only`.
///
/// The one rule for starting the worker process. Whether it may actually
/// transmit is the permit's question, answered separately from the source.
pub(crate) fn kill_worker_wanted(cli: &Cli, config: &Config) -> bool {
    // Detect-only answers nothing, so it never starts the transmitting
    // process, whatever else asked for it. `-K` beside it is refused in
    // `plan`; this check holds even if that refusal were bypassed.
    !cli.kill_scanner_detect_only(config)
        && (cli.kill_scanner(config) || !cli.security_args.kill_target.is_empty())
}

/// How this run starts its scanner-kill worker: its own executable, its
/// transmit ceiling, its drop target and its log level.
///
/// Separate from [`spawn_kill_worker`] so the wiring from flags to the
/// worker's command line is testable without starting a process.
///
/// # Errors
///
/// This process cannot read its own executable's path.
pub(crate) fn kill_worker_spawn(
    cli: &Cli,
    config: &Config,
) -> std::io::Result<crate::process_isolation::KillWorkerSpawn> {
    crate::process_isolation::KillWorkerSpawn::from_current_exe(
        Some(cli.kill_rate_limit(config)),
        effective_user(cli, config).map(str::to_string),
        default_log_level(cli),
    )
}

/// Start the scanner-kill worker process, or say why the defense is off.
///
/// # Side effects
///
/// Starts a process that TRANSMITS UDP. Requires a `TransmitPermit`, which only
/// a live source can produce. On failure the defense is disabled for the run
/// and the capture continues: there is no fallback to answering scanners from
/// this process, which would quietly restore the exposure the process exists
/// to remove.
fn spawn_kill_worker(
    cli: &Cli,
    config: &Config,
    raw_kill_sock: Option<crate::process_isolation::RawKillSocket>,
    permit: crate::security::transmit_guard::TransmitPermit,
) -> Option<crate::process_isolation::ScannerKillHandle> {
    let started = kill_worker_spawn(cli, config).and_then(|spawn| {
        crate::process_isolation::spawn_scanner_kill_worker(&spawn, raw_kill_sock, permit)
    });
    match started {
        Ok(handle) => Some(handle),
        Err(e) => {
            tracing::error!(
                "Could not start the scanner-kill worker process: {e}. The \
                 --kill-scanner defense is DISABLED for this run; detection, \
                 alerting and reporting continue."
            );
            None
        }
    }
}

/// Keep the key pipe given to `--keylog-fd` out of the programs this run
/// starts, from before the first one. A number that is no descriptor is
/// reported when the pipe is adopted.
pub fn withhold_keylog_fd(cli: &Cli) {
    #[cfg(all(feature = "tls", unix))]
    if let Some(fd) = cli.tls_args.keylog_fd {
        let _ = crate::capture::keylog_source::close_on_exec(fd);
    }
    // Without the `tls` feature `--keylog-fd` is refused at 13a.
    #[cfg(not(all(feature = "tls", unix)))]
    let _ = cli;
}

/// Gather the run's archive passwords from every configured source and
/// install them for `-I` to use.
///
/// Before anything reads an input, and before the immediate commands, since
/// `--strip-secrets` and `--write-annotated` resolve `-I` too. Core dumps are
/// suppressed for any run that holds a password, as they are for one holding
/// decryption keys; with `--allow-coredump` it says a dump would contain it.
///
/// # Errors
///
/// When a configured source cannot supply a password, or the build has no
/// `archive` feature and a password flag was given. The message names the
/// source and never the password.
pub fn install_archive_passwords(cli: &Cli) -> Result<(), String> {
    #[cfg(feature = "archive")]
    {
        use crate::capture::archive::password;
        let args = &cli.archive_args;
        let cfg = password::SourceConfig {
            file: args.archive_password_file.clone(),
            command: args.archive_password_command.clone(),
            stdin: args.archive_password_stdin,
            keys_on_stdin: cli.tls_args.keylog_fd == Some(0),
            credentials_directory: std::env::var_os("CREDENTIALS_DIRECTORY")
                .map(std::path::PathBuf::from),
            environment: std::env::var_os(password::ENV_VAR),
            inline: args.archive_password.clone(),
            command_timeout: None,
        };
        let pinned = args
            .archive_password_encoding
            .as_deref()
            .map(str::parse::<password::Encoding>)
            .transpose()?;
        let prompter = archive_prompter(cli);
        if !cfg.any() && prompter.is_none() {
            return Ok(());
        }
        let candidates = if cfg.any() {
            guard_core_dumps_for_passwords(cli.tls_args.allow_coredump)?;
            password::collect(&cfg, &mut std::io::stdin().lock())?
        } else {
            Vec::new()
        };
        tracing::debug!(
            "{} archive password candidate(s) configured, prompt {}",
            candidates.len(),
            if prompter.is_some() {
                "available"
            } else {
                "off"
            }
        );
        let mut keyring = password::Keyring::new(candidates, pinned);
        keyring.set_prompter(prompter);
        password::install_run_keyring(keyring);
        Ok(())
    }
    #[cfg(not(feature = "archive"))]
    {
        if cli.archive_args.any() || std::env::var_os("SIPNAB_ARCHIVE_PASSWORD").is_some() {
            return Err(
                "archive passwords need the 'archive' feature, which this build does not \
                 have"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// The terminal prompt for archive passwords, when this run may ask: a
/// controlling terminal opens and `--no-password-prompt` is off.
///
/// A TUI run asks here too, for its `-I` archives: they resolve before the
/// TUI takes the screen, and [`end_archive_prompts`] removes this prompter
/// before it does. Captures opened inside the TUI ask in its own popup.
#[cfg(feature = "archive")]
fn archive_prompter(cli: &Cli) -> Option<Box<dyn crate::capture::archive::password::Prompter>> {
    if cli.archive_args.no_password_prompt {
        return None;
    }
    #[cfg(unix)]
    {
        crate::capture::archive::tty::TtyPrompter::open(cli.tls_args.allow_coredump)
            .map(|p| Box::new(p) as Box<dyn crate::capture::archive::password::Prompter>)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Stop asking for archive passwords on the terminal.
///
/// Called once the run has resolved `-I`. Everything after that is a server
/// answering requests (REST, MCP) or a capture already under way, and
/// neither may stop to wait on a keyboard.
pub fn end_archive_prompts() {
    #[cfg(feature = "archive")]
    crate::capture::archive::password::with_run_keyring(|k| {
        if let Some(k) = k {
            drop(k.take_prompter());
        }
    });
}

/// Keep a password out of a core file: suppress dumps, or, when the operator
/// allowed them, say what a dump would hold.
///
/// # Errors
///
/// When suppression is wanted and the platform refuses it.
#[cfg(feature = "archive")]
fn guard_core_dumps_for_passwords(allow_coredump: bool) -> Result<(), String> {
    if allow_coredump {
        tracing::warn!(
            "--allow-coredump: a core dump would contain the archive password this run \
             holds"
        );
        return Ok(());
    }
    privilege::disable_core_dumps()
        .map_err(|e| format!("cannot keep the archive password out of a core dump: {e}"))
}

/// Handle the commands that run before config load and exit immediately
/// (`--completions`, `--setup-caps`, `--strip-secrets`).
///
/// # Returns
///
/// The process exit code when one of them ran; `None` when no startup
/// command was requested and normal startup should continue.
///
/// # Side effects
///
/// `--completions` prints a shell-completion script to stdout;
/// `--setup-caps` sets file capabilities on the sipnab binary;
/// `--strip-secrets` resolves `-I` (reading the directories and globs it
/// names) and writes a DSB-free copy of the one capture it resolves to
/// (atomically; the input is never modified). It refuses an input set of any
/// other size rather than sanitizing part of it.
pub fn run_startup_commands(cli: &Cli) -> Option<i32> {
    // --completions <shell>: print a completion script and exit. Needs no
    // config, capture, or privileges.
    if let Some(shell) = cli.config_args.completions {
        return Some(print_completions(shell));
    }

    // --print-yang-module: the module the RFC 7951 export validates against.
    // A fact about this binary, not about any capture, so it needs no config,
    // capture or privileges.
    if cli.output_args.print_yang_module {
        return Some(print_yang_module());
    }

    // --setup-caps: grant this binary the capabilities needed for live
    // capture. Handled before any config/capture setup so it works right
    // after a fresh `cargo install` with no config present.
    if cli.privilege_args.setup_caps {
        return Some(match privilege::setup_capabilities() {
            Ok(()) => 0,
            Err(e) => {
                stderr_line!("{e}");
                1
            }
        });
    }

    // --show-frame <pointer>: follow a pointer a previous run emitted and print
    // that frame. Needs no config, no capture and no privileges -- it reads one
    // frame out of one file.
    if let Some(ref pointer) = cli.name_args.show_frame {
        return Some(show_frame(cli, pointer));
    }

    // --write-annotated: a pcapng copy of one capture with the operator's
    // notes as packet comments. The input is never modified, and a note that
    // cannot be bound to its frame writes nothing at all.
    if let Some(ref out) = cli.name_args.write_annotated {
        return Some(write_annotated(cli, out));
    }
    if let Some(code) = notes_refusal(cli) {
        return Some(code);
    }

    // --strip-secrets: write a DSB-free copy of the input pcapng. The input
    // is never modified; the output is written atomically.
    if let Some(ref out) = cli.name_args.strip_secrets {
        return Some(strip_secrets(cli, out));
    }

    // The one-shot file jobs (`--find-in-files`, `--compare-captures`,
    // `--vcon-validate`): they read a set of files rather than a capture's
    // stores, so they run and exit here. See `app::queries`.
    if let Some(code) = crate::app::queries::startup(cli) {
        return Some(code);
    }

    None
}

/// `--print-yang-module`: write the YANG module to stdout.
///
/// Written through a checked write rather than `print!`, which panics when
/// stdout is a closed pipe.
///
/// # Returns
///
/// `0` when the module was written, `1` when stdout refused it.
fn print_yang_module() -> i32 {
    use std::io::Write;
    let mut out = crate::output::stdout::lock();
    match out
        .write_all(crate::analysis::yang::MODULE_TEXT.as_bytes())
        .and_then(|()| out.flush())
    {
        Ok(()) => 0,
        Err(e) => {
            stderr_line!("--print-yang-module: {e}");
            1
        }
    }
}

/// The exit code that refuses a `--notes` this run cannot use, or `None`.
///
/// Called after `--write-annotated` has been handled, so the run that reaches
/// here is not one.
fn notes_refusal(cli: &Cli) -> Option<i32> {
    // `--notes` names the notes `--write-annotated` writes, or the TUI's
    // notes file. In any other run nothing would read it, and a flag that is
    // accepted and ignored reads as a note that was written.
    if cli.name_args.notes.is_some() && !runs_the_tui(cli) {
        stderr_line!(
            "--notes names the notes for --write-annotated or the TUI's notes file, \
             and this run is neither: nothing would read them"
        );
        return Some(2);
    }
    // The TUI reads the notes file again once it starts, but a file sipnab
    // refuses is refused HERE, before any capture opens: stopping later would
    // leave a running capture thread behind (Invariant "A fatal exit never abandons the capture thread").
    if let Some(path) = cli.name_args.notes.as_deref()
        && let Some(refusal) = tui_notes_refusal(path)
    {
        stderr_line!("--notes {path}: {refusal}");
        return Some(2);
    }
    None
}

/// How a single-output command describes itself when `-I` resolves to more
/// than one capture.
struct OneCopyCommand<'a> {
    /// The flag, as the operator typed it (`--strip-secrets`).
    flag: &'static str,
    /// What the command writes (`one sanitized copy`).
    writes: &'a str,
    /// The sentence that tells the operator what to do instead.
    advice: &'a str,
}

/// Resolve `-I` to the ONE capture a single-output command reads, and refuse
/// an output that names an input.
///
/// Shared by `--strip-secrets` and `--write-annotated`, which name one output
/// path each and so cannot take a set of inputs.
///
/// # Errors
///
/// Exit code `1` when `-I` does not resolve or resolves to other than one
/// capture, `2` when `out` names an input.
fn resolve_one_capture(
    cli: &Cli,
    command: &OneCopyCommand<'_>,
    out: &str,
) -> Result<crate::capture::input_set::ResolvedInput, PlanError> {
    let flag = command.flag;
    let resolved =
        crate::capture::input_set::resolve(&cli.capture_args.input, &cli.input_resolve_options())
            .map_err(|e| unresolved_input(flag, &e))?;
    let capture = the_one_capture(resolved, command)?;
    // The copy must not be written over the file it is made from.
    let protected = crate::capture::output_guard::ProtectedInputs::new(
        &cli.capture_args.input,
        std::slice::from_ref(&capture.path),
        cli.capture_args.recursive,
    );
    protected
        .check(std::path::Path::new(out), flag, false)
        .map_err(PlanError::arg)?;
    Ok(capture)
}

/// [`resolve_one_capture`] for a command that drops privileges before it
/// parses: started as root and dropping, the files `-I` names are opened,
/// `before_drop` runs, the process drops, and the set is judged through the
/// descriptors; the capture comes back with the one it is read through.
/// A run that does not drop resolves by path and reads by path.
///
/// # Errors
///
/// As [`resolve_one_capture`]; the set does not fit under the open-file
/// limit or the user dropped to cannot write the output's directory (exit
/// 2); what `before_drop` refuses.
///
/// # Side effects
///
/// May change the process's user ([`FileCommand::confine`]).
fn one_capture_confined(
    cli: &Cli,
    drop: &FileCommand<'_>,
    command: &OneCopyCommand<'_>,
    out: &str,
    before_drop: &mut dyn FnMut() -> Result<(), PlanError>,
) -> Result<
    (
        crate::capture::input_set::ResolvedInput,
        Option<std::fs::File>,
    ),
    PlanError,
> {
    use crate::capture::input_set;
    if !drop.drops() {
        let _confined = drop.confine(&[])?;
        return resolve_one_capture(cli, command, out).map(|capture| (capture, None));
    }
    let flag = command.flag;
    let options = cli.input_resolve_options();
    let failed = |e: anyhow::Error| unresolved_input(flag, &e);
    let named = input_set::name_candidates(&cli.capture_args.input, &options).map_err(failed)?;
    fit_set_under_open_file_limit(named.len())?;
    // The copy must not be written over a file it could be made from:
    // checked against every file the set names, while each path still
    // resolves for this process.
    let protected = crate::capture::output_guard::ProtectedInputs::new(
        &cli.capture_args.input,
        &named
            .paths()
            .map(std::path::Path::to_path_buf)
            .collect::<Vec<_>>(),
        cli.capture_args.recursive,
    );
    protected
        .check(std::path::Path::new(out), flag, false)
        .map_err(PlanError::arg)?;
    let opened = named.open_up_front();
    before_drop()?;
    let confined = drop.confine(&[output_need(std::path::Path::new(out), command.flag)])?;
    // The set is judged only once the run is confined.
    let judged = |_: &crate::early_exit::Confined| input_set::resolve_opened(opened, &options);
    let mut set = judged(&confined).map_err(failed)?;
    let capture = the_one_capture(std::mem::take(&mut set.inputs), command)?;
    let file = set.take_handle(&capture.path);
    Ok((capture, file))
}

/// The failure of a single-output command whose `-I` did not resolve.
fn unresolved_input(flag: &str, e: &anyhow::Error) -> PlanError {
    PlanError::new(1, format!("{flag}: {e:#}"))
}

/// The one capture of `resolved`, or the refusal of a set of any other size.
fn the_one_capture(
    mut resolved: Vec<crate::capture::input_set::ResolvedInput>,
    command: &OneCopyCommand<'_>,
) -> Result<crate::capture::input_set::ResolvedInput, PlanError> {
    let flag = command.flag;
    if resolved.len() != 1 {
        let names = resolved
            .iter()
            .map(|r| format!("'{}'", r.path.display()))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(PlanError::new(
            1,
            format!(
                "{flag} writes {}, but -I resolved to {} files: {names}. {}",
                command.writes,
                resolved.len(),
                command.advice
            ),
        ));
    }
    Ok(resolved.swap_remove(0))
}

/// Report how a startup command ended and return its exit code: `0` and the
/// success line, or the failure's message and code.
fn finish_startup_command(result: Result<String, PlanError>) -> i32 {
    finish_startup_command_to(result, &mut std::io::stderr())
}

/// [`finish_startup_command`], writing the success line to `out`.
fn finish_startup_command_to(
    result: Result<String, PlanError>,
    out: &mut impl std::io::Write,
) -> i32 {
    match result {
        Ok(done) => {
            // Written directly, not logged: these commands draw no TUI, and
            // the line is their result, so neither the TUI-mode log filter
            // (`error`), `--quiet` nor `SIPNAB_LOG=off` may hide it. A
            // closed stderr loses the line and changes nothing else.
            let _ = writeln!(out, "{done}");
            0
        }
        // On stderr, not through the log: the message decides the exit
        // code, so `SIPNAB_LOG=off` must not hide it (see [`PlanError`]).
        Err(e) => {
            stderr_line!("{}", e.message);
            e.exit_code
        }
    }
}

/// `--strip-secrets <out> -I CAPTURE`: write a DSB-free copy of one pcapng.
///
/// # Returns
///
/// `0` when the copy was written, `1` when there is no single input or the
/// strip failed, `2` when the output names an input, or the config's own exit
/// code when it does not load.
fn strip_secrets(cli: &Cli, out: &str) -> i32 {
    finish_startup_command(strip_secrets_copy(cli, out))
}

/// The work of [`strip_secrets`].
///
/// # Returns
///
/// The line that reports the copy.
///
/// # Errors
///
/// The refusal or failure, with its exit code.
fn strip_secrets_copy(cli: &Cli, out: &str) -> Result<String, PlanError> {
    if !cli.has_input() {
        return Err(PlanError::new(
            1,
            "--strip-secrets requires an input file (-I <file>)".to_string(),
        ));
    }
    // This command runs BEFORE main()'s ordinary config load, and it is the
    // one that reads a whole pcapng into memory — so it is the first place
    // the in-memory ceiling bites. Loading here (for the side effect of
    // applying `[limits]`) keeps `max_metadata_file_bytes` one setting:
    // without it, a ring member over the default would be strippable when
    // the ceiling was typed on the command line and refused when the same
    // number was written in the config file.
    let loaded = load_config(cli)?;
    // Resolve `-I` the way a normal run does instead of reading
    // `cli.primary_input()`, the first `-I` *argument*. `-I` is repeatable
    // and expands directories and globs, so the argument is often not a
    // file at all — a directory reached the pcapng writer as a path and
    // failed with a bare "Is a directory".
    //
    // Resolution opens each candidate through libpcap, so a file sipnab
    // cannot read as a capture is now named in an error rather than handed
    // to the stripper. That is the same standard every other `-I` path
    // holds, and the operator learns which file rather than which errno.
    //
    // More than one resolved file is refused, not partly handled.
    //
    // `--strip-secrets <out>` names ONE output path, so a set of inputs has
    // nowhere to go: stripping every file would mean inventing output names
    // and writing files the operator never asked for. The alternative this
    // replaces was worse — it sanitized the first file, exited 0, and said
    // "Stripped N decryption secret(s)". This is a privacy control. Someone
    // running it before sending captures to a vendor reads that success and
    // ships the remaining files with live TLS keys inside them, and nothing
    // in the output gives them a reason to doubt it. A partial job reported
    // as a whole one is the failure being fixed here, so refusing is the
    // fix: an error naming every resolved file loses nobody any keys, and
    // re-running once per file is a loop the operator can write.
    //
    // Same precondition as `-O`: the sanitized copy must not be written
    // over the file it is sanitizing. `--strip-secrets` promises the input
    // is never modified, and pointed at its own input it replaced it —
    // taking the only copy of the decryption secrets with it, which is
    // precisely the material this flag exists to preserve a copy without.
    let command = OneCopyCommand {
        flag: "--strip-secrets",
        writes: "one sanitized copy",
        advice: "Run it once per file — stripping only one of them would ship the rest with \
                 their decryption secrets intact.",
    };
    // Started as root, the run drops before it judges or reads the capture,
    // and reads it through the descriptor it opened first.
    let drop = FileCommand::new(cli, Some(&loaded.config), "--strip-secrets");
    let (capture, file) = one_capture_confined(cli, &drop, &command, out, &mut || Ok(()))?;
    let input = capture.name().to_string();
    let out_path = std::path::Path::new(out);
    let stripped = match file {
        Some(file) => crate::capture::pcapng_meta::strip_secrets_opened(file, out_path),
        None => crate::capture::pcapng_meta::strip_secrets(&capture.path, out_path),
    }
    .map_err(|e| PlanError::new(1, format!("--strip-secrets failed: {e}")))?;
    Ok(format!(
        "Stripped {}: {input} -> {out}",
        stripped.describe()
    ))
}

/// `--notes FILE --write-annotated OUT -I CAPTURE`: write an annotated pcapng
/// copy of one capture.
///
/// The same input handling as `--strip-secrets`: `-I` must resolve to exactly
/// one capture, and the output may not be that capture (or the notes file).
/// The copy itself is [`crate::annotate::copy::write_annotated_copy`], which
/// refuses, and writes nothing, when any note cannot be bound to its frame.
///
/// # Returns
///
/// `0` when the copy was written, `1` when it was refused or failed, `2` when
/// the output names a file this run must not overwrite or `--notes` is
/// missing.
///
/// # Side effects
///
/// Reads the notes file and the capture, and writes `out` atomically.
fn write_annotated(cli: &Cli, out: &str) -> i32 {
    finish_startup_command(annotated_copy(cli, out))
}

/// The work of [`write_annotated`].
///
/// # Returns
///
/// The line that reports the copy.
///
/// # Errors
///
/// The refusal or failure, with its exit code.
fn annotated_copy(cli: &Cli, out: &str) -> Result<String, PlanError> {
    let Some(notes_path) = cli.name_args.notes.as_deref() else {
        // clap's `requires` already refuses this; kept so the command never
        // runs on an absent notes file whatever the parser is told.
        return Err(PlanError::arg(
            "--write-annotated needs --notes <FILE>".to_string(),
        ));
    };
    if !cli.has_input() {
        return Err(PlanError::new(
            1,
            "--write-annotated requires an input capture (-I <file>)".to_string(),
        ));
    }
    // One output path, so one capture: annotating the first of a set would
    // report success and leave the operator believing the rest were handled.
    let command = OneCopyCommand {
        flag: "--write-annotated",
        writes: "one copy",
        advice: "Run it once per capture.",
    };
    let notes_file = std::path::Path::new(notes_path);
    // Started as root, the run opens the capture and the notes file, drops,
    // and parses both through those descriptors.
    let drop = FileCommand::new(cli, None, "--write-annotated");
    let mut notes_opened = None;
    let (capture, file) = one_capture_confined(cli, &drop, &command, out, &mut || {
        notes_opened = Some(std::fs::File::open(notes_file));
        Ok(())
    })?;
    if names_the_same_file(std::path::Path::new(out), notes_file) {
        return Err(PlanError::arg(format!(
            "--write-annotated {out} would overwrite the notes file it reads; \
             name another output"
        )));
    }

    let notes = match notes_opened {
        Some(opened) => opened
            .map_err(crate::annotate::NotesFileError::Io)
            .and_then(crate::annotate::Notes::load_opened),
        None => crate::annotate::Notes::load(notes_file),
    }
    .map_err(|e| PlanError::new(1, format!("--notes {notes_path}: {e}")))?;
    if notes.is_empty() {
        return Err(PlanError::new(
            1,
            format!("--notes {notes_path} holds no notes, so there is nothing to annotate"),
        ));
    }
    // As the operator spelled it, never made absolute: this string goes into
    // a file that leaves the box, and an absolute path carries the account
    // name. For a member of an archive it is `<archive>/<member>`, the name
    // the member's frame pointers carry, never the file it was extracted to.
    let label = capture.name().to_string();
    let report = crate::annotate::copy::write_annotated_copy_of(
        crate::capture::file::Member::of(&capture.path, file.as_ref()),
        &label,
        &notes,
        std::path::Path::new(out),
    )
    .map_err(|e| {
        PlanError::new(
            1,
            format!("--write-annotated refused: {e}. Nothing was written to {out}."),
        )
    })?;
    Ok(format!(
        "Wrote {} note(s) onto {} frame(s) copied from {label}: {out}",
        report.notes, report.frames
    ))
}

/// Whether two paths name one file: spelled the same, or resolving to the
/// same canonical path when both exist.
fn names_the_same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(x), Ok(y)) if x == y
        )
}

/// Follow one frame pointer and print the frame, or refuse and say why.
///
/// The refusals are the reason this exists. Returning the bytes at an ordinal
/// without checking them is the failure the whole provenance feature is built
/// to avoid: the caller gets a frame, believes it is the frame the finding was
/// about, and has no way to tell the capture was rotated underneath them. So a
/// digest mismatch is an error, not a warning printed above the bytes.
///
/// # Returns
///
/// `0` when the frame was found (verified, or unverified and labeled as
/// such), `1` when the pointer could not be honored, `2` when it did not
/// parse.
fn show_frame(cli: &Cli, pointer: &str) -> i32 {
    use crate::capture::resolve::{
        Resolution, open_source_up_front, parse_pointer, resolve, resolve_opened,
    };

    let parsed = match parse_pointer(pointer) {
        Ok(p) => p,
        Err(_) => {
            stderr_line!(
                "not a frame pointer: {pointer} — \
                 expected <source>#<ordinal>, optionally #<ordinal>@<digest>, \
                 the form the `frame` field of --json-dialogs, --report, REST \
                 and MCP emits"
            );
            return 2;
        }
    };

    // Started as root: the file the pointer names is opened, the process
    // drops, and the frame is found through that descriptor.
    let drop = FileCommand::new(cli, None, "--show-frame");
    let opened = drop.drops().then(|| open_source_up_front(&parsed.source));
    let confined = match drop.confine(&[]) {
        Ok(confined) => confined,
        Err(refusal) => {
            crate::early_exit::report(&refusal.message);
            return refusal.exit_code;
        }
    };
    // The frame is read only once the run is confined.
    let frame_of = |_: &crate::early_exit::Confined| match opened {
        Some(opened) => resolve_opened(&parsed, opened),
        None => resolve(&parsed),
    };
    let resolved = frame_of(&confined);
    match resolved {
        Ok(Resolution::Verified(bytes)) => {
            print_found_frame(pointer, &parsed, &bytes, true);
            0
        }
        Ok(Resolution::Unverified(bytes)) => {
            print_found_frame(pointer, &parsed, &bytes, false);
            0
        }
        Err(e) => {
            let refusal = frame_refusal(e);
            stderr_line!("{}", refusal.message);
            refusal.exit_code
        }
    }
}

/// Print a frame `--show-frame` found, headed by whether its digest was
/// checked.
///
/// `verified` is `false` when the pointer carried no digest: the bytes are
/// printed, but never called "found", because nothing establishes they are
/// the bytes the pointer was made against.
fn print_found_frame(
    pointer: &str,
    parsed: &crate::capture::packet::FrameRef,
    bytes: &[u8],
    verified: bool,
) {
    if verified {
        outln!("VERIFIED  {pointer}");
    } else {
        outln!("UNVERIFIED  {pointer}");
    }
    outln!(
        "{} bytes, frame {} of {}",
        bytes.len(),
        parsed.origin.ordinal,
        parsed.source
    );
    if !verified {
        outln!(
            "The pointer carried no digest, so these bytes were not checked \
             against anything. If the capture changed since the pointer was \
             made, this is the wrong frame and nothing here can tell."
        );
    }
    outln!();
    out!("{}", crate::output::hexdump::hexdump(bytes));
}

/// Why `--show-frame` will not print a frame, with its exit code: `1` when
/// the pointer could not be honored, `2` when it did not parse.
fn frame_refusal(e: crate::capture::resolve::ResolveError) -> PlanError {
    use crate::capture::resolve::ResolveError;

    match e {
        // Not an error the operator can fix by finding the capture: there
        // is no capture. Say what these bytes were so the pointer is still
        // useful as provenance, then refuse.
        ResolveError::NeverOnTheWire { comm, pid, ordinal } => PlanError::new(
            1,
            format!(
                "refusing: read {ordinal} came from the TLS library inside \
                 {comm} (pid {pid}). sipnab read it out of the process, so it \
                 was never a frame on any wire — there is no capture to seek \
                 into and nothing to verify these bytes against."
            ),
        ),
        ResolveError::Changed { source, ordinal } => PlanError::new(
            1,
            format!(
                "refusing: {source} frame {ordinal} is not the frame this \
                 pointer was made against. The capture was rotated, truncated \
                 or rewritten since then. Showing you what is there now would \
                 look like an answer and be the wrong one."
            ),
        ),
        ResolveError::NoSuchFrame {
            source,
            ordinal,
            frames_present,
        } => PlanError::new(
            1,
            format!(
                "refusing: {source} holds {frames_present} frame(s), so there is \
                 no frame {ordinal}"
            ),
        ),
        ResolveError::Unreadable { source, cause } => {
            PlanError::new(1, format!("refusing: cannot read {source}: {cause}"))
        }
        // Only an MCP call reads with a deadline; the error says so itself.
        e @ ResolveError::OutOfTime { .. } => PlanError::new(1, format!("refusing: {e}")),
        ResolveError::Malformed(t) => PlanError::arg(format!("not a frame pointer: {t}")),
    }
}

/// Handle `--journal-show` and `--revert-actions`, returning the exit code,
/// or `None` when neither was given. Feature-swapped so the caller contains
/// no `cfg`.
pub fn run_journal_command(cli: &Cli, config: &Config) -> Option<i32> {
    #[cfg(all(unix, any(feature = "api", feature = "mcp")))]
    {
        crate::app::journal_cli::run(cli, config)
    }
    #[cfg(not(all(unix, any(feature = "api", feature = "mcp"))))]
    {
        let _ = config;
        (cli.security_args.journal_show || cli.security_args.revert_actions.is_some()).then(|| {
            stderr_line!(
                "--journal-show and --revert-actions need the 'api' or 'mcp' feature (not \
                 compiled in): no action can have been taken"
            );
            2
        })
    }
}

/// Handle `--mint-token`: mint a signed bearer token, print it, and return
/// the exit code — or `None` when the flag is absent. The body is
/// feature-swapped so the caller contains no `cfg`.
///
/// # Returns
///
/// `Some(0)` after printing the token to stdout, `Some(2)` on
/// misconfiguration (or when neither the `api` nor `mcp` feature is
/// compiled in), `None` when `--mint-token` was not given.
pub fn run_mint_token(cli: &Cli) -> Option<i32> {
    if !cli.token_args.mint_token {
        return None;
    }
    #[cfg(any(feature = "api", feature = "mcp"))]
    {
        match mint_token(cli) {
            Ok(token) => {
                outln!("{token}");
                Some(0)
            }
            Err(msg) => {
                stderr_line!("{msg}");
                Some(2)
            }
        }
    }
    #[cfg(not(any(feature = "api", feature = "mcp")))]
    {
        Some(report_uncompiled(
            &mut std::io::stderr().lock(),
            "--mint-token requires the 'api' or 'mcp' feature (not compiled in)",
        ))
    }
}

/// Handle `--vcon-forward`: deliver a vCon spool to a store and return the
/// exit code, or `None` when the flag is absent. The body is feature-swapped
/// so the caller contains no `cfg`.
///
/// Applies the configuration `main` read (`read`, from [`read_config`]) for
/// `[vcon_forward]` ([`apply_config`], which also refuses forwarder settings
/// that cannot be used), and opens no capture: the
/// forwarder is a separate process that reads no packet, and clap has already
/// refused every capture flag beside it.
///
/// # Returns
///
/// `Some` exit code from [`crate::app::vcon_forward::run`]; the exit code of
/// the config's refusal (1 for the file, 2 for a setting); when the
/// credential's file cannot be read or holds no credential, 1 if
/// `[vcon_forward] auth_file` named it and 2 if `--vcon-forward-auth-file`
/// did ([`crate::settings::Origin`]); `Some(2)` when the `vcon` feature is
/// not compiled in; `None` when `--vcon-forward` was not given.
///
/// # Side effects
///
/// Reads the credential's file, creates the delivered
/// and failed directories, connects to the store, and moves files out of the
/// spool, until SIGTERM or SIGINT (or after one pass with
/// `--vcon-forward-once`).
pub fn run_vcon_forward(cli: &Cli, read: &Result<LoadedConfig, PlanError>) -> Option<i32> {
    cli.vcon_forward_args.vcon_forward.as_ref()?;
    #[cfg(feature = "vcon")]
    {
        use crate::app::vcon_forward::{ForwardPlan, run_confined};
        let loaded = match apply_read_config(cli, read) {
            Ok(loaded) => loaded,
            Err(code) => return Some(code),
        };
        // Started as root, the forwarder changes user once its credential
        // and trust files are read, before it creates a directory or
        // connects; the spool and the two directories it moves containers
        // into must be the new user's to write.
        let confine = |settings: &crate::app::vcon_forward::ForwardSettings| {
            let mut needs = crate::early_exit::tree_needs(&settings.spool, "--vcon-forward");
            needs.push(crate::early_exit::creatable_dir(
                &settings.done_dir,
                "--vcon-forward-done ([vcon_forward] done)",
            ));
            needs.push(crate::early_exit::creatable_dir(
                &settings.failed_dir,
                "--vcon-forward-failed ([vcon_forward] failed)",
            ));
            confine_early_exit(cli, &loaded.config, "--vcon-forward", &needs)
        };
        let args = &cli.vcon_forward_args;
        let plan = match ForwardPlan::resolve_refusal(args, &loaded.config.vcon_forward) {
            Ok(plan) => plan,
            Err((origin, msg)) => {
                tracing::error!("{msg}");
                return Some(origin.exit_code());
            }
        };
        match plan.into_settings() {
            Ok((settings, interval)) => Some(run_confined(
                settings,
                args.vcon_forward_once,
                interval,
                &crate::signals::shutdown_requested,
                &confine,
            )),
            Err((origin, msg)) => {
                tracing::error!("{msg}");
                Some(origin.exit_code())
            }
        }
    }
    #[cfg(not(feature = "vcon"))]
    {
        let _ = read;
        Some(report_uncompiled(
            &mut std::io::stderr().lock(),
            "--vcon-forward requires the 'vcon' feature (not compiled in)",
        ))
    }
}

/// Carry out the early-exit plan of `name` for a command of the capture
/// command line: the target is `--user`, else `[privilege] user`, else
/// `nobody`, as for a capture run ([`crate::early_exit::confine`]).
///
/// # Errors
///
/// The refusal's text. Nothing was created.
///
/// # Side effects
///
/// May change the process's user, and logs one line when it does or when
/// `--no-priv-drop` keeps root.
pub fn confine_early_exit(
    cli: &Cli,
    config: &Config,
    name: &str,
    needs: &[crate::early_exit::Need],
) -> Result<(), String> {
    crate::early_exit::confine(name, early_exit_asked(cli, config), needs).map(|_| ())
}

/// The privilege drop of a command that parses a file the caller named
/// ([`crate::early_exit::Plan::ParsesNamedFile`]).
///
/// The command names, opens and reads its inputs and key files, calls
/// [`FileCommand::confine`], and only then judges or parses a byte of them.
/// When [`FileCommand::drops`] is false (the process is not root, or it
/// keeps root) the command reads its inputs by path, as it always did.
pub(crate) struct FileCommand<'a> {
    /// The command line.
    cli: &'a Cli,
    /// The configuration that names `[privilege] user`.
    config: std::borrow::Cow<'a, Config>,
    /// The command's row in [`crate::early_exit::EARLY_EXITS`].
    name: &'static str,
}

impl<'a> FileCommand<'a> {
    /// The drop of the command `name`. `config` is the configuration the
    /// command read; a command that reads none passes `None`, and a root run
    /// then reads the config file for `[privilege]` only: a file that does
    /// not load names no user, so the run drops to `--user` or `nobody`.
    ///
    /// # Side effects
    ///
    /// May read the config file, when the process is root and `config` is
    /// `None`.
    pub(crate) fn new(cli: &'a Cli, config: Option<&'a Config>, name: &'static str) -> Self {
        let config = match config {
            Some(config) => std::borrow::Cow::Borrowed(config),
            None => std::borrow::Cow::Owned(privilege_only_config(cli, privilege::is_root())),
        };
        Self { cli, config, name }
    }

    /// Whether [`FileCommand::confine`] will change the process's user, so
    /// the command must open its inputs first.
    pub(crate) fn drops(&self) -> bool {
        early_exit_drops(self.cli, &self.config, self.name)
    }

    /// Drop, and check that the user dropped to holds `needs`.
    ///
    /// # Errors
    ///
    /// Exit 2 with the refusal's text ([`crate::early_exit::confine`]).
    /// Nothing was created.
    ///
    /// # Returns
    ///
    /// The proof the command's parsing step takes.
    ///
    /// # Side effects
    ///
    /// As [`confine_early_exit`].
    pub(crate) fn confine(
        &self,
        needs: &[crate::early_exit::Need],
    ) -> Result<crate::early_exit::Confined, PlanError> {
        let asked = early_exit_asked(self.cli, &self.config);
        crate::early_exit::confine_file_command(self.name, asked, needs).map_err(PlanError::arg)
    }
}

/// The configuration a command that reads none takes `[privilege]` from:
/// the config file when the process is `root`, else the defaults, which
/// name no user. A file that does not load counts as the defaults.
fn privilege_only_config(cli: &Cli, root: bool) -> Config {
    if !root {
        return Config::default();
    }
    load_config(cli)
        .map(|loaded| loaded.config)
        .unwrap_or_default()
}

/// The need of a command that writes `out` after its drop: to write in the
/// directory that holds it, where the copy is made and renamed.
pub(crate) fn output_need(out: &std::path::Path, what: &'static str) -> crate::early_exit::Need {
    let dir = match out.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => std::path::Path::new("."),
    };
    crate::early_exit::creatable_dir(dir, what)
}

/// What [`crate::early_exit::action`] is asked for a command of the capture
/// command line.
fn early_exit_asked<'a>(cli: &'a Cli, config: &'a Config) -> crate::early_exit::Asked<'a> {
    crate::early_exit::asked(effective_user(cli, config), None, cli.no_priv_drop(config))
}

/// Whether [`confine_early_exit`] for `name` will change the process's user.
#[must_use]
pub fn early_exit_drops(cli: &Cli, config: &Config, name: &str) -> bool {
    crate::early_exit::early_exit(name).is_some_and(|exit| {
        matches!(
            crate::early_exit::action(exit, early_exit_asked(cli, config)),
            crate::early_exit::Action::DropTo(_)
        )
    })
}

/// Handle `--vcon-spool-status`: print the spool's state as JSON and return
/// the exit code, or `None` when the flag is absent. The body is
/// feature-swapped so the caller contains no `cfg`.
///
/// Answers from [`crate::app::vcon_spool::snapshot`], the function behind the
/// MCP tool `vcon_spool_status` and `GET /v1/vcon/spool`, with every failed
/// record on one page. Reads no config: the spool is named on the command
/// line, and nothing else is read.
///
/// # Returns
///
/// `Some(0)` after printing the answer; `Some(1)` when a directory exists and
/// cannot be read, or the answer cannot be written to standard output;
/// `Some(2)` when the `vcon` feature is not compiled in; `None` when
/// `--vcon-spool-status` was not given.
///
/// # Side effects
///
/// Reads the spool's directories and failure records, and writes standard
/// output. Moves, creates and deletes nothing.
pub fn run_vcon_spool_status(cli: &Cli) -> Option<i32> {
    let spool = cli.vcon_forward_args.vcon_spool_status.as_ref()?;
    #[cfg(feature = "vcon")]
    {
        use crate::app::vcon_spool::{SpoolPage, snapshot};
        let status = match snapshot(spool, SpoolPage::all(), chrono::Utc::now()) {
            Ok(status) => status,
            Err(e) => {
                stderr_line!("--vcon-spool-status: {e}");
                return Some(1);
            }
        };
        match serde_json::to_string_pretty(&status) {
            Ok(text) => {
                use std::io::Write as _;
                let mut out = crate::output::stdout::lock();
                if let Err(e) = writeln!(out, "{text}").and_then(|()| out.flush()) {
                    crate::output::stdout::say_failed(&e);
                    return Some(1);
                }
                Some(0)
            }
            Err(e) => {
                stderr_line!("--vcon-spool-status: {e}");
                Some(1)
            }
        }
    }
    #[cfg(not(feature = "vcon"))]
    {
        let _ = spool;
        Some(report_uncompiled(
            &mut std::io::stderr().lock(),
            "--vcon-spool-status requires the 'vcon' feature (not compiled in)",
        ))
    }
}

/// Handle `--vcon-fetch`: read stored vCons by uuid and write each to a
/// file, and return the exit code, or `None` when the flag is absent. The
/// body is feature-swapped so the caller contains no `cfg`.
///
/// Applies the configuration `main` read (`read`, from [`read_config`]) for
/// `[vcon_fetch]` ([`apply_config`]) and opens no capture: the fetcher is a separate process that reads no packet, and clap
/// has already refused every capture flag beside it.
///
/// # Returns
///
/// `Some` exit code from [`crate::app::vcon_fetch::run`]; the exit code of
/// the config's refusal (1 for the file, 2 for a setting); when the
/// credential's file cannot be read or holds no credential, 1 if
/// `[vcon_fetch] auth_file` named it and 2 if `--vcon-fetch-auth-file` did;
/// 2 when `-` was given and standard input holds no usable uuid list;
/// 0 when a stop signal ended the read of standard input (the caller's
/// `release_run_and_exit` makes it 129 after SIGHUP);
/// `Some(2)` when the `vcon` feature is not compiled in; `None` when
/// `--vcon-fetch` was not given.
///
/// # Side effects
///
/// Reads the credential's file and, for `-`, standard
/// input; connects to the store; creates the output directory and writes a
/// file per container.
pub fn run_vcon_fetch(cli: &Cli, read: &Result<LoadedConfig, PlanError>) -> Option<i32> {
    if cli.vcon_fetch_args.vcon_fetch.is_empty() {
        return None;
    }
    #[cfg(feature = "vcon")]
    {
        use crate::app::vcon_fetch::{prepare, run_confined};
        let loaded = match apply_read_config(cli, read) {
            Ok(loaded) => loaded,
            Err(code) => return Some(code),
        };
        // A stop signal ends the wait for the list (STDIN-READ-IGNORES-STOP):
        // a blocking read restarts after the signal and would wait for
        // end-of-file.
        let read_stdin = || {
            crate::input_wait::read_to_string_unless_stopped(
                &mut std::io::stdin(),
                &crate::signals::shutdown_requested,
            )
        };
        match prepare(&cli.vcon_fetch_args, &loaded.config.vcon_fetch, read_stdin) {
            Ok(Some((settings, uuids))) => {
                // Started as root, the fetcher changes user once its
                // credential, keys and CA are read, before it creates the
                // output directory or connects.
                let confine = |settings: &crate::app::vcon_fetch::FetchSettings| {
                    let need =
                        crate::early_exit::creatable_dir(&settings.out_dir, "--vcon-fetch-out");
                    confine_early_exit(cli, &loaded.config, "--vcon-fetch", &[need])
                };
                Some(run_confined(
                    settings,
                    &uuids,
                    &crate::signals::shutdown_requested,
                    &confine,
                ))
            }
            // A stop, which exits 0, or 129 after SIGHUP, as every stop does.
            Ok(None) => {
                tracing::warn!(
                    "--vcon-fetch -: stopped while reading standard input; fetched nothing"
                );
                Some(0)
            }
            Err((code, msg)) => {
                tracing::error!("{msg}");
                Some(code)
            }
        }
    }
    #[cfg(not(feature = "vcon"))]
    {
        let _ = read;
        Some(report_uncompiled(
            &mut std::io::stderr().lock(),
            "--vcon-fetch requires the 'vcon' feature (not compiled in)",
        ))
    }
}

/// Handle `--vcon-resign`: re-sign a signed vCon for a long-term archive
/// (draft-ietf-vcon-vcon-core-05 section 6.2.3) and return the exit code, or
/// `None` when the flag is absent. Applies the configuration `main` read, so
/// `[vcon_input]` signer checks apply to the input; opens no capture.
#[must_use]
pub fn run_vcon_resign(cli: &Cli, read: &Result<LoadedConfig, PlanError>) -> Option<i32> {
    cli.vcon_resign_args.vcon_resign.as_ref()?;
    #[cfg(feature = "vcon")]
    {
        if let Err(code) = apply_read_config(cli, read) {
            return Some(code);
        }
        // The key, the certificate and the input's bytes are read first;
        // started as root, the run then drops before it parses the input.
        let prepared = match crate::app::vcon_resign::prepare(&cli.vcon_resign_args) {
            Ok(prepared) => prepared,
            Err((code, message)) => {
                tracing::error!("--vcon-resign: {message}");
                return Some(code);
            }
        };
        let config = read.as_ref().ok().map(|loaded| &loaded.config);
        let drop = FileCommand::new(cli, config, "--vcon-resign");
        let confined = match drop.confine(&[output_need(prepared.out(), "--vcon-resign-out")]) {
            Ok(confined) => confined,
            Err(refusal) => {
                crate::early_exit::report(&refusal.message);
                return Some(refusal.exit_code);
            }
        };
        let code = match prepared.finish(&confined) {
            Ok(path) => {
                tracing::info!("--vcon-resign: wrote '{}'", path.display());
                0
            }
            Err((code, message)) => {
                tracing::error!("--vcon-resign: {message}");
                code
            }
        };
        Some(code)
    }
    #[cfg(not(feature = "vcon"))]
    {
        let _ = read;
        Some(report_uncompiled(
            &mut std::io::stderr().lock(),
            "--vcon-resign requires the 'vcon' feature (not compiled in)",
        ))
    }
}

/// Handle `--vcon-audio-fetch`: fetch, check, decrypt and write the audio a
/// vCon names by `url`, and return the exit code, or `None` when the flag is
/// absent. Applies the configuration `main` read, so `[vcon_input]` opens the
/// container and decrypts the audio; opens no capture.
#[must_use]
pub fn run_vcon_audio_fetch(cli: &Cli, read: &Result<LoadedConfig, PlanError>) -> Option<i32> {
    cli.vcon_audio_fetch_args.vcon_audio_fetch.as_ref()?;
    #[cfg(feature = "vcon")]
    {
        let loaded = match apply_read_config(cli, read) {
            Ok(loaded) => loaded,
            Err(code) => return Some(code),
        };
        // Started as root, the command changes user once its keys, its CA
        // and the container are read, before it creates the output
        // directory or connects.
        let args = &cli.vcon_audio_fetch_args;
        let confine = || {
            let needs: Vec<_> = args
                .vcon_audio_fetch_out
                .iter()
                .map(|out| crate::early_exit::creatable_dir(out, "--vcon-audio-fetch-out"))
                .collect();
            confine_early_exit(cli, &loaded.config, "--vcon-audio-fetch", &needs)
        };
        let drops = early_exit_drops(cli, &loaded.config, "--vcon-audio-fetch");
        let code = match crate::app::vcon_audio_fetch::run_confined(args, drops, &confine) {
            Ok(paths) => {
                for path in paths {
                    tracing::info!("--vcon-audio-fetch: wrote '{}'", path.display());
                }
                0
            }
            Err((code, reasons)) => {
                for reason in reasons {
                    tracing::error!("--vcon-audio-fetch: {reason}");
                }
                code
            }
        };
        Some(code)
    }
    #[cfg(not(feature = "vcon"))]
    {
        let _ = read;
        Some(report_uncompiled(
            &mut std::io::stderr().lock(),
            "--vcon-audio-fetch requires the 'vcon' feature (not compiled in)",
        ))
    }
}

/// [`apply_config`] over the configuration `main` already read, printing the
/// refusal on stderr: the vCon forwarder and fetcher read no config of their
/// own, so the file is read once per process.
///
/// # Errors
///
/// The exit code of the read's refusal or of [`apply_config`]'s, after
/// printing its message.
#[cfg(feature = "vcon")]
fn apply_read_config(
    cli: &Cli,
    read: &Result<LoadedConfig, PlanError>,
) -> Result<LoadedConfig, i32> {
    let applied = match read {
        Ok(loaded) => apply_config(cli, loaded.clone()),
        Err(e) => Err(PlanError {
            exit_code: e.exit_code,
            message: e.message.clone(),
        }),
    };
    applied.map_err(|e| {
        stderr_line!("{}", e.message);
        e.exit_code
    })
}

/// Why a `--vcon-fetch` run's settings cannot be used, or `None` (also when
/// this is not a fetcher run). Feature-swapped: without the `vcon` feature
/// [`run_vcon_fetch`] refuses the run before the config is applied.
fn fetcher_settings_problem(
    cli: &Cli,
    config: &Config,
) -> Option<(crate::settings::Origin, String)> {
    if cli.vcon_fetch_args.vcon_fetch.is_empty() {
        return None;
    }
    #[cfg(feature = "vcon")]
    {
        crate::app::vcon_fetch::FetchPlan::resolve_refusal(&cli.vcon_fetch_args, &config.vcon_fetch)
            .err()
    }
    #[cfg(not(feature = "vcon"))]
    {
        // Nothing to resolve: no fetcher is compiled in.
        let _ = config;
        None
    }
}

/// The keys the vCon readers open containers with: each flag, else its
/// `[vcon_input]` key. Reads no file.
///
/// # Errors
///
/// A fingerprint that does not parse, with the origin of the setting that
/// gave it.
#[cfg(feature = "vcon")]
pub fn reader_keys(
    cli: &Cli,
    config: &Config,
) -> Result<crate::capture::vcon_input::ReaderKeys, (crate::settings::Origin, String)> {
    use crate::app::vcon_fetch::{AuthSource, signer_ca};
    use crate::settings::Origin;
    let flags = &cli.capture_args;
    let keys = &config.vcon_input;
    let key = match (&flags.vcon_key, &keys.key) {
        (Some(path), _) => Some(AuthSource {
            path: path.clone(),
            from: "--vcon-key",
            origin: Origin::CommandLine,
        }),
        (None, Some(path)) => Some(AuthSource {
            path: path.clone(),
            from: "[vcon_input] key",
            origin: Origin::ConfigFile,
        }),
        (None, None) => None,
    };
    let signer_ca = match (&flags.vcon_signer_ca, &keys.signer_ca) {
        (Some(path), _) => Some(signer_ca(path, "--vcon-signer-ca", Origin::CommandLine)),
        (None, Some(path)) => Some(signer_ca(
            path,
            "[vcon_input] signer_ca",
            Origin::ConfigFile,
        )),
        (None, None) => None,
    };
    let signer_sha256 = match (&flags.vcon_signer_sha256, &keys.signer_sha256) {
        (Some(text), _) => Some(
            crate::config::parse_sha256_fingerprint(text)
                .map_err(|e| (Origin::CommandLine, format!("--vcon-signer-sha256: {e}")))?,
        ),
        (None, Some(text)) => Some(crate::config::parse_sha256_fingerprint(text).map_err(|e| {
            (
                Origin::ConfigFile,
                format!("[vcon_input] signer_sha256: {e}"),
            )
        })?),
        (None, None) => None,
    };
    let x5u_ca = match (&flags.vcon_x5u_ca, &keys.x5u_ca) {
        (Some(path), _) => Some(crate::app::vcon_fetch::signer_ca(
            path,
            "--vcon-x5u-ca",
            Origin::CommandLine,
        )),
        (None, Some(path)) => Some(crate::app::vcon_fetch::signer_ca(
            path,
            "[vcon_input] x5u_ca",
            Origin::ConfigFile,
        )),
        (None, None) => None,
    };
    Ok(crate::capture::vcon_input::ReaderKeys {
        key,
        signer_ca,
        signer_sha256,
        x5u_ca,
    })
}

/// Why a `--vcon-forward` run's settings cannot be used, or `None` (also
/// when this is not a forwarder run). Feature-swapped: without the `vcon`
/// feature [`run_vcon_forward`] refuses the run before the config is applied.
fn forwarder_settings_problem(
    cli: &Cli,
    config: &Config,
) -> Option<(crate::settings::Origin, String)> {
    cli.vcon_forward_args.vcon_forward.as_ref()?;
    #[cfg(feature = "vcon")]
    {
        crate::app::vcon_forward::ForwardPlan::resolve_refusal(
            &cli.vcon_forward_args,
            &config.vcon_forward,
        )
        .err()
    }
    #[cfg(not(feature = "vcon"))]
    {
        // Nothing to resolve: no forwarder is compiled in.
        let _ = config;
        None
    }
}

/// Make `algorithms` the signature algorithms that count in this process
/// (`--signature-algorithms`, `[signatures] algorithms`); `None` leaves all.
///
/// Called once, by `main`, before anything is signed or verified.
///
/// # Side effects
///
/// Sets a process-wide value, and logs the list when one is given.
pub fn install_signature_algorithms(algorithms: Option<Vec<crate::config::SignatureAlgorithm>>) {
    let Some(algorithms) = algorithms else { return };
    let names: Vec<&str> = algorithms.iter().map(|a| a.name()).collect();
    tracing::info!("signature algorithms that count: {}", names.join(", "));
    #[cfg(feature = "vcon")]
    if let Err(e) = crate::output::vcon_jose::install_allowed_algorithms(algorithms) {
        tracing::error!("{e}");
    }
}

/// Make `profile` the TLS profile every TLS client and listener of this
/// process is built from (`--tls-profile`, `[tls] profile`), with a classical
/// key exchange only when `allow_classical` is set
/// (`--allow-classical-tls` / `--no-classical-tls`, `[tls]
/// allow_classical_tls`).
///
/// Called once, by `main` and by the subcommands that build TLS endpoints,
/// before any is built. A second call with other rules is a defect and is
/// logged; the first ones stay.
///
/// # Side effects
///
/// Sets a process-wide value.
pub fn install_tls_rules(profile: crate::config::TlsProfile, allow_classical: bool) {
    #[cfg(any(
        feature = "hep",
        feature = "api",
        feature = "metrics",
        feature = "vcon",
        feature = "g729"
    ))]
    if let Err(e) = crate::tls_files::install_rules(crate::tls_files::TlsRules {
        profile,
        allow_classical,
    }) {
        tracing::error!("{e:#}");
    }
    #[cfg(not(any(
        feature = "hep",
        feature = "api",
        feature = "metrics",
        feature = "vcon",
        feature = "g729"
    )))]
    let _ = (profile, allow_classical);
}

/// Load the configuration file and apply the `[limits]` section's parser /
/// dialog caps: [`read_config`], then [`apply_config`].
///
/// # Errors
///
/// As for [`read_config`] and [`apply_config`].
///
/// # Side effects
///
/// As for [`read_config`] and [`apply_config`].
pub fn load_config(cli: &Cli) -> Result<LoadedConfig, PlanError> {
    apply_config(cli, read_config(cli)?)
}

/// Read the configuration file, applying nothing in it.
///
/// Split from [`apply_config`] so `main` can read the file once, early, and
/// apply it later: the node name (`[capture] node_name`) has to be declared
/// before the run provenance record is written, and that record is written
/// before the config's settings take effect.
///
/// # Errors
///
/// Returns a `PlanError` (exit code 1) when the config file cannot be
/// loaded or parsed.
///
/// # Side effects
///
/// Reads the config file from disk, logging its path when found; unknown
/// keys are warned about.
pub fn read_config(cli: &Cli) -> Result<LoadedConfig, PlanError> {
    match Config::load(cli.config_args.config.as_deref(), cli.config_args.no_config) {
        Ok(loaded) => {
            if let Some(ref source) = loaded.source {
                tracing::info!("Loaded config from {}", source.display());
            }
            Ok(loaded)
        }
        Err(e) => Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        }),
    }
}

/// Validate a configuration [`read_config`] read and apply the `[limits]`
/// section's parser / dialog caps.
///
/// # Errors
///
/// Returns a `PlanError` (exit code 1) when a section fails validation, or
/// exit code 2 when a refusal names a flag.
///
/// # Side effects
///
/// Mutates process-global parser and dialog-store limits via
/// `set_parser_limits` / `set_max_messages_per_dialog`, and installs the
/// topology-hiding Call-ID decoder via `set_th_callid` (`tls` builds).
pub fn apply_config(cli: &Cli, mut loaded: LoadedConfig) -> Result<LoadedConfig, PlanError> {
    // One flag for every destination of this run; each has its own key.
    if cli.listener_args.allow_http {
        loaded.config.allow_http_everywhere();
    }
    if let Err(e) = loaded.config.limits.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [security] is validated for the same reason [limits] is: a key that
    // reaches the wire must not be accepted here and refused as a flag.
    if let Err(e) = loaded.config.security.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [sip] carries the leg-correlation window, which decides which dialogs
    // are reported as one call. Refused here for the same reason as the two
    // above: `--leg-correlation-window` refuses 0, so the file must too.
    if let Err(e) = loaded.config.sip.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [diagnosis] decides whether a working call is REPORTED as broken, so a
    // nonsense threshold has to fail the run rather than quietly report every
    // dialog in the capture.
    if let Err(e) = loaded.config.diagnosis.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [media.codec_ie] decides what a MOS MEANS for every codec sipnab has no
    // published impairment for, so an out-of-range figure has to fail the run:
    // clamped, it would be a number the operator did not write, reported
    // afterwards as grounded in their declaration.
    if let Err(e) = loaded.config.media.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [vcon_forward] keys are held to the rules their flags follow: the
    // ranges, the kind names, and the back-off pair.
    if let Err(e) = loaded.config.vcon_forward.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [vcon] compress, the default of every encrypting [[vcon.rule]].
    if let Err(e) = loaded.config.vcon.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [vcon_fetch] keys likewise: the ranges and the kind name.
    if let Err(e) = loaded.config.vcon_fetch.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [signatures] algorithms: an empty list would refuse every signature.
    if let Err(e) = loaded.config.signatures.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [vcon_input] signer_sha256, by the rule --vcon-signer-sha256 follows.
    if let Err(e) = loaded.config.vcon_input.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [names] carries dns_cache_entries, which --dns-cache-entries refuses at
    // 0; the file must too, and until now [names] was the one section with no
    // validator wired in here at all.
    if let Err(e) = loaded.config.names.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [hep] send_queue_mib and send_timeout_secs, held to the ranges
    // --hep-send-queue and --hep-send-timeout accept.
    if let Err(e) = loaded.config.hep.validate() {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [display] color is refused for a spelling `--color` refuses, a
    // [theme] color or [keybindings] key for one the TUI cannot parse, and
    // every path-valued key for an empty path its flag refuses: the file must
    // not be the lenient way in.
    if let Err(e) = loaded
        .config
        .display
        .validate()
        .and_then(|()| loaded.config.capture.validate())
        .and_then(|()| loaded.config.filter.validate())
        .and_then(|()| loaded.config.theme.validate())
        .and_then(|()| loaded.config.keybindings.validate())
        .and_then(|()| loaded.config.validate_paths())
    {
        return Err(PlanError {
            exit_code: 1,
            message: e.to_string(),
        });
    }

    // [quality] is validated as a RESOLVED band set rather than as a section,
    // because an unreachable middle can be assembled from both sources: a warn
    // boundary in the file and its bad boundary on the command line. Checking
    // the file alone would refuse a pair the flags go on to fix, and accept
    // the pair they go on to break.
    if let Err(msg) = cli.quality_bands(&loaded.config).validate() {
        let (exit_code, message) = cli.quality_band_refusal(&msg);
        return Err(PlanError { exit_code, message });
    }

    // Every listener's TLS files, resolved from the flags and the file
    // together: a certificate from one and its key from the other is a pair,
    // and half a pair from either is refused here, before anything listens,
    // naming the flag and the key. Exit 2 when the command line gave part of
    // the pair, 1 when the file alone did.
    if let Some((origin, problem)) = cli.tls_settings_refusal(&loaded.config) {
        return Err(PlanError::refused(origin, problem));
    }

    // The forwarder's settings, resolved from its flags and [vcon_forward]
    // together by the forwarder's own resolver: a URL or a credential from
    // either source, refused here naming the flag or key, before the
    // forwarder reads a file or connects. Exit 2 for a flag, 1 for a URL
    // the file alone gave.
    if let Some((origin, problem)) = forwarder_settings_problem(cli, &loaded.config) {
        return Err(PlanError::refused(origin, problem));
    }

    // The fetcher's settings, by the fetcher's own resolver, the same way.
    if let Some((origin, problem)) = fetcher_settings_problem(cli, &loaded.config) {
        return Err(PlanError::refused(origin, problem));
    }

    // How every vCon reader in this process opens a signed or encrypted
    // container. The files are read when the first container is.
    #[cfg(feature = "vcon")]
    match reader_keys(cli, &loaded.config) {
        Ok(keys) => crate::capture::vcon_input::set_reader_keys(keys),
        Err((origin, problem)) => return Err(PlanError::refused(origin, problem)),
    }
    #[cfg(feature = "vcon")]
    crate::capture::vcon_input::set_supported_critical(
        loaded.config.vcon_input.supported_critical.clone(),
    );

    // Apply configurable security limits from the [limits] section.
    if let Some(v) = loaded.config.limits.max_header_line {
        crate::sip::parser::set_parser_limits(
            v as usize,
            loaded
                .config
                .limits
                .max_headers_per_message
                .map(|h| h as usize)
                .unwrap_or(crate::sip::parser::DEFAULT_MAX_HEADERS_PER_MESSAGE),
        );
    } else if let Some(v) = loaded.config.limits.max_headers_per_message {
        crate::sip::parser::set_parser_limits(
            crate::sip::parser::DEFAULT_MAX_HEADER_LINE_LEN,
            v as usize,
        );
    }
    if let Some(v) = loaded.config.limits.max_messages_per_dialog {
        crate::sip::dialog_store::set_max_messages_per_dialog(v as usize);
    }
    // `--drop-method` / `--only-method` add to `[capture] drop_methods` /
    // `only_methods`; every DialogStore built from here on filters at ingest.
    {
        let (drop, only) = cli.method_filter(&loaded.config);
        crate::sip::dialog_store::set_method_filter(drop, only);
    }
    if let Some(v) = loaded.config.limits.idle_compact_after_secs {
        crate::sip::dialog_store::set_idle_compact_after_secs(v as i64);
    }
    if let Some(v) = loaded.config.limits.keep_messages_per_idle_dialog {
        crate::sip::dialog_store::set_keep_messages_per_idle_dialog(v as usize);
    }
    // Resolved rather than read off the config: `--active-idle-window` must
    // beat the key, and the same window has to reach every `DialogStore` in the
    // process because every one of them publishes the same two gauges.
    crate::sip::dialog_store::set_active_idle_window_secs(
        cli.active_idle_window_secs(&loaded.config) as i64,
    );

    // The OpenSIPS E_SIPNAB_TH_MAP table's bound and lifetime, for every
    // store this process builds (validated > 0 by SipConfig::validate).
    crate::sip::dialog_store::set_th_mapping_limits(
        loaded
            .config
            .sip
            .th_mapping_max
            .unwrap_or(crate::sip::th_mapping::DEFAULT_MAX_MAPPINGS),
        loaded
            .config
            .sip
            .th_mapping_ttl_secs
            .unwrap_or(crate::sip::th_mapping::DEFAULT_TTL_SECS),
    );

    // The OpenSIPS topology-hiding Call-ID secret, read once from its file
    // and installed for every store this process builds. A secret that cannot
    // be read fails the run: running without it would quietly fall back to
    // the timing guess the operator configured the secret to replace. The
    // error names the file and the rule, never the secret.
    #[cfg(feature = "tls")]
    match crate::sip::th_callid::from_config(&loaded.config.sip) {
        Ok(Some(th)) => {
            if th.source() == crate::sip::th_callid::SecretSource::OpenSipsDefault {
                tracing::warn!(
                    "[sip] th_callid_secret = \"opensips-default\": decoding hidden Call-IDs \
                     with the OpenSIPS default secret, which is public and hides nothing"
                );
            }
            crate::sip::dialog_store::set_th_callid(std::sync::Arc::new(th));
        }
        Ok(None) => {}
        Err(message) => {
            return Err(PlanError {
                exit_code: 1,
                message,
            });
        }
    }

    // Three caps that reach code no config is threaded to: streams are created
    // by the batch runner, the TUI, every `--cores` shard and the WASM entry
    // point, and both byte ceilings guard free functions the file loaders and
    // the decryptor call. Declared here, once, so a value cannot be honored on
    // one surface and ignored on another.
    //
    // Resolved rather than read straight off the config, because each has a
    // flag that must win over the file — see the resolvers on `Cli`.
    crate::rtp::stream::set_lost_seq_log_cap(cli.lost_sequence_log_cap(&loaded.config));
    // The quality-snapshot period reaches streams the same four ways and for
    // the same reason. Declared beside the loss cap because both are read by
    // `RtpStream::new`, and a period declared on one code path and not the
    // other would give two streams of one capture different trend resolutions.
    crate::rtp::stream::set_quality_interval_secs(cli.quality_interval_secs(&loaded.config));
    crate::capture::pcapng_meta::set_max_metadata_file_bytes(
        cli.metadata_file_byte_cap(&loaded.config),
    );
    crate::capture::pcap_reader::set_max_gunzip_bytes(cli.gunzip_byte_cap(&loaded.config));
    // Same argument again, twice. A `TcpReassembler` is built by the batch
    // runner, the TUI and every `--cores` shard; the WebSocket unwrap runs on
    // all of those plus the WASM entry point. Neither is threaded a config.
    crate::capture::reassembly::set_max_tcp_buffer(cli.tcp_buffer_cap(&loaded.config));
    // And the retention beside the ceiling, for the same reason: the TTL is
    // read by `PacketProcessor::with_max_sessions`, which the batch runner, the
    // TUI and every `--cores` shard call for themselves.
    crate::capture::reassembly::set_reassembly_ttl_secs(cli.reassembly_ttl_secs(&loaded.config));
    // And the codec impairment table, for the same reason again: `estimate_mos`
    // is a free function the CLI, the REST API, the filter DSL, the Prometheus
    // exporter and the TUI all reach, and none of them is threaded a config. A
    // declaration honored on some of those would be two surfaces reporting
    // different MOS for one stream.
    // The listening context, for the same reason and by the same route: a
    // wideband score reached over REST and over MCP must be the same number,
    // and neither surface is threaded a config. An unrecognized spelling is
    // left at the default rather than guessed -- the value is named in every
    // score, so a reader sees which one is in force.
    if let Some(ctx) = loaded
        .config
        .media
        .listening_context
        .as_deref()
        .and_then(crate::rtp::emodel_wb::ListeningContext::parse)
    {
        crate::rtp::emodel_wb::set_listening_context(ctx);
    }
    crate::rtp::quality::set_codec_ie_table(
        loaded
            .config
            .media
            .codec_ie
            .as_ref()
            .map(|t| t.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default(),
    );
    // Parsed here rather than at the flush site so a malformed range fails the
    // RUN, naming the source that carried it, instead of silently reverting to
    // the shipped ports on every packet.
    match cli.ws_port_range(&loaded.config) {
        Ok(range) => crate::capture::websocket::set_ws_port_range(range),
        Err(e) => {
            // A malformed flag is an argument error, exit 2, as a malformed
            // `--portrange` is; a malformed key is a config error, exit 1.
            // `ws_port_range` says which by the error's kind.
            let origin = crate::settings::Origin::of(matches!(e, crate::Error::CliValidation(_)));
            return Err(PlanError::refused(origin, e.to_string()));
        }
    }

    Ok(loaded)
}

/// The TOML text `config` with each URL in it as
/// [`shown_url`](super::run_provenance::shown_url) writes it, and every other
/// character as it was.
///
/// # Errors
///
/// `config` is not valid TOML.
fn shown_config(config: &str) -> Result<String, crate::Error> {
    use toml_edit::{Item, Value};
    fn value(at: &mut Value) {
        match at {
            Value::String(text) if text.value().contains("://") => {
                let shown = super::run_provenance::shown_url(text.value());
                if shown != *text.value() {
                    let decor = text.decor().clone();
                    *at = Value::from(shown);
                    *at.decor_mut() = decor;
                }
            }
            Value::Array(values) => values.iter_mut().for_each(value),
            Value::InlineTable(table) => table.iter_mut().for_each(|(_, v)| value(v)),
            _ => {}
        }
    }
    fn item(at: &mut Item) {
        match at {
            Item::Value(v) => value(v),
            Item::Table(table) => table.iter_mut().for_each(|(_, i)| item(i)),
            Item::ArrayOfTables(tables) => tables
                .iter_mut()
                .for_each(|table| table.iter_mut().for_each(|(_, i)| item(i))),
            Item::None => {}
        }
    }
    let mut document: toml_edit::DocumentMut = config
        .parse()
        .map_err(|e: toml_edit::TomlError| crate::Error::ConfigSerialize(e.message().into()))?;
    document.iter_mut().for_each(|(_, i)| item(i));
    Ok(document.to_string())
}

/// Handle `--dump-config`: print the version, the file read, and the keys
/// that file sets as TOML to stdout. Defaults and flags are not shown, and a
/// URL is shown without its credentials.
/// Returns the process exit code (0 on success, 1 when the config fails to
/// serialize).
pub fn dump_config(loaded: &LoadedConfig) -> i32 {
    outln!("sipnab v{}", cli::build_version());
    outln!();
    if let Some(ref source) = loaded.source {
        outln!("# Loaded from: {}", source.display());
        for p in &loaded.shadowed {
            outln!("# Also present and NOT read: {}", p.display());
        }
    } else {
        outln!("# No config file loaded (defaults only)");
    }
    match loaded.config.dump().and_then(|text| shown_config(&text)) {
        Ok(toml_str) => {
            outln!("{toml_str}");
            0
        }
        Err(e) => {
            stderr_line!("Failed to dump config: {e}");
            1
        }
    }
}

// ── Autostop parsing ───────────────────────────────────────────────────

/// Parse an `--autostop` condition string.
///
/// Supported formats:
/// - `duration:N` — stop after N seconds
/// - `filesize:N` — stop when the output file reaches N mebibytes
///
/// Returns `(Option<Duration>, Option<filesize_bytes>)`.
///
/// The size is returned in BYTES, converted here through
/// [`crate::capture::writer::mib_to_bytes`], because the capture loop compares
/// it against `PcapWriter::bytes_written`. Returning megabytes left the loop
/// holding the second half of a unit conversion, and it disagreed with
/// `--split filesize` — the identically spelled condition on the same file.
pub(crate) fn parse_autostop(
    s: &str,
) -> Result<(Option<std::time::Duration>, Option<u64>), String> {
    let parts: Vec<&str> = s.splitn(2, ':').collect();
    if parts.len() != 2 {
        return Err(format!(
            "Expected format 'duration:N' or 'filesize:N', got '{s}'"
        ));
    }
    let key = parts[0];
    let value: u64 = parts[1]
        .parse()
        .map_err(|_| format!("Invalid autostop value: '{}'", parts[1]))?;
    if value == 0 {
        return Err(format!(
            "autostop {key} must be > 0, got 0 (0 stops the capture immediately)"
        ));
    }

    match key {
        "duration" => Ok((Some(std::time::Duration::from_secs(value)), None)),
        "filesize" => Ok((None, Some(crate::capture::writer::mib_to_bytes(value)))),
        _ => Err(format!(
            "Unknown autostop condition: '{key}'. Expected 'duration' or 'filesize'"
        )),
    }
}

/// The refusal of `--split-keep N` without `--split`.
///
/// `--split-keep` deletes the older files rotation creates. With no `--split`
/// nothing rotates, so the flag would do nothing and say nothing. A run that
/// asks for a ring buffer it will not get is refused instead (exit 2). `0`
/// already means "off" and is accepted alone.
///
/// # Arguments
///
/// * `split_keep` — `--split-keep`, as given.
/// * `split_given` — whether the run has `--split`.
///
/// # Returns
///
/// The refusal (exit 2), or `None` when the pair is coherent.
fn split_keep_refusal(split_keep: Option<u32>, split_given: bool) -> Option<PlanError> {
    match split_keep {
        Some(n) if n > 0 && !split_given => Some(PlanError::arg(format!(
            "--split-keep {n} needs --split: nothing rotates without it, so there is no older split file to delete. Add --split filesize:N or --split duration:N, or drop --split-keep."
        ))),
        _ => None,
    }
}

// ── Filter expression building ──────────────────────────────────────

/// The DSL form of `-c` / `--calls-only`: dialogs an INVITE started, the
/// rule [`crate::sip::matcher::calls_only_admits`] applies per message.
const CALLS_ONLY_EXPR: &str = "method == 'INVITE'";

/// Build the dialog filter every post-capture output selects with: the
/// selection from [`build_selection_expr`], then the `--since`/`--until`
/// window, so every output that honors `--filter` honors `-c` and the window.
///
/// # Errors
///
/// As [`build_selection_expr`].
pub(crate) fn build_filter_expr(
    cli: &Cli,
    config: &Config,
) -> Result<Option<FilterExpr>, PlanError> {
    // The `--since`/`--until` window joins the one compiled filter, so every
    // output that honors `--filter` honors the window.
    Ok(FilterExpr::with_time_window(
        build_selection_expr(cli, config)?,
        cli.matching_args.since,
        cli.matching_args.until,
    ))
}

/// The selection before the time window: the expression from
/// [`filter_expr_from_sources`], narrowed to calls when
/// `-c` / `--calls-only` is set. `-c` was applied only to the per-message
/// printout, so `--json-dialogs`, `--report` and the exports still listed
/// OPTIONS, REGISTER and SUBSCRIBE dialogs (#474); folding it in here gives
/// every output that selects through [`crate::sip::dsl::select_dialogs`] the
/// same answer.
///
/// # Errors
///
/// As [`filter_expr_from_sources`].
fn build_selection_expr(cli: &Cli, config: &Config) -> Result<Option<FilterExpr>, PlanError> {
    let base = filter_expr_from_sources(cli, config)?;
    if !cli.mode_args.calls_only {
        return Ok(base);
    }
    let text = match &base {
        Some(f) => format!("({CALLS_ONLY_EXPR}) AND ({})", f.source()),
        None => CALLS_ONLY_EXPR.to_owned(),
    };
    FilterExpr::parse(&text).map(Some).map_err(|e| {
        PlanError::arg(format!(
            "Internal error building the --calls-only filter: {e}"
        ))
    })
}

/// The sealing keys of one `[[vcon.rule]]`, each its own value or, when it
/// sets none, the `[vcon]` section's.
///
/// A rule encrypts when it has an `encrypt_to`, its own or the section's.
/// The section's `sign_key`, `sign_cert` and `compress` apply only to a rule
/// that encrypts, so a rule that does not encrypt is not refused for keys it
/// did not set; its own are refused as before.
#[cfg(feature = "vcon")]
struct RuleSealing<'a> {
    /// The certificates the rule encrypts to.
    encrypt_to: Option<&'a [std::path::PathBuf]>,
    /// The key the rule signs with.
    sign_key: Option<&'a std::path::Path>,
    /// The chain of `sign_key`.
    sign_cert: Option<&'a std::path::Path>,
    /// `none` or `gzip`.
    compress: Option<&'a str>,
    /// The rule's own `sign_only`: write the signed form alone.
    sign_only: bool,
}

#[cfg(feature = "vcon")]
impl<'a> RuleSealing<'a> {
    /// `rule`'s keys, each falling back to `section`'s.
    fn of(rule: &'a crate::config::VconRuleConfig, section: &'a crate::config::VconConfig) -> Self {
        let sign_only = rule.sign_only.unwrap_or(false);
        // A sign_only rule asked for the signed form alone: it takes the
        // section's signing keys and not its recipient.
        let own = rule.encrypt_to.as_ref().map(crate::config::PathList::paths);
        let encrypt_to = if sign_only {
            own
        } else {
            own.or(section
                .encrypt_to
                .as_ref()
                .map(crate::config::PathList::paths))
        };
        let inherit = encrypt_to.is_some() || sign_only;
        let pick = |own: Option<&'a std::path::Path>, theirs: Option<&'a std::path::Path>| {
            own.or(if inherit { theirs } else { None })
        };
        Self {
            encrypt_to,
            sign_key: pick(rule.sign_key.as_deref(), section.sign_key.as_deref()),
            sign_cert: pick(rule.sign_cert.as_deref(), section.sign_cert.as_deref()),
            compress: rule.compress.as_deref().or(if inherit {
                section.compress.as_deref()
            } else {
                None
            }),
            sign_only,
        }
    }
}

/// The compression of the encrypting `[[vcon.rule]]` named `name`: its
/// `compress` value, `none` when unset.
///
/// # Errors
///
/// A value other than `none` or `deflate`, naming the rule.
#[cfg(feature = "vcon")]
fn rule_compression(
    name: &str,
    compress: Option<&str>,
) -> Result<crate::output::vcon_jose::Compression, String> {
    compress.map_or(Ok(crate::output::vcon_jose::Compression::None), |value| {
        crate::output::vcon_jose::Compression::parse(value)
            .map_err(|e| format!("[[vcon.rule]] '{name}' has {e}"))
    })
}

/// The run's export rules: each `[[vcon.rule]]`, then the rule
/// `--export-vcon-when` with `--export-vcon-dir` make.
///
/// # Errors
///
/// A `PlanError` naming the rule: exit code 1 for a `[[vcon.rule]]` (a
/// config-file value) with an unusable name, a name used twice, no `dir`, an
/// `audio` other than `inline` or `omit`, or a `when` that does not resolve;
/// the flag rule's errors are [`build_vcon_filter_expr`]'s.
#[cfg(feature = "vcon")]
pub(crate) fn vcon_rules(
    cli: &Cli,
    config: &Config,
) -> Result<Vec<crate::app::batch::VconRule>, PlanError> {
    use crate::app::batch::{
        RuleAdditions, RuleAudio, RuleAudioFormat, RuleGrouping, RuleTags, VconRule,
    };
    let refuse = |message: String| PlanError::refused(crate::settings::Origin::ConfigFile, message);
    if let Some(e) = cli.inert_redaction_refusal(config) {
        return Err(PlanError::arg(e.to_string()));
    }
    if let Some(message) = cli.live_export_refusal(
        !cli.has_input() && !config.vcon.rule.is_empty(),
        "[[vcon.rule]]",
    ) {
        return Err(PlanError::arg(message));
    }
    // The flag rule first, so a run with only the flags keeps rule 0 as its
    // one rule, as every run before [[vcon.rule]] had.
    let mut rules: Vec<VconRule> = Vec::new();
    if let (Some(filter), Some(dir)) = (
        build_vcon_filter_expr(cli, config)?,
        cli.output_args.export_vcon_dir.clone(),
    ) {
        rules.push(VconRule {
            name: crate::app::batch::FLAG_RULE.to_owned(),
            filter,
            dir,
            audio: RuleAudio::Inline,
            max_inline: None,
            audio_url_base: None,
            audio_format: RuleAudioFormat::Wav,
            grouping: RuleGrouping::Leg,
            enrich: Vec::new(),
            live_audio: false,
            live_rtp: None,
            live: false,
            sealing: None,
            sealed_updates: crate::app::batch::SealedUpdates::NewUuid,
            additions: RuleAdditions::default(),
        });
    }
    for rule in &config.vcon.rule {
        let name = &rule.name;
        if !crate::sip::named_filters::valid_name(name) {
            return Err(refuse(format!(
                "[[vcon.rule]] name '{name}' is not usable: a name is 1 to {} ASCII \
                 letters, digits, '-' or '_', starting with a letter or digit",
                crate::sip::named_filters::MAX_FILTER_NAME_LEN
            )));
        }
        if rules.iter().any(|r| &r.name == name) {
            return Err(refuse(format!(
                "[[vcon.rule]] name '{name}' is used by two rules; each rule needs its own"
            )));
        }
        let Some(dir) = rule.dir.clone() else {
            return Err(refuse(format!(
                "[[vcon.rule]] '{name}' has no dir: say where its containers go"
            )));
        };
        let audio = RuleAudio::parse(rule.audio.as_deref())
            .map_err(|why| refuse(format!("[[vcon.rule]] '{name}' has {why}")))?;
        let grouping = RuleGrouping::parse(rule.grouping.as_deref())
            .map_err(|why| refuse(format!("[[vcon.rule]] '{name}' has {why}")))?;
        let audio_format =
            RuleAudioFormat::parse(rule.audio_format.as_deref(), RuleAudioFormat::OPUS_BUILT)
                .map_err(|why| refuse(format!("[[vcon.rule]] '{name}' has {why}")))?;
        if audio == RuleAudio::Omit && rule.audio_format.is_some() {
            return Err(refuse(format!(
                "[[vcon.rule]] '{name}' has audio_format without audio = 'inline' or 'url': \
                 the rule carries no audio to format"
            )));
        }
        let sealed_updates =
            crate::app::batch::SealedUpdates::parse(rule.sealed_updates.as_deref())
                .map_err(|why| refuse(format!("[[vcon.rule]] '{name}' has {why}")))?;
        // core-05 section 2.4.1: a by-reference url uses HTTPS.
        let audio_url_base = match (audio, rule.audio_url_base.as_deref()) {
            (RuleAudio::Url, None) => {
                return Err(refuse(format!(
                    "[[vcon.rule]] '{name}' has audio = 'url' and no audio_url_base: say \
                     where your storage serves the audio files sipnab writes beside the containers"
                )));
            }
            (RuleAudio::Url, Some(base)) if !base.starts_with("https://") => {
                let base = super::run_provenance::shown_url(base);
                return Err(refuse(format!(
                    "[[vcon.rule]] '{name}' has audio_url_base '{base}': a vCon names \
                     external media over https (draft-ietf-vcon-vcon-core-05 section 2.4.1)"
                )));
            }
            (RuleAudio::Url, Some(base)) => Some(base.trim_end_matches('/').to_owned()),
            _ => None,
        };
        // core-05 section 6.3: the encrypted form is the signed form,
        // encrypted, so an encrypting rule signs too.
        let inherited = RuleSealing::of(rule, &config.vcon);
        let sealing = match (
            inherited.encrypt_to,
            inherited.sign_key,
            inherited.sign_cert,
        ) {
            (Some(_), _, _) if inherited.sign_only => {
                return Err(refuse(format!(
                    "[[vcon.rule]] '{name}' has sign_only and encrypt_to: sign_only writes \
                     the signed form alone, encrypt_to the encrypted form; keep one"
                )));
            }
            (Some([]), _, _) => {
                return Err(refuse(format!(
                    "[[vcon.rule]] '{name}' has encrypt_to as an empty list: name at least \
                     one recipient certificate"
                )));
            }
            (None, Some(key), Some(cert)) if inherited.sign_only => Some(
                crate::output::vcon_jose::load_signing(key, cert)
                    .map_err(|e| refuse(format!("[[vcon.rule]] '{name}': {e}")))?
                    .compressed(rule_compression(name, inherited.compress).map_err(refuse)?),
            ),
            (None, _, _) if inherited.sign_only => {
                return Err(refuse(format!(
                    "[[vcon.rule]] '{name}' has sign_only and needs sign_key and sign_cert: \
                     the signed form is signed with them \
                     (draft-ietf-vcon-vcon-core-05 section 6.2)"
                )));
            }
            (None, None, None) => None,
            (None, _, _) => {
                return Err(refuse(format!(
                    "[[vcon.rule]] '{name}' has sign_key or sign_cert without encrypt_to: \
                     sipnab signs a container as the inner layer of the encrypted form, or \
                     alone with sign_only = true"
                )));
            }
            (Some(_), None, _) | (Some(_), _, None) => {
                return Err(refuse(format!(
                    "[[vcon.rule]] '{name}' has encrypt_to and needs sign_key and sign_cert: \
                     the encrypted form encrypts the signed form \
                     (draft-ietf-vcon-vcon-core-05 section 6.3)"
                )));
            }
            (Some(to), Some(key), Some(cert)) => Some(
                crate::output::vcon_jose::load_sealing(to, key, cert)
                    .map_err(|e| refuse(format!("[[vcon.rule]] '{name}': {e}")))?
                    .compressed(rule_compression(name, inherited.compress).map_err(refuse)?),
            ),
        };
        // core-05 section 6.2.2: the signature carries x5c or x5u, and x5u
        // is an HTTPS URL. sipnab writes x5u beside x5c.
        let sealing =
            match (sealing, rule.sign_cert_url.as_deref()) {
                (sealing, None) => sealing,
                (Some(sealing), Some(url)) => Some(sealing.with_cert_url(url).map_err(|e| {
                    refuse(format!("[[vcon.rule]] '{name}' has sign_cert_url: {e}"))
                })?),
                (None, Some(_)) => {
                    return Err(refuse(format!(
                        "[[vcon.rule]] '{name}' has sign_cert_url without a signing key: it names \
                     the certificate of sign_key, on a rule with encrypt_to or sign_only = true"
                    )));
                }
            }
            .map(std::sync::Arc::new);
        if sealing.is_none() && rule.compress.is_some() {
            return Err(refuse(format!(
                "[[vcon.rule]] '{name}' has compress without encrypt_to: compress applies \
                 to the encrypted form, or to the signed form with sign_only = true"
            )));
        }
        let text = resolved_filter_text(&rule.when, cli, config)
            .map_err(|e| refuse(format!("[[vcon.rule]] '{name}': {}", e.message)))?;
        let filter = FilterExpr::parse(&text).map_err(|e| {
            refuse(format!(
                "[[vcon.rule]] '{name}': 'when' is not a valid filter expression: {e}"
            ))
        })?;
        let filter = FilterExpr::with_time_window(
            Some(filter),
            cli.matching_args.since,
            cli.matching_args.until,
        )
        .ok_or_else(|| refuse(format!("[[vcon.rule]] '{name}': no filter")))?;
        // A CC header must be a header name (an RFC 3261 token): anything
        // else matches no header and would leave the parameter silently
        // empty on every call.
        for (key, header) in [
            ("campaign_header", &rule.campaign_header),
            ("skill_header", &rule.skill_header),
            ("interaction_id_header", &rule.interaction_id_header),
        ] {
            if let Some(header) = header
                && (header.is_empty() || !header.bytes().all(crate::sip::parser::is_token_byte))
            {
                return Err(refuse(format!(
                    "[[vcon.rule]] '{name}' has {key} = '{header}', which is not a SIP \
                     header name: use letters, digits and '-', such as 'X-Queue'"
                )));
            }
        }
        // Each named filter `when` references, compiled on its own, so the
        // container can say which of them the call matched.
        let mut tag_filters = Vec::new();
        for reference in crate::sip::named_filters::references(&rule.when) {
            let text = resolved_filter_text(&format!("@{reference}"), cli, config)
                .map_err(|e| refuse(format!("[[vcon.rule]] '{name}': {}", e.message)))?;
            let compiled = FilterExpr::parse(&text).map_err(|e| {
                refuse(format!(
                    "[[vcon.rule]] '{name}': '@{reference}' is not a valid filter expression: {e}"
                ))
            })?;
            tag_filters.push((reference.to_owned(), compiled));
        }
        rules.push(VconRule {
            name: name.clone(),
            filter,
            dir,
            audio,
            max_inline: rule
                .max_inline_media_mib
                .map(|mib| mib.saturating_mul(1024 * 1024)),
            audio_url_base,
            audio_format,
            grouping,
            enrich: Vec::new(),
            live_audio: rule.live_audio.unwrap_or(false),
            live_rtp: rule
                .live_rtp
                .as_deref()
                .map(|value| {
                    crate::output::live_rtp::Target::resolve(
                        name,
                        value,
                        rule.live_rtp_allow_remote.unwrap_or(false),
                    )
                })
                .transpose()
                .map_err(refuse)?,
            live: rule.live.unwrap_or(false),
            sealing,
            sealed_updates,
            additions: RuleAdditions {
                sip_messages: rule.sip_messages.unwrap_or(false),
                dtmf_events: rule.dtmf_events.unwrap_or(false),
                tags: Some(RuleTags {
                    rule: name.clone(),
                    filters: tag_filters,
                }),
                cc: crate::app::batch::RuleCcHeaders {
                    campaign: rule.campaign_header.clone(),
                    skill: rule.skill_header.clone(),
                    interaction_id: rule.interaction_id_header.clone(),
                },
            },
        });
    }
    if rules.iter().any(|r| r.live_audio)
        && let Some(message) = live_audio_listener_refusal(cli, config)
    {
        return Err(PlanError::refused(
            crate::settings::Origin::ConfigFile,
            message,
        ));
    }
    if !config.vcon.enrich.is_empty() {
        if cli.output_args.redact {
            return Err(PlanError::arg(
                "[[vcon.enrich]] cannot run with --redact: a service is sent the call as it \
                 was captured, and nothing it answers can be pseudonymized"
                    .to_owned(),
            ));
        }
        let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
        let services =
            crate::app::vcon_enrich::services(&config.vcon.enrich, &names).map_err(refuse)?;
        for rule in &mut rules {
            rule.enrich = services
                .iter()
                .filter(|s| s.rules.contains(&rule.name))
                .cloned()
                .collect();
        }
    }
    Ok(rules)
}

/// What a run says at startup about its `live_rtp` rules.
///
/// Only the headless run forks live audio, so in another mode a rule with a
/// target says that it sends nothing, rather than looking armed. In the
/// headless run, a target is the operator's, so a file source is not refused;
/// what it owes them is a sentence saying the file's audio leaves, which
/// waits for the judged set ([`warn_file_transmitters`]).
#[cfg(feature = "vcon")]
fn warn_live_rtp(rules: &[crate::app::batch::VconRule], mode: &RunMode) {
    for rule in rules {
        let Some(target) = rule.live_rtp.as_ref() else {
            continue;
        };
        if !matches!(mode, RunMode::Batch) {
            tracing::warn!(
                "[[vcon.rule]] '{}' live_rtp = '{}' sends nothing in this run: only a headless \
                 run (-N) without --cores forks live audio",
                rule.name,
                target.as_str()
            );
        }
    }
}

/// What a run that writes `-O` and chooses calls is told before it starts:
/// the file holds every packet, whichever calls the run shows. `None` for
/// every other run. Printed in the TUI too, whose log holds errors only.
fn output_holds_every_call_notice(cli: &Cli, config: &Config) -> Option<String> {
    let out = cli.capture_args.output.as_deref()?;
    let (m, alias) = (&cli.matching_args, &cli.alias_args);
    let mut chosen_by: Vec<&str> = [
        (m.filter.is_some(), "--filter"),
        (
            m.filter.is_none() && config.filter.expression.is_some(),
            "[filter] expression",
        ),
        (alias.problems, "--problems"),
        (alias.slow_setup, "--slow-setup"),
        (alias.short_calls, "--short-calls"),
        (alias.one_way, "--one-way"),
        (alias.nat_issues, "--nat-issues"),
        (m.since.is_some(), "--since"),
        (m.until.is_some(), "--until"),
        (cli.output_args.call_report.is_some(), "--call-report"),
    ]
    .into_iter()
    .filter_map(|(given, name)| given.then_some(name))
    .collect();
    chosen_by.extend(cli.message_match_flags());
    (!chosen_by.is_empty()).then(|| {
        format!(
            "-O writes every packet of the capture to '{out}', the calls that {} leaves out \
             included. To write only the chosen calls, read a capture file with -I and give \
             --save-calls <FILE>.",
            chosen_by.join(", ")
        )
    })
}

/// Log, once at startup, each setting this run accepts and does nothing
/// with: a config-file key for a HEP side the run does not start, and a
/// deprecated flag.
fn warn_settings_with_no_effect(cli: &Cli, config: &Config) {
    for msg in cli
        .inert_key_warnings(config)
        .into_iter()
        .chain(cli.deprecated_flag_warnings())
    {
        tracing::warn!("{msg}");
    }
}

/// The outputs of a `--redact` run that are not redacted, or `None`: the
/// text `-N` prints by default, every flag that answers on standard output,
/// and every other one that hands on what was captured.
fn unredacted_outputs(cli: &Cli) -> Option<String> {
    if !cli.redacting() {
        return None;
    }
    let o = &cli.output_args;
    let security = &cli.security_args;
    let prints_messages =
        matches!(select_run_mode(cli), RunMode::Batch) && !o.no_cli_print && !cli.mcp_args.mcp;
    let chosen_format = o.json || o.json_pretty || o.text_dump || o.fail2ban;
    let alerts_to = |channel: &str| security.alert.iter().any(|a| a == channel);
    let given = [
        (
            "the text of each message on standard output (--no-cli-print turns it off)",
            prints_messages && !chosen_format,
        ),
        ("--text-dump", prints_messages && o.text_dump),
        ("--api", cli.listener_args.api.is_some()),
        ("--mcp", cli.mcp_args.mcp),
        ("--output", cli.capture_args.output.is_some()),
        ("--save-calls", cli.capture_args.save_calls.is_some()),
        ("--call-report", o.call_report.is_some()),
        ("--evidence-out", security.evidence_out.is_some()),
        ("--on-dialog-exec", cli.exec_args.on_dialog_exec.is_some()),
        ("--on-quality-exec", cli.exec_args.on_quality_exec.is_some()),
        ("--alert-exec", security.alert_exec.is_some()),
        ("--alert-json", security.alert_json || alerts_to("json")),
        ("--syslog", security.syslog || alerts_to("syslog")),
        ("--hep-send", cli.hep_args.hep_send.is_some()),
        (
            "--fleet-report-url",
            cli.listener_args.fleet_report_url.is_some(),
        ),
    ];
    let mut names: Vec<&str> = given
        .iter()
        .filter(|(_, on)| *on)
        .map(|(n, _)| *n)
        .collect();
    names.extend(
        cli.stdout_answer_flags()
            .into_iter()
            // The digest of a redacted file names nobody.
            .filter(|name| *name != "--vcon-digest"),
    );
    names.extend(crate::cli::one_shot::writing_stdout(&cli.one_shots()));
    (!names.is_empty()).then(|| names.join(", "))
}

/// Log, once at startup, each warning a resolved export rule calls for.
fn warn_vcon_rules(rules: &[crate::app::batch::VconRule]) {
    for msg in rules.iter().flat_map(|rule| {
        rule.sealed_updates_warning()
            .into_iter()
            .chain(rule.algorithms_warning())
    }) {
        tracing::warn!("{msg}");
    }
}

/// Why the REST API cannot serve live audio as it is set up, or `None`.
///
/// Call audio leaves the host only to a client that proved it may hear it,
/// over a connection nobody between can read: off a loopback address that is
/// TLS (`--api-tls-cert` and `--api-tls-key`) and a signing key to mint
/// tokens with the `audio` scope. A static `--api-key` is `full`, which does
/// not reach audio.
#[cfg(feature = "vcon")]
pub(crate) fn live_audio_listener_refusal(cli: &Cli, config: &Config) -> Option<String> {
    let addr = cli.listener_args.api.as_deref()?;
    let loopback = addr
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.ip().is_loopback())
        || addr.starts_with("localhost:");
    if loopback {
        return None;
    }
    let (cert, key) = cli.api_tls_files(config);
    let tls = cert.is_some() && key.is_some();
    let signing = !cli.listener_args.api_signing_key.is_empty()
        || cli.listener_args.api_signing_key_file.is_some();
    (!(tls && signing)).then(|| {
        format!(
            "[[vcon.rule]] with live_audio = true serves call audio on the REST API, and \
             --api {addr} is not a loopback address. Off loopback, live audio needs TLS \
             (--api-tls-cert and --api-tls-key) and a signing key (--api-signing-key or \
             --api-signing-key-file) to mint tokens with the audio scope; or bind --api \
             to 127.0.0.1"
        )
    })
}

/// The filters of the rules with `live_audio = true`, which the REST API's
/// live audio routes serve. The rules were checked when the run was planned.
#[cfg(feature = "vcon")]
#[must_use]
pub fn live_audio_filters(cli: &Cli, config: &Config) -> Vec<crate::sip::dsl::FilterExpr> {
    vcon_rules(cli, config)
        .map(|rules| {
            rules
                .into_iter()
                .filter(|r| r.live_audio)
                .map(|r| r.filter)
                .collect()
        })
        .unwrap_or_default()
}

/// No live audio without the rules that name it.
#[cfg(not(feature = "vcon"))]
#[must_use]
pub fn live_audio_filters(_cli: &Cli, _config: &Config) -> Vec<crate::sip::dsl::FilterExpr> {
    Vec::new()
}

/// The run's `[pbx] addresses`, parsed.
///
/// # Errors
///
/// A `PlanError` (exit code 1) naming the entry that is neither an IP address
/// nor a CIDR range.
fn pbx_addresses(config: &Config) -> Result<Vec<crate::net::CidrRange>, PlanError> {
    config
        .pbx
        .addresses
        .iter()
        .map(|entry| {
            crate::net::CidrRange::parse(entry.trim()).map_err(|e| {
                PlanError::refused(
                    crate::settings::Origin::ConfigFile,
                    format!("[pbx] addresses: '{entry}' is not an IP address or a CIDR range: {e}"),
                )
            })
        })
        .collect()
}

/// The run's `[filters]` table, resolved.
///
/// # Errors
///
/// A `PlanError` (exit code 2) naming the filter, when a name is unusable or
/// a built-in alias, a reference is unknown or circular, or an expansion does
/// not parse. Checked before anything opens, so a run either starts with
/// every name usable or does not start.
pub(crate) fn named_filters(
    cli: &Cli,
    config: &Config,
) -> Result<crate::sip::named_filters::NamedFilters, PlanError> {
    crate::sip::named_filters::NamedFilters::resolve(&config.filters, &cli.alias_thresholds(config))
        .map_err(|e| PlanError::refused(crate::settings::Origin::ConfigFile, e.to_string()))
}

/// The expression text a filter source stands for in this run: `@name`
/// references expanded through the run's `[filters]`, then a whole-input
/// diagnostic alias expanded. Every CLI filter goes through this, so a name
/// means the same on `--filter`, `--export-vcon-when` and `[filter]
/// expression`.
///
/// # Errors
///
/// As [`named_filters`].
fn resolved_filter_text(expr: &str, cli: &Cli, config: &Config) -> Result<String, PlanError> {
    let thresholds = cli.alias_thresholds(config);
    let filters = named_filters(cli, config)?;
    // The rule the TUI's Expression field resolves with too.
    crate::sip::dsl::resolve_typed_filter(expr, &filters, &thresholds).map_err(PlanError::arg)
}

/// The filter the run was given as typed text: `--filter` when it is set,
/// otherwise `[filter] expression`, the precedence
/// [`filter_expr_from_sources`] applies to the two.
///
/// The TUI opens with this text in the filter dialog's Expression field
/// (#841), so the operator sees and edits what they typed rather than its
/// expansion.
///
/// A diagnostic flag such as `--problems` stands there as the reference to
/// its alias (`@problems`), and narrows as [`filter_expr_from_sources`] lets
/// it: any of the flags given, and `--filter`, but not `[filter] expression`.
///
/// # Returns
///
/// `None` when the run has none of them.
#[cfg(feature = "tui")]
pub(crate) fn typed_filter_text(cli: &Cli, config: &Config) -> Option<String> {
    let explicit = cli.matching_args.filter.as_deref();
    let flags: Vec<String> = diagnostic_flags(cli)
        .into_iter()
        .filter(|(given, _)| *given)
        .map(|(_, alias)| format!("@{alias}"))
        .collect();
    if flags.is_empty() {
        return explicit
            .or(config.filter.expression.as_deref())
            .map(str::to_owned);
    }
    let flags = flags.join(" OR ");
    Some(match explicit {
        None => flags,
        Some(expr) => {
            // An alias is a whole input by its bare name and a term by `@`.
            let is_alias =
                crate::sip::dsl::expand_alias(expr.trim(), &cli.alias_thresholds(config)).is_some();
            let at = if is_alias { "@" } else { "" };
            format!("({flags}) AND ({at}{})", expr.trim())
        }
    })
}

/// Print the completion script of `shell` on stdout. Returns the exit code.
fn print_completions(shell: clap_complete::Shell) -> i32 {
    use clap::CommandFactory as _;
    let mut cmd = Cli::command();
    // Into a buffer first: `generate` panics when its writer fails, and the
    // buffer goes out through the checked standard output.
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut cmd, "sipnab", &mut script);
    let script = String::from_utf8_lossy(&script);
    i32::from(!super::batch::write_stdout(&script))
}

/// `sipnab completions ...`, with `args` the words after its name. Returns
/// the exit code.
pub fn run_completions_command(args: Vec<std::ffi::OsString>) -> i32 {
    use clap::Parser as _;
    let args = std::iter::once(std::ffi::OsString::from("sipnab completions")).chain(args);
    match crate::cli::completions_args::CompletionsCli::try_parse_from(args) {
        Ok(cli) => print_completions(cli.shell),
        Err(e) => crate::output::stdout::clap_exit_code(&crate::cli::given::without_value(e)),
    }
}

/// The diagnostic flags, each with the alias it is another name for.
fn diagnostic_flags(cli: &Cli) -> [(bool, &'static str); 5] {
    [
        (cli.alias_args.problems, "problems"),
        (cli.alias_args.slow_setup, "slow-setup"),
        (cli.alias_args.short_calls, "short-calls"),
        (cli.alias_args.one_way, "one-way"),
        (cli.alias_args.nat_issues, "nat-issues"),
    ]
}

/// Whether the run chose its calls with the `problems` filter: `--problems`,
/// `--filter problems`, or that name as `[filter] expression` when neither a
/// diagnostic flag nor `--filter` replaces it.
pub(crate) fn chooses_problems(cli: &Cli, config: &Config) -> bool {
    let flagged = diagnostic_flags(cli).iter().any(|(given, _)| *given);
    let typed = cli.matching_args.filter.as_deref();
    let typed = match typed {
        None if !flagged => config.filter.expression.as_deref(),
        _ => typed,
    };
    cli.alias_args.problems
        || typed.is_some_and(|text| matches!(text.trim(), "problems" | "@problems"))
}

/// Build a `FilterExpr` from CLI `--filter` flag, diagnostic aliases, or
/// config fallback.
///
/// # Returns
///
/// The compiled expression, or `None` when no filter source is configured.
///
/// # Errors
///
/// Returns a `PlanError` (exit code 2) when the `--filter` expression, an
/// expanded diagnostic alias, or the config-file expression fails to parse.
/// Returning (rather than exiting) keeps planning testable and composable.
fn filter_expr_from_sources(cli: &Cli, config: &Config) -> Result<Option<FilterExpr>, PlanError> {
    // An explicit expression narrows the diagnostic flags. Parse it even
    // when aliases are enabled, so an invalid expression is never hidden.
    let thresholds = cli.alias_thresholds(config);
    let explicit = cli
        .matching_args
        .filter
        .as_deref()
        .map(|expr| resolved_filter_text(expr, cli, config))
        .transpose()?;
    if let Some(expr) = &explicit {
        FilterExpr::parse(expr)
            .map_err(|e| PlanError::arg(format!("Invalid --filter expression: {e}")))?;
    }

    // Diagnostic alias expansion, through the SAME table `--filter <name>`
    // and the MCP `find_problems` kinds use. These flags are documented as
    // that alias by another name, and the hand-written copies that used to
    // live here had drifted from it: `--short-calls` was `duration < 10.0`
    // with no state gate, selecting 2310 of 2311 dialogs on a real capture
    // where the documented `duration < 5.0 AND state == 'Completed'` selected
    // 1681, and `--slow-setup` measured `setup_time` where the alias measures
    // `pdd`. Two spellings of one flag cannot disagree if there is only one.
    let mut parts: Vec<String> = Vec::new();
    for (enabled, alias) in diagnostic_flags(cli) {
        if enabled && let Some(expansion) = crate::sip::dsl::expand_alias(alias, &thresholds) {
            parts.push(expansion);
        }
    }

    if !parts.is_empty() {
        // Parenthesized: an alias may expand to an `AND` (short-calls does),
        // and joining those bare would let `OR` capture only its last term.
        let combined = parts
            .iter()
            .map(|p| format!("({p})"))
            .collect::<Vec<_>>()
            .join(" OR ");
        let combined = match &explicit {
            Some(expr) => format!("({combined}) AND ({expr})"),
            None => combined,
        };
        return match FilterExpr::parse(&combined) {
            Ok(f) => Ok(Some(f)),
            Err(e) => Err(PlanError::arg(format!(
                "Internal error building diagnostic filter: {e}"
            ))),
        };
    }

    if let Some(expr) = explicit {
        return FilterExpr::parse(&expr)
            .map(Some)
            .map_err(|e| PlanError::arg(format!("Invalid --filter expression: {e}")));
    }

    // Fall back to the config file's expression, through the same alias rule
    // `--filter` uses, so `[filter] expression = "short-calls"` means what
    // `--filter short-calls` means.
    if let Some(ref expr) = config.filter.expression {
        let expr = resolved_filter_text(expr, cli, config)?;
        return match FilterExpr::parse(&expr) {
            Ok(f) => Ok(Some(f)),
            Err(e) => Err(PlanError::refused(
                crate::settings::Origin::ConfigFile,
                format!("Invalid config filter expression ([filter] expression): {e}"),
            )),
        };
    }

    Ok(None)
}

/// The `--export-vcon-when` predicate, resolved the way `--filter` is.
///
/// Same expansion, same thresholds, same error shape -- the point of the
/// function is that there is no SECOND way for a filter to become a
/// `FilterExpr`.
///
/// # Errors
///
/// Returns a `PlanError` (exit code 2) when the expression, or the alias it
/// expands to, fails to parse. Reported before the capture opens, so a typo
/// fails the run rather than leaving an empty directory a reader takes for
/// "nothing matched".
#[cfg(feature = "vcon")]
fn build_vcon_filter_expr(cli: &Cli, config: &Config) -> Result<Option<FilterExpr>, PlanError> {
    let Some(ref expr) = cli.output_args.export_vcon_when else {
        return Ok(None);
    };
    let expr = resolved_filter_text(expr, cli, config)?;
    match FilterExpr::parse(&expr) {
        // The `--since`/`--until` window narrows which dialogs are exported,
        // as it narrows every other listing.
        Ok(f) => Ok(FilterExpr::with_time_window(
            Some(f),
            cli.matching_args.since,
            cli.matching_args.until,
        )),
        Err(e) => Err(PlanError::arg(format!(
            "--export-vcon-when is not a valid filter expression: {e}"
        ))),
    }
}

// ── Capture config builder ──────────────────────────────────────────

/// Build a `CaptureConfig` by merging CLI flags with config file values
/// (CLI wins; hard-coded defaults last).
///
/// # Side effects
///
/// Reads `--bpf-file` from disk when given.
///
/// # Errors
///
/// Returns a `PlanError` (exit code 2) on an unreadable `--bpf-file` or an
/// invalid `--duration`. Returning (rather than exiting) keeps planning
/// testable and composable.
fn build_capture_config(cli: &Cli, config: &Config) -> Result<CaptureConfig, PlanError> {
    // Precedence: an explicit --snaplen, then --capture-profile, then the
    // config file, then the full frame. The profile sits BELOW the explicit
    // number on purpose — someone who typed a snaplen has already answered the
    // question the profile asks — and ABOVE the config default, because it was
    // typed on this invocation and the config file was not (CT3).
    let snaplen = cli
        .capture_args
        .snaplen
        .or_else(|| cli.capture_args.capture_profile.map(|p| p.snaplen()))
        .or(config.capture.snaplen)
        .unwrap_or(65535);

    let buffer_mb = cli
        .capture_args
        .buffer
        .or(config.capture.buffer)
        .unwrap_or(crate::capture::DEFAULT_BUFFER_MB);

    // Memory budget for the in-flight packet queue (capture→processing).
    let buffer_budget_mb = cli
        .capture_args
        .buffer_budget
        .or(config.capture.buffer_budget_mb)
        .unwrap_or(64);

    // BPF filter: --bpf-file takes precedence, then positional args, then
    // `[capture] bpf_filter`. Only the positional form gets the
    // match-expression hint on a compile failure.
    let bpf_filter_positional = cli.capture_args.bpf_file.is_none() && !cli.bpf_filter.is_empty();
    let bpf_filter = if let Some(ref bpf_file) = cli.capture_args.bpf_file {
        match std::fs::read_to_string(bpf_file) {
            Ok(content) => Some(content.trim().to_string()),
            Err(e) => {
                return Err(PlanError::arg(format!(
                    "Failed to read BPF filter file '{bpf_file}' (--bpf-file): {e}"
                )));
            }
        }
    } else if !cli.bpf_filter.is_empty() {
        Some(cli.bpf_filter.join(" "))
    } else {
        config.capture.bpf_filter.clone()
    };

    let count = cli.capture_args.count;

    let duration = match cli.capture_args.duration.as_ref() {
        Some(d) => {
            let parsed = capture::parse_duration(d)
                .map_err(|e| PlanError::arg(format!("Invalid --duration: {e}")))?;
            // Zero would stop the capture before its first packet and exit 0,
            // which reads as a quiet network rather than as a typo.
            if parsed.is_zero() {
                return Err(PlanError::arg(format!(
                    "Invalid --duration: '{d}' is zero; give a positive duration"
                )));
            }
            Some(parsed)
        }
        None => None,
    };

    // Promiscuous mode: on by default; `--no-promisc` (or `[capture] promisc`)
    // turns it off. The CLI flag wins over the config value.
    let promisc = if cli.capture_args.no_promisc {
        false
    } else {
        config.capture.promisc.unwrap_or(true)
    };

    Ok(CaptureConfig {
        snaplen,
        buffer_mb,
        bpf_filter,
        // Operator-supplied or absent here; the live default is generated later
        // (see the auto_bpf_filter block), which is where this flips to true.
        bpf_filter_generated: false,
        bpf_filter_positional,
        count,
        duration,
        replay: cli.capture_args.replay,
        buffer_budget_mb,
        promisc,
        // `--cores` on a LIVE device asks for N capture sockets rather than N
        // reader threads: the offline meaning is a parallel file reader, and a
        // live capture has no file to shard. `capture_live_fanout` reduces this
        // to one socket wherever fanout is unavailable, so passing it
        // unconditionally is safe and the fallback explains itself.
        fanout_sockets: cli.limits_args.cores.max(1),
        // Finalized by `plan` once the run mode is known — see
        // `immediate_mode_for`. The interactive value is the right thing to
        // start from: it is what every capture asked for before the choice
        // existed, so nothing here can quietly change a ring format on its own.
        immediate_mode: true,
        // Decided by `launch` from the source it resolves and whether the run
        // drops privileges or chroots; see `open_set_up_front`.
        open_set_up_front: false,
        // Filled by `launch` once it has judged the set.
        handed_set: capture::file::HandedSet::default(),
        // `--save-calls` reads the set a second time once the calls are known.
        keep_set_open: cli.capture_args.save_calls.is_some(),
    })
}

/// Whether the capture handle should ask libpcap for immediate mode, given the
/// run mode this invocation resolved to.
///
/// The flag reads like a latency preference and is really a ring-format choice
/// (see [`CaptureConfig::immediate_mode`]), so it is answered by asking who
/// consumes the packets rather than by a flag anyone types.
///
/// The TUI keeps it. A person is watching individual messages appear, the link
/// under a live troubleshooting session is human-scale, and a message that
/// shows up a block later than it arrived is exactly the thing that makes an
/// interactive tool feel wrong.
///
/// Everything else gives it up. A headless capture — batch, `--json`, `-O`,
/// MCP, the API — is throughput-bound with nobody watching, and TPACKET_V3's
/// ring is what keeps a burst from being dropped on the floor. Trading a few
/// milliseconds of delivery latency nobody perceives for a ring that does not
/// shrink with the snaplen is the correct trade there.
fn immediate_mode_for(mode: &RunMode) -> bool {
    mode.is_tui()
}

// ── Auto-generated BPF filter ──────────────────────────────────────────

/// The UDP tunnel ports `--capture-tunnels` covers when given no value:
/// 2152 (GTP-U), 4789 (VXLAN), 6081 (GENEVE).
pub const TUNNEL_PORTS_DEFAULT: &[u16] = &[2152, 4789, 6081];

/// [`TUNNEL_PORTS_DEFAULT`] as clap spells it — the flag's
/// `default_missing_value`, so the two cannot drift.
pub const TUNNEL_PORTS_DEFAULT_LIST: &str = "2152,4789,6081";

/// Link-layer protocol numbers that put something other than IP next: a
/// 4-byte VLAN tag (802.1Q, 802.1ad, and the pre-standard 0x9100 some carrier
/// gear still emits), a PPPoE Session header, or an MPLS label stack
/// (unicast, multicast).
///
/// Matched through libpcap's `ether proto`, which resolves to the right
/// offset for whatever link type the filter is compiled against — see
/// [`auto_bpf_filter`].
const ENCAP_ETHERTYPES: &[u16] = &[0x8100, 0x88a8, 0x9100, 0x8864, 0x8847, 0x8848];

/// Lengths, in bytes, of the link-layer headers that carry a protocol field:
/// Ethernet (14), `DLT_LINUX_SLL` (16) and `DLT_LINUX_SLL2` (20).
///
/// Raw-IP and the two loopback link types are absent on purpose: they have no
/// protocol field, so `ether proto` is a compile-time FALSE there and no
/// encapsulated arm can fire — which is correct, since none of them can carry
/// a VLAN tag, and it also drops the arm's whole instruction cost on those
/// link types.
const LINK_HEADER_LENS: &[usize] = &[14, 16, 20];

/// Distances, in bytes, from the end of the link-layer header to the inner IP
/// header, one per encapsulation shape the filter claims.
///
/// 4 — one VLAN tag, or one MPLS label.
/// 8 — QinQ, a PPPoE Session header, or two MPLS labels.
/// 12 — one VLAN tag over a PPPoE Session header.
const ENCAP_DEPTHS: &[usize] = &[4, 8, 12];

/// "One of the two 16-bit port fields at `off` (source) and `off + 2`
/// (destination) is inside `lo..=hi`", as an absolute-offset BPF term.
fn port_pair_at(off: usize, lo: u16, hi: u16) -> String {
    let one = |o: usize| {
        if lo == hi {
            format!("ether[{o}:2] = {lo}")
        } else {
            format!("(ether[{o}:2] >= {lo} and ether[{o}:2] <= {hi})")
        }
    };
    format!("({} or {})", one(off), one(off + 2))
}

/// "An IPv4 or IPv6 datagram starts at `ip_off` and carries UDP, TCP or SCTP
/// with a signaling port", as absolute-offset BPF terms. The three put their
/// source and destination ports in the same first four bytes.
///
/// IPv4 is pinned to `0x45` — version 4, header length 5 words — because the
/// port offset has to be a constant and BPF cannot multiply the IHL nibble
/// into an index. IPv4 options are therefore missed by the port test on the
/// ENCAPSULATED arms; the untagged arm is a real libpcap `portrange`, which
/// handles them. The fragment-offset mask keeps the port test off trailing
/// fragments, which carry no ports at all, matching what libpcap's own port
/// matching does.
///
/// Fragments are taken by a test of their own beside the port test (issue
/// #926): every fragment of a UDP, TCP, ESP or SCTP datagram, the first included,
/// from [`crate::capture::fragment_filter`]. That test reads only fixed
/// fields, so it also takes a first fragment whose IPv4 header has options.
fn ip_and_ports_at(ip_off: usize, lo: u16, hi: u16) -> String {
    let v4 = format!(
        "(ether[{ip_off}] = 0x45 and (ether[{proto}] = 17 or ether[{proto}] = 6 \
         or ether[{proto}] = 132) \
         and ether[{frag}:2] & 0x1fff = 0 and {ports})",
        proto = ip_off + 9,
        frag = ip_off + 6,
        ports = port_pair_at(ip_off + 20, lo, hi),
    );
    let v4_fragment = crate::capture::fragment_filter::ipv4_fragment_at(ip_off);
    let v6 = format!(
        "(ether[{ip_off}] & 0xf0 = 0x60 and (((ether[{nh}] = 17 or ether[{nh}] = 6 \
         or ether[{nh}] = 132) \
         and {ports}) or {fragment}))",
        nh = ip_off + 6,
        ports = port_pair_at(ip_off + 40, lo, hi),
        fragment = crate::capture::fragment_filter::ipv6_fragment_at(ip_off),
    );
    format!("({v4} or {v4_fragment} or {v6})")
}

/// Admits RTP and RTCP on any UDP port: the first payload byte carries
/// version 2 in its top two bits, which both share.
///
/// Media travels on whatever ports SDP negotiated, which no port range can
/// name in advance, so the only thing to filter on is what the packet is. The
/// test is one byte and cheap in the kernel. It also admits other UDP whose
/// first byte happens to look the same (a quarter of random first bytes do);
/// the RTP parser rejects those in userspace, as it would without a filter.
///
/// Two arms, because libpcap's transport-relative `udp[8]` compiles for IPv4
/// only: its program rejects every frame whose EtherType is not 0x0800, so an
/// IPv6 RTP packet never matched it. IPv6 is read at the network layer:
/// next header 17 (UDP), then the payload's first byte 48 bytes in, past the
/// 40-byte IPv6 header and the 8-byte UDP header. That assumes no extension
/// headers, as the IPv6 arms of `auto_bpf_filter` do. Both follow the IP
/// header wherever the link header puts it, on Ethernet and on the cooked
/// header `-d any` uses. Media inside a VLAN tag or a tunnel is not covered,
/// as SIP inside them is by `auto_bpf_filter`'s encapsulated arms.
pub const MEDIA_FILTER_ARM: &str =
    "((udp and udp[8] & 0xc0 = 0x80) or (ip6 and ip6[6] = 17 and ip6[48] & 0xc0 = 0x80))";

/// The filter a live capture gets when the operator gives none.
///
/// Signaling from `auto_bpf_filter`, plus, when sipnab will analyze media, the
/// media and the relay's HEP mirror that says whose it is. Until LIVE-MEDIA-1 the default was signaling alone, so the kernel
/// dropped every RTP packet of every default live capture while the
/// documentation said media was never gated: a call through an rtpengine
/// relay reported 13 SIP messages and 0 RTP packets. With `media` false
/// (`--no-rtp`), nothing would read the media, so it stays out.
pub fn auto_capture_filter(lo: u16, hi: u16, tunnel_ports: &[u16], media: bool) -> String {
    let signaling = auto_bpf_filter(lo, hi, tunnel_ports);
    if !media {
        return signaling;
    }
    let mut filter = format!("{signaling} or {MEDIA_FILTER_ARM}");
    // An rtpengine that reports to a Homer collector mirrors its `ng` control
    // traffic there, and that names the call of the media above. A HEP3 packet
    // begins with "HEP3", so the media test never takes it for RTP. Only a
    // build with the HEP decoder reads it.
    if cfg!(feature = "hep") {
        for port in crate::rtpengine::HEP_MIRROR_PORTS {
            filter.push_str(&format!(" or udp port {port}"));
        }
    }
    filter
}

/// Build the BPF filter sipnab installs when it captures live and the operator
/// gave no filter of their own.
///
/// # Arguments
///
/// * `lo` / `hi` — the SIP signaling port range (`--portrange`).
/// * `tunnel_ports` — UDP ports to take wholesale (see
///   [`TUNNEL_PORTS_DEFAULT`]); empty for the default, narrow filter.
///
/// # Returns
///
/// A `pcap_compile`-ready expression: a plain `portrange` for untagged
/// traffic, one encapsulated arm that pairs a link-aware protocol test with
/// every inner IP-header offset, the IP-fragment arm
/// ([`crate::capture::fragment_filter::fragment_arm`]), plus one
/// `udp port N` per requested tunnel port.
///
/// # Why not `vlan` / `mpls` / `pppoes`
///
/// libpcap's encapsulation qualifiers look like the obvious answer and are
/// wrong here twice over.
///
/// They are **stateful**: the first one re-bases the decoding offsets for
/// everything to its right, cumulatively and across `or`. So the union a
/// reader expects — `portrange P or (vlan and portrange P) or (pppoes and
/// portrange P)` — compiles, runs, and matches ZERO PPPoE frames, because the
/// `vlan` on its left already moved the offsets 4 bytes. Measured: that
/// expression matches 0 of the 32 PPPoE SIP frames in `DTMFsipinfo.pcap`,
/// where `portrange P or (pppoes and portrange P)` matches all 32. Worse,
/// `mpls` followed by `pppoes` is not a wrong answer but a hard
/// `pcap_compile` error ("unsupported protocol over mpls").
///
/// They are also **not portable across link types**. `vlan` and `mpls` are
/// `pcap_compile` errors on `DLT_LINUX_SLL`/`SLL2` — the Linux `any`
/// pseudo-device, which is what sipnab opens when `-d` is omitted — and on
/// `DLT_RAW` (tun) and `DLT_NULL` (loopback): "no VLAN support for Linux
/// cooked v1". A filter that will not compile does not miss traffic, it stops
/// the capture from starting.
///
/// # Why `ether proto` outside and `ether[N:M]` inside
///
/// `ether proto N` carries no state, so it brings back neither defect, and
/// libpcap resolves it PER LINK TYPE while compiling. Measured with
/// `tcpdump -d` on a capture of each type: `ldh [12]` on Ethernet, `ldh [14]`
/// on Linux cooked v1, `ldh [0]` on Linux cooked v2, and a constant false on
/// raw-IP, `DLT_NULL` and `DLT_LOOP`, which have no protocol field to test.
/// That is exactly the "is this frame encapsulated" question, asked in the
/// only way that survives a change of link type.
///
/// The first version of these arms asked it with `ether[12:2]` instead. That
/// is the EtherType on Ethernet and two bytes of the zero-padded link-layer
/// address on a cooked capture, so the arms compiled, ran, and matched
/// nothing there: 1 of 11 encapsulated SIP frames on cooked v1 and v2 against
/// 11 of 11 on Ethernet. Cooked is what `sipnab` opens when no `-d` names an
/// interface, so that was the DEFAULT invocation.
///
/// `ether[N:M]` stays for the inner IP header, because there `ether proto`
/// has nothing to offer: it only ever tests the outermost protocol field. The
/// offsets are absolute from the start of the link-layer header, so the arm
/// has to name one per (link-header length, encapsulation depth) pair —
/// `LINK_HEADER_LENS` times `ENCAP_DEPTHS`, nine pairs and seven distinct
/// offsets.
///
/// # Coverage, and what it costs
///
/// On any of the three link types, the depths in `ENCAP_DEPTHS` are
/// covered: one VLAN tag (802.1Q / 802.1ad / 0x9100) or one MPLS label; QinQ,
/// PPPoE Session or two MPLS labels; and one VLAN tag over PPPoE Session.
/// Each offset covers IPv4 (no options, first fragment) and IPv6, UDP and TCP,
/// by port, and every IPv4 or IPv6 fragment of UDP, TCP or ESP, by the
/// fragment test.
///
/// The cost of one filter string serving three link types is that four of the
/// seven offsets belong to a different link header than the one in front of
/// any given packet, and get probed anyway. Those probes can only ever fire
/// on a frame that ALREADY carries one of `ENCAP_ETHERTYPES`, and only if
/// its bytes at a wrong offset spell a whole IPv4-or-IPv6 header — right
/// version, UDP or TCP, zero fragment offset — with a port in the signaling
/// range. Ordinary traffic cannot reach the probes at all, which
/// `the_outer_link_type_test_keeps_untagged_traffic_out_of_the_encapsulated_arms`
/// pins with a datagram built to be mistaken for one.
///
/// Rejected alternative: three separate arm sets, each guarded so it can only
/// fire on its own link type. There is no guard to write. libpcap exposes
/// nothing that distinguishes cooked from Ethernet at compile time —
/// `inbound`/`outbound` come closest and are a `pcap_compile` ERROR on
/// Ethernet — and the data-level candidates (the zero padding in `sll_addr`,
/// the must-be-zero halfword in `sll2_header`) are only conventionally zero.
/// Guarding on one of those would put the cooked arms right back where they
/// started, inert and silent, which is the failure being fixed.
///
/// Rejected alternative: compile the filter after opening the device, when
/// the link type is known. `--multi-device` opens several interfaces under
/// one filter and they need not agree on a link type, and the filter is
/// logged for the operator to paste into `tcpdump`, where a device-specific
/// expression would be a trap.
pub fn auto_bpf_filter(lo: u16, hi: u16, tunnel_ports: &[u16]) -> String {
    let mut arms: Vec<String> = Vec::with_capacity(3 + tunnel_ports.len());

    // The untagged case stays a real libpcap portrange: it is the only arm
    // that gets IPv4 options, fragmentation and every link type right.
    arms.push(if lo == hi {
        format!("port {lo}")
    } else {
        format!("portrange {lo}-{hi}")
    });

    // Outer: "this frame is encapsulated", asked per link type by libpcap.
    let encapsulated = ENCAP_ETHERTYPES
        .iter()
        .map(|t| format!("ether proto {t:#06x}"))
        .collect::<Vec<_>>()
        .join(" or ");

    // Inner: one IP-and-ports test per distinct offset, so the expensive test
    // is emitted seven times rather than once per (link type, encapsulation).
    let mut offsets: Vec<usize> = LINK_HEADER_LENS
        .iter()
        .flat_map(|len| ENCAP_DEPTHS.iter().map(move |depth| len + depth))
        .collect();
    offsets.sort_unstable();
    offsets.dedup();
    let inner = offsets
        .iter()
        .map(|off| ip_and_ports_at(*off, lo, hi))
        .collect::<Vec<_>>()
        .join(" or ");

    arms.push(format!("(({encapsulated}) and ({inner}))"));

    // IP fragments behind the link-layer header (issue #926). Only the first
    // fragment carries ports, so `portrange` above passed the first fragment
    // of a large SIP message and the kernel dropped the rest: the message
    // never reassembled, and nothing counted the loss.
    arms.push(crate::capture::fragment_filter::fragment_arm());

    // Opt-in only: these are not narrowing terms, they are the whole port.
    for port in tunnel_ports {
        arms.push(format!("udp port {port}"));
    }

    arms.join(" or ")
}

/// Resolve `--capture-tunnels` into the UDP ports to take wholesale.
///
/// # Returns
///
/// The requested ports in the order given, de-duplicated; empty when the flag
/// was not passed.
///
/// # Errors
///
/// Returns a `PlanError` (exit code 2) for an empty list or any element that
/// is not a port number in 1..=65535. Refused rather than skipped: a typo that
/// silently produced no coverage would leave the operator believing tunneled
/// SIP was captured, which is the failure this flag exists to prevent.
fn resolve_tunnel_ports(cli: &Cli) -> Result<Vec<u16>, PlanError> {
    let Some(ref list) = cli.capture_args.capture_tunnels else {
        return Ok(Vec::new());
    };
    // Checked before the per-port loop, which would otherwise refuse the
    // first blank field as an invalid port '' and this message would never
    // be reached.
    if list.split(',').all(|field| field.trim().is_empty()) {
        return Err(PlanError::arg(format!(
            "--capture-tunnels was given an empty port list; drop the flag, or \
             pass ports, e.g. --capture-tunnels={TUNNEL_PORTS_DEFAULT_LIST}"
        )));
    }
    let mut ports: Vec<u16> = Vec::new();
    for field in list.split(',') {
        let text = field.trim();
        let port: u16 = text.parse().unwrap_or(0);
        if port == 0 {
            return Err(PlanError::arg(format!(
                "Invalid --capture-tunnels port '{text}': expected a \
                 comma-separated list of UDP ports in 1-65535, e.g. \
                 --capture-tunnels={TUNNEL_PORTS_DEFAULT_LIST}"
            )));
        }
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    Ok(ports)
}

/// The sentence the default live path owes the operator about what the
/// auto-generated filter does NOT cover, or `None` once it covers it.
///
/// The encapsulation arms are free — they match the same SIP, wrapped — so
/// they are always on. UDP tunnels are not free: BPF cannot parse a
/// variable-length GTP-U extension-header chain to reach the inner port, so
/// the only way to cover them is to capture the whole port, which on a mobile
/// core is the entire user plane. Leaving that off is the right default and
/// leaving it UNSAID is not: the operator would see "No SIP traffic found" on
/// a link carrying calls and have nothing to act on. That is the same failure
/// this change fixes, one level up.
fn tunnel_omission_notice(tunnel_ports: &[u16]) -> Option<String> {
    if !tunnel_ports.is_empty() {
        return None;
    }
    Some(format!(
        "The auto-generated filter covers SIP inside VLAN, QinQ, PPPoE and \
         MPLS, but NOT SIP inside a UDP tunnel (GTP-U 2152, VXLAN 4789, \
         GENEVE 6081) — BPF cannot reach the inner port, so covering those \
         means capturing every packet on the port. If this link carries \
         tunneled signaling, add --capture-tunnels \
         (defaults to {TUNNEL_PORTS_DEFAULT_LIST}) and size the buffer for it."
    ))
}

/// The sentence a `[capture] bpf_filter` owes the operator when it narrows a
/// capture FILE, or `None` when it does not apply or the run is live.
///
/// The key is written for a live deployment (issue #343: sniff `lo`, keep only
/// the HEP port). The same file then filters every `-I old.pcap` too, and a
/// file whose calls sit outside that filter reads as "No SIP traffic found"
/// with nothing on the command line to explain it.
fn config_filter_file_notice(cli: &Cli, config: &Config, is_live: bool) -> Option<String> {
    let filter = config.capture.bpf_filter.as_deref()?;
    if is_live || cli.capture_args.bpf_file.is_some() || !cli.bpf_filter.is_empty() {
        return None;
    }
    Some(format!(
        "Capture filter from [capture] bpf_filter applied to the capture file: \
         {filter}. Packets it does not match are not read. Pass --no-config, or \
         a filter of your own after the options, to read the file with a \
         different one."
    ))
}

/// The sentence an operator-supplied filter earns when it looks
/// encapsulation-blind or blind to later IP fragments, or `None` when it is
/// neither.
///
/// Their expression is handed to `pcap_compile` exactly as typed — silently
/// rewriting what someone asked for is worse than the blindness. But a bare
/// `port 5060` on a tagged link matches nothing, and that reads as "no calls"
/// rather than "wrong filter", so it is worth a sentence. The same filter
/// passes only the first fragment of a SIP message larger than the path MTU
/// (issue #926): the request goes missing and its replies do not.
///
/// Deliberately narrow: the encapsulation sentence fires only when the filter
/// has a port term and no sign of encapsulation handling, and the fragment
/// sentence only when [`crate::capture::fragment_filter::misses_later_fragments`]
/// says so and the run reassembles. A filter with no port term at all is
/// selecting on something else and gets nothing. Nor does a capture on
/// loopback only (`lo`, `lo0`): loopback carries no VLAN tag, QinQ, PPPoE or
/// MPLS, and its 64 KiB MTU fragments no SIP message, so either sentence
/// would be wrong there. A proxy's HEP copy sniffed on `lo` with
/// `udp dst port 9063` is the case that showed it.
///
/// # Arguments
///
/// * `filter` — the operator's expression.
/// * `devices` — the interfaces this run captures on, from
///   [`live_device_names`]; empty when unknown, which keeps the notice.
/// * `reassembly` — whether the run reassembles IP fragments (not
///   `--no-reassembly`). Without it each fragment is read alone, and the
///   fragment sentence would point at a remedy that changes nothing.
fn explicit_filter_notice(filter: &str, devices: &[&str], reassembly: bool) -> Option<String> {
    let loopback_only =
        !devices.is_empty() && devices.iter().all(|d| matches!(d.trim(), "lo" | "lo0"));
    if loopback_only {
        return None;
    }
    let lower = filter.to_ascii_lowercase();
    if !lower.contains("port") {
        return None;
    }
    let already_aware = ["vlan", "mpls", "pppoes", "ether[", "link[", "radio["]
        .iter()
        .any(|token| lower.contains(token));
    let fragment_blind =
        reassembly && crate::capture::fragment_filter::misses_later_fragments(filter);
    let fragments = |opening: &str| {
        format!(
            "{opening} does not match the later fragments of an IP datagram, which \
             carry no ports, so a SIP message larger than the path MTU is dropped in \
             the kernel after its first fragment and never reassembled (counted as \
             incomplete_ip_datagrams). To keep those fragments, use this filter: {}",
            crate::capture::fragment_filter::with_fragment_clause(filter)
        )
    };
    let mut msg = String::from("Your BPF filter is used as given and was not modified.");
    match (already_aware, fragment_blind) {
        (true, false) => return None,
        (true, true) => {
            msg.push(' ');
            msg.push_str(&fragments("Note that a port-based filter"));
        }
        (false, blind) => {
            msg.push_str(
                " Note that a port-based filter is matched against the outer headers \
                 only: it will not see SIP inside a VLAN tag, QinQ, PPPoE or MPLS, and \
                 the packets are dropped in the kernel where no sipnab counter can \
                 report them. Drop the filter to get sipnab's encapsulation-aware one, \
                 or add --capture-tunnels for UDP-tunneled signaling.",
            );
            if blind {
                msg.push(' ');
                msg.push_str(&fragments("A port-based filter also"));
            }
        }
    }
    Some(msg)
}

/// The interfaces a capture source reads, by name: a `-d` device (each entry
/// of a `--multi-device` list), and the live members of a composite. Empty
/// for a file, a HEP listener or a uprobe source.
fn live_device_names(source: Option<&CaptureSource>) -> Vec<String> {
    match source {
        Some(CaptureSource::Live { device }) => device
            .split(',')
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .collect(),
        Some(CaptureSource::Composite(members)) => members
            .iter()
            .flat_map(|m| live_device_names(Some(m)))
            .collect(),
        _ => Vec::new(),
    }
}

/// The message to log when `-L/--hep-listen` was given on a run that will not
/// open a listener, or `None` when the listener is honored.
///
/// The chain resolves ONE source by type and `-L` sits near the bottom of it,
/// so a higher arm silently wins. `-d` no longer does — it composes — and `-I`
/// is refused outright, which leaves the uprobe arm as the last place a
/// listener can evaporate. That silence is the SRC1 defect in miniature: the
/// operator typed a bind address, sipnab bound nothing, and said nothing about
/// it, so the belief that a mirror is being received goes uncontradicted for
/// the life of the run.
///
/// Warned rather than refused, on the same reasoning as
/// [`cores_ignored_warning`]: the capture that DOES happen is correct and
/// complete, and refusing would break an invocation that works today.
///
/// Returns the message rather than logging it, so it can be asserted on.
fn hep_listen_ignored_warning(cli: &Cli, source: Option<&CaptureSource>) -> Option<String> {
    let addr = cli.hep_args.hep_listen.as_deref()?;
    // Anything that actually carries the listener: `-L` alone, or the
    // composite it joins. Matched on the RESOLVED source rather than on the
    // flags that produced it, so a new arm added to the chain above cannot
    // reintroduce a silent drop without failing this.
    let honored = match source {
        Some(CaptureSource::Hep { .. }) => true,
        Some(CaptureSource::Composite(members)) => members
            .iter()
            .any(|m| matches!(m, CaptureSource::Hep { .. })),
        _ => false,
    };
    if honored {
        return None;
    }
    Some(format!(
        "--hep-listen/-L {addr} is ignored on this run: --uprobe-tls / \
         --uprobe-library take precedence, so no HEP socket is bound and no \
         mirrored signaling will arrive. A uprobe read carries no addressing at \
         all, so it cannot be composed with a HEP listener the way a live \
         interface can. Drop the uprobe flags to receive the mirror, or run the \
         listener as its own sipnab."
    ))
}

/// The message to log when a composite source will capture no media, or `None`
/// when the interface member has a filter that can see some: the operator's,
/// or the media-only default a composite gets whenever RTP analysis is on.
/// What follows is why the signaling default, which a composite now gets only
/// under `--no-rtp`, was wrong for it.
///
/// A live capture with no explicit BPF expression gets the auto-generated
/// signaling filter — `portrange 5060-5061` plus its encapsulated arms — and
/// nothing else reaches userspace. On a single-source run that is the right
/// default. On a composite it is self-defeating twice over: the whole point of
/// the interface member is the RTP that a HEP mirror cannot carry, and the
/// filter admits exactly the traffic the mirror already delivers, so every
/// signaling message arrives TWICE, from two sources, with two timestamps, and
/// dialog reconstruction folds them into one dialog with a doubled message
/// ladder.
///
/// Warned rather than refused: sipnab does not know the operator's media port
/// range, and a run that captures signaling twice is still a correct capture of
/// what it saw.
///
/// Returns the message rather than logging it, so it can be asserted on.
fn composite_filter_warning(
    source: Option<&CaptureSource>,
    has_filter: bool,
    media: bool,
) -> Option<String> {
    if has_filter || media || !matches!(source, Some(CaptureSource::Composite(_))) {
        return None;
    }
    Some(
        "this run captures from an interface AND a HEP listener, but no BPF \
         filter was given, so the interface gets the auto-generated SIGNALING \
         filter and will see no media at all — while every message the mirror \
         sends also arrives off the wire, doubling each dialog's message \
         ladder. Name your media ports instead, e.g. \
         `sipnab -N -d eth0 -L 127.0.0.1:9060 \"udp portrange 10000-20000\"`."
            .to_string(),
    )
}

/// The notice for a run that may be the OpenSIPS mapping deployment with a
/// filter that cannot serve it; `None` otherwise.
///
/// A composite live source with no filter of the operator's gets the
/// media-only filter ([`generated_capture_filter`]): its HEP listener is
/// expected to carry the signaling, and taking it off the wire too would
/// count every message twice. `--hep-allow` is what admits `E_SIPNAB_TH_MAP`
/// events, so a run with one may be receiving mappings for SIP that is on the
/// wire, which that filter drops; the mappings then stay pending, and nothing
/// else says why. With media off, the generated filter is signaling and keeps
/// the SIP.
fn th_mapping_filter_notice(
    source: Option<&CaptureSource>,
    has_filter: bool,
    media: bool,
    allowlisted: bool,
) -> Option<String> {
    let composite = matches!(source, Some(CaptureSource::Composite(_)));
    (composite && !has_filter && media && allowlisted).then(|| {
        "this run captures from an interface AND a HEP listener with --hep-allow, and \
         no BPF filter was given, so the interface takes media only and \
         E_SIPNAB_TH_MAP mappings join only SIP that arrives over HEP. If the SIP \
         is on the wire, give a filter that keeps it, e.g. \
         `'udp port 5060 or udp[8] & 0xc0 = 0x80'` (docs/opensips-sipnab.md, \
         \"Have OpenSIPS send the mapping\")."
            .to_string()
    })
}

/// The message to log when a run reads its timestamps from two clocks, or
/// `None` when one clock covers every packet.
///
/// A HEP v3 packet's time comes from the SENDER: `parse_hep_v3` reads the
/// `TS_SEC`/`TS_USEC` chunks and `hep_to_packet` carries them verbatim into
/// `Packet::timestamp`. A locally captured packet's time comes from this
/// host's kernel via `pcap_ts_to_chrono`. Two clocks, nothing disciplining
/// them, and every figure that subtracts a signaling time from a media time —
/// post-dial delay against first RTP, ringback analysis, one-way-audio onset —
/// inherits the offset.
///
/// Two details soften this and one sharpens it. The HEP v1 header has no
/// time field (`parse_hep_v12`), so the listener stamps local receive time
/// and a v1 mirror has ONE clock; a v3 packet without a `TS_SEC` chunk is
/// stamped the same way. A v2 packet carries the sender's time in its time
/// header, as v3 does. And when
/// the skew runs backwards, `sip::timing::elapsed_ms` refuses the pair rather
/// than publishing it, so the visible symptom is a MISSING duration rather
/// than a negative one. The sharpening detail is that a FORWARD skew has no
/// such guard and sipnab cannot detect it in general.
///
/// Which is the whole reason this exists. No mechanism can fix the offset;
/// saying that the run mixed two clocks costs nothing and lets a reader
/// discount a figure that looks wrong instead of treating it as measured.
///
/// Keyed on the RESOLVED source rather than on the flags, like
/// [`hep_listen_ignored_warning`], so a future arm that composes a HEP member
/// some other way cannot reintroduce the silence.
///
/// Returns the message rather than logging it, so it can be asserted on.
fn two_clocks_warning(source: Option<&CaptureSource>) -> Option<String> {
    let CaptureSource::Composite(members) = source? else {
        return None;
    };
    // Both halves required. A composite of two HEP listeners would read every
    // timestamp from a remote clock and a composite of two interfaces from the
    // local one; neither MIXES, and warning about a disagreement that cannot
    // happen is how a warning becomes noise.
    let hep: Vec<&str> = members
        .iter()
        .filter_map(|m| match m {
            CaptureSource::Hep { bind_addr, .. } => Some(bind_addr.as_str()),
            _ => None,
        })
        .collect();
    if hep.is_empty() {
        return None;
    }
    let local: Vec<String> = members
        .iter()
        .filter(|m| !matches!(m, CaptureSource::Hep { .. }))
        .map(CaptureSource::label)
        .collect();
    if local.is_empty() {
        return None;
    }
    Some(format!(
        "this run reads timestamps from TWO clocks: {} is stamped by the \
         remote HEP sender (HEP v3 and v2 carry the sender's own time; a \
         v1 mirror carries none and is stamped locally, which is one clock), \
         while {} is stamped by this host's kernel. Nothing disciplines them. \
         Any figure subtracting a signaling time from a media time — post-dial \
         delay against first RTP, ringback, one-way-audio onset — carries the \
         offset between them; a backwards pair is withheld rather than \
         reported, but a forward skew is undetectable. Run NTP on both hosts.",
        hep.join(", "),
        local.join(", "),
    ))
}

/// The message to log when `--cores N` was asked for on a run that cannot use
/// it, or `None` when the request will be honored.
///
/// `--cores` selects offline parallel reconstruction: it shards a saved capture
/// by host pair and rebuilds dialogs per shard, which needs the whole file up
/// front. There is no equivalent for a stream still arriving, so a live source
/// (and `--multi-device`, which is live by definition) falls through to the
/// single-threaded path.
///
/// It used to fall through in silence. `sipnab --cores 8 -d eth0` parses, runs,
/// exits 0, and produces a correct capture on one core — the operator asked for
/// eight and nothing in the run says they did not get them. On a host chosen
/// for its core count that is a sizing decision made on a false premise.
///
/// Warned rather than refused, and that is the difference from the neighboring
/// `--cores` + `--json`/`-O` check that exits 2. There the combination emits
/// *nothing* and still exits 0, so the output is a wrong answer and the only
/// safe response is to refuse. Here the output is complete and correct; only
/// the parallelism is missing. Refusing would break invocations that work today
/// (a wrapper script that passes `--cores` uniformly and sometimes points at a
/// device) to fix a problem that one sentence fixes.
fn cores_ignored_warning(cli: &Cli) -> Option<String> {
    if cli.limits_args.cores <= 1 {
        return None;
    }
    // A LIVE single-device run no longer ignores --cores: it asks the kernel to
    // spread the interface across N capture sockets (PACKET_FANOUT). That is a
    // different meaning from the offline one — N sockets, not N reader threads —
    // and `capture_live_fanout` reduces it to one socket, with a warning naming
    // the reason, wherever fanout is unavailable. So this stays silent and lets
    // that path speak, rather than announcing "ignored" about a flag that now
    // does something.
    if !cli.capture_args.multi_device {
        // Either a live capture (fanned out) or `--cores N -I file` (the
        // offline reader). Both honor it.
        return None;
    }
    Some(format!(
        "--cores {n} is ignored here: --multi-device opens one capture per \
         interface, which already spreads the load across interfaces, and \
         parallel reconstruction is offline-only — it shards a capture FILE by \
         host pair, which needs the whole capture up front. This run continues \
         as one capture per device. Point --cores at a saved capture \
         (-I/--input <file>, without --multi-device) to use {n} of them for \
         reconstruction, or drop --multi-device to fan one interface out across \
         {n} capture sockets.",
        n = cli.limits_args.cores,
    ))
}

/// `--metrics` alongside the parallel offline path, which never serves it.
///
/// The last place `--metrics` is still inert. `batch::run` returns from the
/// `--cores N` branch before `BatchRunner::new` is reached, and the runner is
/// what starts the metrics server — so `sipnab -N --cores 4 -I capture.pcap
/// --metrics 127.0.0.1:9090` parses the address, validates it, refuses a bad
/// bind, and listens on nothing. Exactly the shape this ticket removed from the
/// ordinary headless path.
///
/// Warned rather than refused, on the same reasoning as
/// [`cores_ignored_warning`]: the analysis is complete and correct, and only
/// the endpoint is missing. It is also the combination least worth
/// implementing — a parallel offline run finishes in seconds and exits, so
/// there is no steady state for a scraper to sample even if it did bind.
///
/// Returns the message rather than logging it, so it can be asserted on.
#[cfg(feature = "metrics")]
fn metrics_ignored_on_cores_warning(cli: &Cli) -> Option<String> {
    if cli.listener_args.metrics.is_none()
        || !(cli.limits_args.cores > 1 && cli.has_input() && !cli.capture_args.multi_device)
    {
        return None;
    }
    Some(format!(
        "--metrics is ignored with --cores {n}: the parallel offline reader \
         shards, merges and exits without starting the metrics server, so \
         nothing would answer a scrape. Drop --cores to serve metrics from \
         this run; a parallel offline run is too short to scrape in any case.",
        n = cli.limits_args.cores,
    ))
}

/// Refuse a scanner pattern no detector will read.
///
/// `--kill-ua` adds a User-Agent pattern to the scanner detector, and
/// `batch::run` builds that detector only when scanner detection is armed.
/// Given on its own the pattern is read by nothing, the run reports no
/// scanners, and that is indistinguishable from a network with none on it --
/// the same silence `security_detection_unarmed_refusal` refuses along the
/// mode axis, one flag further in.
///
/// **Why this is a refusal and not an implicit arming.** Turning the detector
/// on would be the obvious fix and it is the wrong one twice over. Arming
/// scanner detection also arms `kill_worker_active`, which TRANSMITS SIP
/// responses on a live run -- so a flag whose help says "detect" would start
/// sending packets at third parties. And the detector it would build is the
/// same one whose behavioral arm this file already refuses to auto-arm from
/// `--fail2ban`, because that was measured producing 7008 detections naming
/// 180 peers on a real carrier trunk.
///
/// **Why not clap's `requires`.** `[security] kill_scanner = true` arms the
/// same detector, and clap sees only the command line. `requires` would refuse
/// a run that works.
///
/// # Arguments
///
/// * `cli` — parsed flags.
/// * `config` — the loaded configuration, which can arm the detector too.
///
/// # Returns
///
/// The operator-facing message, or `None` when the pattern reaches a detector.
fn scanner_pattern_unread_refusal(cli: &Cli, config: &Config) -> Option<String> {
    let pattern = cli.security_args.kill_ua.as_deref()?;
    let armed = cli.scanner_detection(config);
    if armed {
        return None;
    }
    Some(format!(
        "--kill-ua {pattern} names a User-Agent for the scanner detector, and \
         nothing in this run builds that detector — so the pattern is read by \
         nobody and the run would report no scanners whether or not one is \
         there. Add --kill-scanner-detect-only (or set [security] \
         kill_scanner_detect_only = true) to detect without answering, or \
         --kill-scanner (or [security] kill_scanner = true), which on a live \
         capture also answers the scanners it detects. sipnab will not turn \
         either on for you."
    ))
}

/// `-K/--kill-target` together with detect-only scanner detection.
///
/// `-K` asks sipnab to ANSWER every request from a named source, and
/// detect-only (`--kill-scanner-detect-only` or `[security]
/// kill_scanner_detect_only = true`) says sipnab must answer nothing. One of
/// the two would have to be ignored, and either choice surprises the
/// operator: ignoring `-K` leaves a source they named unanswered, ignoring
/// detect-only transmits on a run they configured never to transmit. Refused
/// here rather than in `Cli::validate` because detect-only can come from the
/// config file, which `validate` does not read.
///
/// # Returns
///
/// The operator-facing message, or `None` when the two are not combined.
fn kill_target_detect_only_refusal(cli: &Cli, config: &Config) -> Option<String> {
    if cli.security_args.kill_target.is_empty() || !cli.kill_scanner_detect_only(config) {
        return None;
    }
    Some(
        "-K/--kill-target asks sipnab to answer every SIP request from the source \
         it names, and --kill-scanner-detect-only (or [security] \
         kill_scanner_detect_only = true) asks sipnab to answer nothing. Remove \
         -K to detect scanners without answering them, or remove detect-only \
         (--no-kill-scanner-detect-only overrides the config key) to answer the \
         named source."
            .to_string(),
    )
}

/// Detection flags on a run whose mode builds no detector.
///
/// The scanner, fraud, digest-leak and REGISTER-flood detectors are built by
/// the headless single-capture path (`batch::run`) and by the TUI's own
/// processing thread (`app::tui_mode`), which runs them for their findings and
/// shows the result in `View::SecurityFindings`. The parallel offline reader
/// (`parallel::run_offline_parallel_file`) drives its own workers and mentions
/// no detector, so it alone cannot arm one.
///
/// The TUI once could not either, and the refusal covered it too: `sudo sipnab
/// -d eth0 --kill-scanner` parsed, captured, filled its panes and detected
/// nothing — a run indistinguishable from a quiet network. Wiring the detectors
/// into the TUI thread closed that for the DEFAULT mode; `--cores` is the one
/// that remains, and unlike the output flags no detection flag requires `-N`,
/// so adding `--cores` for speed silently turns detection off. It is the
/// failure `--fail2ban` already warns about one layer up: an empty finding list
/// reads as "nothing attacked me" when it means "nothing was looking".
///
/// REFUSED, not warned, and the distinction is the whole point.
///
/// The first shape of this was a warning, on the reasoning [`cores_ignored_warning`]
/// uses: the capture and the panes are correct on their own, so do not break an
/// invocation that only wanted to watch. That argument is right for `--cores`
/// and wrong here, because the two failures are not alike. A `--cores` run that
/// silently reads on one core is SLOW; a detection run that silently arms
/// nothing is UNPROTECTED, and both look identical from the outside — an empty
/// finding list. A warning scrolls off a busy terminal and the operator is left
/// believing a defense is up.
///
/// It also settles an inconsistency. `--fail2ban` and the other OUTPUT flags
/// already require `-N`, so asking for fail2ban output without it never
/// started. The DETECTION flags accepted the same mistake in silence, which is
/// the sharper end of one rule.
///
/// Returns the message rather than raising it, so it can be asserted on;
/// `plan` turns it into a `PlanError` with exit code 2.
fn security_detection_unarmed_refusal(
    cli: &Cli,
    config: &Config,
    mode: &RunMode,
) -> Option<String> {
    // Named for what the operator typed, not for the detector struct: the
    // remedy has to be reachable from the command line they are looking at.
    let (path, remedy) = match mode {
        // The two paths that build them: the headless single-capture run and
        // the interactive TUI, whose processing thread runs the same detectors
        // for their findings (never their kill path — it observes, it does not
        // transmit).
        #[cfg(feature = "tui")]
        RunMode::Tui => return None,
        RunMode::Batch => return None,
        RunMode::CoresFile => (
            "the --cores parallel offline reader",
            "drop --cores (the single-core headless read detects)",
        ),
    };
    // The same conditions `batch::run` arms each detector on, so this cannot
    // report a flag as ignored that the headless run would have ignored too.
    let asked: Vec<&str> = [
        (cli.kill_scanner(config), "--kill-scanner"),
        (
            cli.kill_scanner_detect_only(config),
            "--kill-scanner-detect-only",
        ),
        (
            !cli.security_args.kill_target.is_empty(),
            "-K/--kill-target",
        ),
        (cli.fraud_detect(config), "--fraud-detect"),
        (cli.security_args.digest_leak, "--digest-leak"),
        (cli.security_args.reg_flood, "--reg-flood"),
        // Logged per message by `batch::run`, which the parallel reader never
        // reaches, so it is dropped there like the four detectors above.
        (cli.security_args.stir_shaken, "--stir-shaken"),
    ]
    .iter()
    .filter(|(asked_for, _)| *asked_for)
    .map(|(_, name)| *name)
    .collect();
    if asked.is_empty() {
        return None;
    }
    Some(format!(
        "{flags} refused: security detection is built only by the headless \
         single-capture path, and this run is {path}. Nothing would be \
         detected and no finding reported, so an empty result would not be an \
         all-clear — which is why this is refused rather than warned about. To \
         detect, {remedy}.",
        flags = asked.join(", "),
    ))
}

/// A truncating `--snaplen` on a live capture that also writes `-O`.
///
/// `--snaplen N` tells the kernel to copy only the first N bytes of each frame;
/// below the 65535-byte default, any larger packet is captured truncated
/// (`caplen < origlen`). sipnab's own analysis is unaffected — it parses what it
/// captured — but `-O` re-emits those truncated frames, and a truncated pcap is
/// structurally a valid one: a later reader cannot tell payload dropped at
/// capture from payload that was never on the wire. That is the same silent
/// data-loss class as an `-O` file truncated by `ENOSPC`, so it is said out
/// loud rather than left to be discovered downstream.
///
/// Live only: a saved-file reader (`-I`) copies whole records, so `--snaplen`
/// never shortens a file read. Returns the message rather than logging it, so
/// it can be asserted on, matching [`cores_ignored_warning`].
fn snaplen_truncation_warning(cli: &Cli, config: &Config) -> Option<String> {
    let snaplen = cli
        .capture_args
        .snaplen
        .or(config.capture.snaplen)
        .unwrap_or(65535);
    // `has_input()` is a saved-file read, where snaplen does not truncate; no
    // `-O`, nothing is re-emitted; the full default keeps whole frames.
    if snaplen >= 65535 || cli.capture_args.output.is_none() || cli.has_input() {
        return None;
    }
    Some(format!(
        "--snaplen {snaplen} truncates each captured frame to {snaplen} bytes, \
         and -O writes those truncated frames: the pcap will drop every byte \
         past {snaplen} in any larger packet, with nothing in the file to mark \
         it as short. sipnab's own analysis is unaffected. Remove --snaplen (the \
         default 65535 keeps whole frames) if the -O capture must be complete."
    ))
}

/// A truncating `--snaplen` on a live capture with `--retain-audio` armed.
///
/// `--snaplen N` tells the kernel to copy only the first N bytes of each
/// frame. Unlike [`snaplen_truncation_warning`]'s `-O` case, sipnab's *own*
/// analysis is affected here: `--retain-audio` buffers RTP payload bytes for
/// the `export_audio` MCP tool to decode later, and a snaplen sized for
/// signaling (CT3's own guidance is 200-400 bytes for SIP headers) truncates
/// that payload before it ever reaches the retention buffer. The exported WAV
/// or Opus audio is then short or corrupted for exactly the packets that were
/// truncated, with nothing marking which frames those were — the same silent
/// class as the `-O` case, but landing in a decoded artifact instead of a
/// re-emitted pcap.
///
/// Live only: a saved-file reader (`-I`) copies whole records, so `--snaplen`
/// never shortens a file read. Returns the message rather than logging it,
/// matching [`snaplen_truncation_warning`].
fn snaplen_audio_retention_warning(cli: &Cli, config: &Config) -> Option<String> {
    let snaplen = cli
        .capture_args
        .snaplen
        .or(config.capture.snaplen)
        .unwrap_or(65535);
    if snaplen >= 65535 || !audio_retention_wanted(cli, config) || cli.has_input() {
        return None;
    }
    Some(format!(
        "--snaplen {snaplen} truncates each captured frame to {snaplen} bytes, \
         and --retain-audio buffers what the kernel handed it: any RTP packet \
         whose header and payload extend past {snaplen} bytes is retained \
         truncated, so audio exported later through export_audio will be short \
         or corrupted for those packets. Remove --snaplen (the default 65535 \
         keeps whole frames) if retained audio must be complete."
    ))
}

// ── Auth / token helpers ───────────────────────────────────────────

/// The lifetime of a minted token whose `--api-token-ttl` or
/// `--mcp-token-ttl` is not given, except a `fleet-report` token, which
/// needs one.
#[cfg(any(feature = "api", feature = "mcp"))]
const DEFAULT_TOKEN_TTL_SECS: i64 = 3600;

/// A surface's signing key, the lifetime of the tokens it mints, and the
/// audience they are bound to.
#[cfg(any(feature = "api", feature = "mcp"))]
struct SigningSource {
    /// The first configured signing key.
    key: Vec<u8>,
    /// Token lifetime in seconds, when the flag gave one.
    ttl: Option<i64>,
    /// The audience the token is valid for.
    audience: &'static str,
}

/// The REST API's signing source, when this build has the API and a key is
/// configured for it.
#[cfg(any(feature = "api", feature = "mcp"))]
fn api_signing_source(cli: &Cli) -> Option<SigningSource> {
    #[cfg(feature = "api")]
    {
        let configured = cli.listener_args.api_signing_key_file.is_some()
            || !cli.listener_args.api_signing_key.is_empty();
        configured.then(|| {
            let cfg = crate::app::servers::resolve_api_verifier_config(cli);
            cfg.signing_keys
                .into_iter()
                .next()
                .map(|key| SigningSource {
                    key,
                    ttl: cli.listener_args.api_token_ttl,
                    audience: crate::auth::AUDIENCE_API,
                })
        })?
    }
    #[cfg(not(feature = "api"))]
    {
        let _ = cli;
        None
    }
}

/// MCP's signing source, when this build has MCP and a key is configured
/// for it.
#[cfg(any(feature = "api", feature = "mcp"))]
fn mcp_signing_source(cli: &Cli) -> Option<SigningSource> {
    #[cfg(feature = "mcp")]
    {
        let configured =
            cli.mcp_args.mcp_signing_key_file.is_some() || !cli.mcp_args.mcp_signing_key.is_empty();
        configured.then(|| {
            let cfg = crate::app::servers::resolve_mcp_verifier_config(cli);
            cfg.signing_keys
                .into_iter()
                .next()
                .map(|key| SigningSource {
                    key,
                    ttl: cli.mcp_args.mcp_token_ttl,
                    audience: crate::auth::AUDIENCE_MCP,
                })
        })?
    }
    #[cfg(not(feature = "mcp"))]
    {
        let _ = cli;
        None
    }
}

/// Mint a signed token from the CLI configuration and return it. Picks the
/// surface (API vs MCP) based on which signing keys are configured
/// (API keys preferred). The caller (`run_mint_token`) prints the token and
/// turns the result into an exit code.
///
/// # Errors
///
/// Returns an error message string when no signing key is configured on
/// either surface or the token TTL is non-positive.
///
/// # Side effects
///
/// Resolving the verifier configs may read signing-key files from disk
/// (and exit the process when one is unreadable — see
/// `crate::app::servers::read_signing_key_file`).
#[cfg(any(feature = "api", feature = "mcp"))]
fn mint_token(cli: &Cli) -> Result<String, String> {
    // The REST API's key first, then MCP's. The minted token is bound to
    // whichever surface supplied the key, so a token minted from
    // --api-signing-key is rejected by HTTP MCP (and vice versa) even when both
    // surfaces share one secret.
    let SigningSource {
        key,
        ttl,
        audience: surface,
    } = api_signing_source(cli)
        .or_else(|| mcp_signing_source(cli))
        .ok_or_else(|| {
            "--mint-token requires at least one --api-signing-key/--api-signing-key-file \
             or --mcp-signing-key/--mcp-signing-key-file"
                .to_string()
        })?;

    let audience = token_audience(
        surface,
        cli.token_args.token_audience.as_deref(),
        &cli.token_args.token_scope,
    )?;

    let id = cli
        .token_args
        .token_id
        .clone()
        .unwrap_or_else(|| format!("tok-{}", chrono::Utc::now().timestamp_micros()));

    // Each narrow scope names something that exists on exactly one surface,
    // so a cross-surface mint is rejected rather than minting a token that
    // could never authorize what its scope names.
    //
    // MCP has no metrics surface: a scrape-only MCP token would name a route
    // that does not exist there.
    if cli.token_args.token_scope == crate::auth::SCOPE_METRICS
        && audience == crate::auth::AUDIENCE_MCP
    {
        return Err(
            "--token-scope metrics applies to the REST API only; the MCP surface has no \
             /metrics endpoint"
                .to_string(),
        );
    }
    // Nor any call audio: the live audio routes are the REST API's.
    if cli.token_args.token_scope == crate::auth::SCOPE_AUDIO
        && audience == crate::auth::AUDIENCE_MCP
    {
        return Err(
            "--token-scope audio applies to the REST API only; the MCP surface has no \
             call audio routes"
                .to_string(),
        );
    }
    // Nor an inventory route: MCP serves `fleet_inventory` to a `read` token.
    if cli.token_args.token_scope == crate::auth::SCOPE_INVENTORY
        && audience == crate::auth::AUDIENCE_MCP
    {
        return Err(
            "--token-scope inventory applies to the REST API only; on the MCP surface \
             a `read` token reaches the fleet_inventory tool"
                .to_string(),
        );
    }
    // Nor the center's drill credential: the drill route is a REST route.
    if cli.token_args.token_scope == crate::auth::SCOPE_FLEET_DRILL
        && audience == crate::auth::AUDIENCE_MCP
    {
        return Err(
            "--token-scope fleet-drill applies to the REST API only: it is a fleet \
             center's credential for one member's GET /v1/fleet/drill"
                .to_string(),
        );
    }
    // And the REST API has no read-only scope: its routes are one trust
    // domain apart from /metrics, so a `read` API token would verify and then
    // be refused by every scope check — worse than failing at mint time,
    // because the operator would ship it before learning it opens nothing.
    if cli.token_args.token_scope == crate::auth::SCOPE_READ
        && audience == crate::auth::AUDIENCE_API
    {
        return Err(
            "--token-scope read applies to the MCP surface only; the REST API has no \
             read-only scope — use `full`, or `metrics` for a scrape-only token"
                .to_string(),
        );
    }

    // A member token that expires unnoticed silences its member, so its
    // lifetime is a choice the operator writes down, never a default.
    let ttl = match ttl {
        Some(ttl) => ttl,
        None if cli.token_args.token_scope == crate::auth::SCOPE_FLEET_REPORT => {
            return Err(
                "--token-scope fleet-report needs --api-token-ttl: a member whose token \
                 expires unnoticed stops reporting. Give the lifetime in seconds, for example \
                 --api-token-ttl 7776000 (90 days), and write a new token to the member's token \
                 file before then: the member reads it again when it changes"
                    .to_string(),
            );
        }
        None => DEFAULT_TOKEN_TTL_SECS,
    };
    if ttl <= 0 {
        return Err(format!("token TTL must be positive, got {ttl}"));
    }
    let now = chrono::Utc::now().timestamp();
    let exp = now.saturating_add(ttl);

    let members = &cli.token_args.token_members;
    token_members_problem(audience, &cli.token_args.token_scope, members)?;
    Ok(crate::auth::mint_claims(
        &key,
        &crate::auth::MintClaims {
            id: &id,
            iat_unix: now,
            exp_unix: exp,
            audience,
            scope: &cli.token_args.token_scope,
            members,
        },
    ))
}

/// Refuse `--token-members` `members` on a token of `audience` and `scope`
/// that it would not bound: only a fleet center's readers (`inventory` or
/// `full` of the audience `fleet`) are answered by member. Each pattern
/// must be able to match a member id.
///
/// # Errors
///
/// The message names the flag and what it takes, or the pattern refused.
#[cfg(any(feature = "api", feature = "mcp"))]
fn token_members_problem(audience: &str, scope: &str, members: &[String]) -> Result<(), String> {
    use crate::auth::{AUDIENCE_FLEET, SCOPE_FULL, SCOPE_INVENTORY};
    if members.is_empty() {
        return Ok(());
    }
    if audience != AUDIENCE_FLEET || !(scope == SCOPE_INVENTORY || scope == SCOPE_FULL) {
        return Err(format!(
            "--token-members bounds a fleet center's reader: it takes --token-audience \
             {AUDIENCE_FLEET} with --token-scope {SCOPE_INVENTORY} or {SCOPE_FULL}, not a \
             {scope} token of the audience {audience}"
        ));
    }
    members
        .iter()
        .try_for_each(|pattern| crate::auth::MemberScope::check_pattern(pattern))
        .map_err(|e| format!("--token-members: {e}"))
}

/// The audience of a token minted from the key of `surface` (`api` or `mcp`),
/// with `--token-audience` `asked` and `--token-scope` `scope`.
///
/// A fleet center's tokens are of the audience `fleet`: `fleet-report` and
/// `fleet-admin` always, and `inventory`, `metrics`, `full` or `admin` with
/// `--token-audience fleet`. They are minted from the center's key given as the REST API's.
///
/// # Errors
///
/// `--token-audience` names another surface than the key's, `fleet` from an
/// MCP key, or a scope `fleet` does not take; `fleet-report` or
/// `fleet-admin` of another audience.
#[cfg(any(feature = "api", feature = "mcp"))]
fn token_audience(
    surface: &'static str,
    asked: Option<&str>,
    scope: &str,
) -> Result<&'static str, String> {
    use crate::auth::{
        AUDIENCE_API, AUDIENCE_FLEET, SCOPE_ADMIN, SCOPE_FLEET_ADMIN, SCOPE_FLEET_REPORT,
        SCOPE_FULL, SCOPE_INVENTORY, SCOPE_METRICS,
    };
    let center_only = scope == SCOPE_FLEET_REPORT || scope == SCOPE_FLEET_ADMIN;
    match asked {
        None if center_only => {}
        None => return Ok(surface),
        Some(asked) if asked == surface && !center_only => return Ok(surface),
        Some(asked) if asked == AUDIENCE_FLEET => {}
        Some(asked) if center_only => {
            return Err(format!(
                "--token-scope {scope} is a fleet center's credential: its audience is \
                 {AUDIENCE_FLEET}, not {asked}"
            ));
        }
        Some(asked) => {
            return Err(format!(
                "--token-audience {asked} does not match the key: a token minted from the \
                 {surface} signing key is of the audience {surface} or {AUDIENCE_FLEET}"
            ));
        }
    }
    if surface != AUDIENCE_API && asked.is_none() {
        return Err(format!(
            "--token-scope {scope} applies to the REST API only: it is a credential for a \
             fleet center (sipnab fleet serve), minted from the center's key given as \
             --api-signing-key-file"
        ));
    }
    if surface != AUDIENCE_API {
        return Err(format!(
            "--token-audience {AUDIENCE_FLEET} takes the fleet center's key as \
             --api-signing-key-file, not an MCP key"
        ));
    }
    if !(center_only
        || matches!(
            scope,
            SCOPE_INVENTORY | SCOPE_METRICS | SCOPE_FULL | SCOPE_ADMIN
        ))
    {
        return Err(format!(
            "--token-audience {AUDIENCE_FLEET} takes --token-scope {SCOPE_FLEET_REPORT}, \
             {SCOPE_INVENTORY}, {SCOPE_METRICS}, {SCOPE_FULL}, {SCOPE_ADMIN} or \
             {SCOPE_FLEET_ADMIN}: a fleet center serves no route for {scope}"
        ));
    }
    Ok(AUDIENCE_FLEET)
}

// ── Unit tests for the binary's pure helpers ────────────────────────────
//
// These cover the stand-alone bootstrap logic that needs no live capture
// device: the argument parsers and the filter/capture-config builders. The
// batch runner's tests live in `crate::app::batch`; the live-capture / TUI
// arms stay integration-only.
/// Unit tests for the pure planning helpers (parsers and builders).
#[cfg(test)]
mod tests {
    use super::*;
    type TestError = Box<dyn std::error::Error>;

    /// Every relay question, in the judged order.
    const ALL_QUESTIONS: [RelayQuestion; 3] = [
        RelayQuestion::Stats,
        RelayQuestion::Poll,
        RelayQuestion::Compare,
    ];

    /// A named relay on a run that may transmit refuses nothing.
    #[test]
    fn a_relay_question_with_a_relay_and_a_permit_is_not_refused() {
        assert!(
            first_unaskable(&ALL_QUESTIONS, Some("127.0.0.1:22222"), true).is_none(),
            "every question can be asked"
        );
    }

    /// A file run refuses the first question it is given, as not permitted.
    #[test]
    fn a_relay_question_on_a_run_that_may_not_transmit_is_refused() -> Result<(), TestError> {
        let (q, why) = first_unaskable(
            &[RelayQuestion::Compare, RelayQuestion::Poll],
            Some("127.0.0.1:22222"),
            false,
        )
        .ok_or("a file run cannot ask")?;
        assert_eq!(
            q,
            RelayQuestion::Compare,
            "the first question is the one named"
        );
        assert!(matches!(why, RelayAskBlocked::NotPermitted), "{why:?}");
        Ok(())
    }

    /// No relay named is refused before the permit is looked at, and an
    /// address that does not parse is refused on a run that may transmit.
    #[test]
    fn a_relay_question_naming_no_relay_or_no_address_is_refused() -> Result<(), TestError> {
        let (_, why) =
            first_unaskable(&[RelayQuestion::Stats], None, false).ok_or("no relay named")?;
        assert!(matches!(why, RelayAskBlocked::NotConfigured), "{why:?}");
        let (_, why) =
            first_unaskable(&[RelayQuestion::Poll], Some("relay"), true).ok_or("not an address")?;
        assert!(matches!(why, RelayAskBlocked::BadAddress { .. }), "{why:?}");
        Ok(())
    }

    /// `--dump-config` shows a URL by the one rule for URLs, in a table, a
    /// list and a table of a list, and leaves every other character alone.
    #[test]
    fn a_dumped_configuration_shows_urls_by_one_rule() -> Result<(), TestError> {
        let config = "[capture]\ndevice = \"eth0\" # why\n\n[vcon_forward]\n\
                      url = \"https://a.example.com/v1?list=x&key=k1\"\n\n[[vcon.enrich]]\n\
                      name = 'b'\nurl = \"https://b.example.com/\"\nsend = [\"https://u:p@c/\", \
                      \"audio\"]\n";
        let wanted = config
            .replace("key=k1", "key=[redacted]")
            .replace("u:p@c", "[redacted]@c");
        assert_eq!(
            shown_config(config)?,
            wanted,
            "all but the credentials is kept"
        );
        Ok(())
    }

    /// With no question asked there is nothing to refuse, whatever else holds.
    #[test]
    fn no_relay_question_is_never_refused() {
        assert!(
            first_unaskable(&[], None, false).is_none(),
            "nothing was asked"
        );
    }

    /// A config whose one `[[vcon.rule]]`, named `to-disk`, writes every call.
    fn config_with_rule() -> Result<Config, TestError> {
        Ok(toml::from_str(
            "[[vcon.rule]]\nname = \"to-disk\"\nwhen = \"call_id =~ '.'\"\ndir = \"/srv/out\"\n",
        )?)
    }

    /// A run that starts the TUI with a `[[vcon.rule]]` is told so, naming
    /// the rule and the way to write its containers: the TUI loop runs no
    /// exporter, so the rule writes nothing in it. The run continues: an
    /// interactive look at a server whose config holds a rule needs its
    /// filters, thresholds and secrets, which `--no-config` would drop.
    ///
    /// Only in a build with the exporter: without it a rule writes nothing
    /// anywhere, `Cli::exports_vcon` does not count it, and there is nothing
    /// to say. And only in a build with the TUI: without it there is no TUI
    /// run to tell.
    #[cfg(all(feature = "vcon", feature = "tui"))]
    #[test]
    fn a_tui_run_with_a_configured_rule_is_told_and_continues() -> Result<(), TestError> {
        use clap::Parser;
        let cli = Cli::try_parse_from(["sipnab", "-I", "x.pcap"])?;
        let config = config_with_rule()?;
        let notice = tui_export_notice(&cli, &config, &RunMode::Tui)
            .ok_or("a TUI run with a rule that writes nothing must say so")?;
        for needle in ["[[vcon.rule]] 'to-disk'", "-N", "writes no vCon container"] {
            assert!(notice.contains(needle), "names {needle}: {notice}");
        }
        refuse_by_mode(&cli, &config, &RunMode::Tui)
            .map_err(|e| format!("the TUI run continues; it was refused: {}", e.message))?;
        Ok(())
    }

    /// The notice is for the TUI and for a config that writes: a headless
    /// run writes the rule, and a TUI run without a rule has nothing to say.
    #[test]
    fn only_a_tui_run_with_a_writer_is_told() -> Result<(), TestError> {
        use clap::Parser;
        let cli = Cli::try_parse_from(["sipnab", "-I", "x.pcap"])?;
        assert_eq!(
            tui_export_notice(&cli, &config_with_rule()?, &RunMode::Batch),
            None,
            "a headless run writes the rule's containers"
        );
        #[cfg(feature = "tui")]
        assert_eq!(
            tui_export_notice(&cli, &Config::default(), &RunMode::Tui),
            None,
            "a TUI run with no rule writes nothing and promises nothing"
        );
        Ok(())
    }

    /// Off Linux, the refusal names the uprobe flags the user gave. It named
    /// `--uprobe-tls` for `--uprobe-library=` alone, which macOS CI caught in
    /// `blank_value_refusals_name_the_flag`; the platform stub that builds it
    /// never compiles on Linux, so the wording is tested here.
    #[test]
    fn the_uprobe_platform_refusal_names_the_flags_given() {
        let tls = uprobe_unavailable(true, false);
        assert!(tls.starts_with("--uprobe-tls needs"), "{tls}");
        let lib = uprobe_unavailable(false, true);
        assert!(lib.starts_with("--uprobe-library needs"), "{lib}");
        assert!(!lib.contains("--uprobe-tls"), "{lib}");
        let both = uprobe_unavailable(true, true);
        assert!(
            both.starts_with("--uprobe-tls and --uprobe-library need"),
            "{both}"
        );
        for m in [tls, lib, both] {
            assert!(
                m.contains("Linux kernel uprobes") && m.contains("`native` feature"),
                "{m}"
            );
        }
    }

    /// A feature refusal decides the exit code, so it is written to the
    /// given stream whatever the log filter says: with no subscriber at all
    /// (`SIPNAB_LOG=off`), and exactly once, never also as a log line, when
    /// logging is on.
    #[test]
    fn a_feature_refusal_is_written_once_whatever_the_log_level() {
        const MSG: &str = "--tls-key requires the 'tls' feature (not compiled in)";
        let mut out = Vec::new();
        assert_eq!(report_uncompiled(&mut out, MSG), 2);
        assert_eq!(
            String::from_utf8_lossy(&out),
            format!("{MSG}\n"),
            "logging off"
        );
        for level in [tracing::Level::ERROR, tracing::Level::TRACE] {
            let mut out = Vec::new();
            let logged = crate::test_utils::capture_logs(level, || {
                assert_eq!(report_uncompiled(&mut out, MSG), 2);
            });
            assert_eq!(
                String::from_utf8_lossy(&out),
                format!("{MSG}\n"),
                "logging at {level}"
            );
            assert!(
                !logged.contains(MSG),
                "logging at {level} printed the refusal a second time: {logged}"
            );
        }
    }

    /// Every flag whose feature a build lacks is refused by one check, made
    /// before the capture opens; a build with every feature refuses none.
    #[test]
    fn every_flag_whose_feature_is_absent_is_refused_before_the_capture() -> Result<(), TestError> {
        use clap::Parser as _;
        const NONE: Compiled = Compiled {
            mcp: false,
            mcp_http: false,
            hep: false,
            tls: false,
            api: false,
        };
        const ALL: Compiled = Compiled {
            mcp: true,
            mcp_http: true,
            hep: true,
            tls: true,
            api: true,
        };
        let config = Config::default();
        let cases: [(&[&str], &str); 20] = [
            (
                &["--mcp"],
                "--mcp requires the 'mcp' feature (not compiled in)",
            ),
            (
                &["--hep-listen", "127.0.0.1:9060"],
                "--hep-listen requires the 'hep' feature (not compiled in)",
            ),
            (
                &["--hep-send", "127.0.0.1:9060"],
                "HEP support requires --features hep",
            ),
            (&["--hep-parse"], "HEP support requires --features hep"),
            (
                &["--tls-key", "k.pem"],
                "--tls-key requires the 'tls' feature (not compiled in)",
            ),
            (
                &["--keylog", "k.log"],
                "--keylog requires the 'tls' feature (not compiled in)",
            ),
            (
                &["--keylog-watch"],
                "--keylog-watch requires the 'tls' feature (not compiled in)",
            ),
            (
                &["--keylog-fd", "3"],
                "--keylog-fd requires the 'tls' feature (not compiled in)",
            ),
            (
                &["--srtp-keys", "s.txt"],
                "--srtp-keys requires the 'tls' feature (not compiled in)",
            ),
            (
                &["--dtls-keylog", "d.log"],
                "--dtls-keylog requires the 'tls' feature (not compiled in)",
            ),
            (
                &["--api", "127.0.0.1:0"],
                "--api requires the 'api' feature (not compiled in)",
            ),
            (
                &["--api-key", "k"],
                "--api-key requires the 'api' feature (not compiled in)",
            ),
            (
                &["--api-tls-cert", "c.pem"],
                "--api-tls-cert requires the 'api' feature (not compiled in)",
            ),
            (
                &["--api-tls-key", "k.pem"],
                "--api-tls-key requires the 'api' feature (not compiled in)",
            ),
            (
                &["--api-tls-client-ca", "ca.pem"],
                "--api-tls-client-ca requires the 'api' feature (not compiled in)",
            ),
            (
                &["--api-tls-client-auth", "optional"],
                "--api-tls-client-auth requires the 'api' feature (not compiled in)",
            ),
            (
                &["--api-console"],
                "--api-console requires the 'api' feature (not compiled in)",
            ),
            (
                &["--api-console=true"],
                "--api-console requires the 'api' feature (not compiled in)",
            ),
            (&["--api-console=false"], ""),
            (&[], ""),
        ];
        for (flags, refusal) in cases {
            let cli = Cli::try_parse_from(["sipnab", "-N"].iter().chain(flags))?;
            let want = (!refusal.is_empty()).then_some(refusal);
            assert_eq!(uncompiled_flag(&cli, &config, NONE), want, "{flags:?}");
            assert_eq!(uncompiled_flag(&cli, &config, ALL), None, "{flags:?}");
        }
        Ok(())
    }

    /// `--mcp-transport http` in a build with MCP but without `mcp-http` is
    /// refused here, before any capture opens, like every other flag whose
    /// feature is absent.
    ///
    /// The defect this pays for: the refusal was an error from
    /// `servers::start_servers`, reached only after the capture had opened
    /// and, in batch, after the whole input was read; and it went through
    /// the log, so `SIPNAB_LOG=off` exited 2 with nothing said.
    #[test]
    fn mcp_http_without_its_feature_is_refused_before_the_capture() -> Result<(), TestError> {
        use clap::Parser as _;
        const NO_HTTP: Compiled = Compiled {
            mcp: true,
            mcp_http: false,
            hep: true,
            tls: true,
            api: true,
        };
        const ALL: Compiled = Compiled {
            mcp: true,
            mcp_http: true,
            hep: true,
            tls: true,
            api: true,
        };
        let config = Config::default();
        let http = Cli::try_parse_from(["sipnab", "-N", "--mcp", "--mcp-transport", "http"])?;
        assert_eq!(
            uncompiled_flag(&http, &config, NO_HTTP),
            Some(
                "--mcp-transport http requires the mcp-http feature; rebuild with \
                 --features mcp-http (or full)."
            ),
            "a build without mcp-http must refuse --mcp-transport http and name the feature"
        );
        assert_eq!(
            uncompiled_flag(&http, &config, ALL),
            None,
            "a build with mcp-http compiled in must accept --mcp-transport http"
        );
        // stdio, the default transport, needs only `mcp`.
        let stdio = Cli::try_parse_from(["sipnab", "-N", "--mcp"])?;
        assert_eq!(
            uncompiled_flag(&stdio, &config, NO_HTTP),
            None,
            "the stdio transport needs only mcp, so a build without mcp-http must accept it"
        );
        Ok(())
    }

    /// The forwarder draws no TUI, so it logs at `info` by default like a
    /// `-N` run: its delivery lines are what an operator reads. `-q` still
    /// quiets it.
    #[test]
    fn the_vcon_forwarder_logs_at_info_without_n() -> Result<(), Box<dyn std::error::Error>> {
        use clap::Parser as _;
        let argv = [
            "sipnab",
            "--vcon-forward",
            "/srv/spool",
            "--vcon-forward-url",
            "http://127.0.0.1:8000/x",
            "--vcon-forward-auth-file",
            "/etc/x",
        ];
        let cli = Cli::try_parse_from(argv)?;
        if std::env::var("SIPNAB_LOG").is_err() {
            assert_eq!(default_log_level(&cli), "info");
        }
        let quiet = Cli::try_parse_from(argv.iter().copied().chain(["-q"]))?;
        assert_eq!(default_log_level(&quiet), "warn");
        Ok(())
    }

    /// Each level the subscriber can say it stops at, and the `log` level
    /// the bridge gets for it.
    #[test]
    fn the_log_bridge_takes_each_level_the_subscriber_names() {
        use tracing::level_filters::LevelFilter as Hint;
        let cases = [
            (Hint::OFF, log::LevelFilter::Off),
            (Hint::ERROR, log::LevelFilter::Error),
            (Hint::WARN, log::LevelFilter::Warn),
            (Hint::INFO, log::LevelFilter::Info),
            (Hint::DEBUG, log::LevelFilter::Debug),
            (Hint::TRACE, log::LevelFilter::Trace),
        ];
        for (hint, want) in cases {
            assert_eq!(
                log_bridge_level(Some(hint)),
                want,
                "a subscriber that stops at {hint} gives the bridge {want}"
            );
        }
    }

    /// A subscriber that names no level may want any record, so the bridge
    /// lets every level through, as `LogTracer::init` did.
    #[test]
    fn the_log_bridge_lets_everything_through_when_the_subscriber_names_no_level() {
        assert_eq!(
            log_bridge_level(None),
            log::LevelFilter::Trace,
            "no hint keeps every record"
        );
    }

    /// The bridge level for `directives` as `SIPNAB_LOG` would give them,
    /// read from the subscriber `init_logging_at` installs.
    fn bridge_for(directives: &str) -> log::LevelFilter {
        let subscriber = crate::output::cli_print::stderr_log_subscriber(
            tracing_subscriber::EnvFilter::new(directives),
        );
        log_bridge_level(tracing::Subscriber::max_level_hint(&subscriber))
    }

    /// The bridge level of a filter is its most verbose directive, whatever
    /// target that directive names: a record the subscriber can print still
    /// reaches it.
    #[test]
    fn the_log_bridge_level_is_the_most_verbose_directive() {
        let cases = [
            ("error", log::LevelFilter::Error),
            ("warn", log::LevelFilter::Warn),
            ("info", log::LevelFilter::Info),
            ("debug", log::LevelFilter::Debug),
            ("trace", log::LevelFilter::Trace),
            ("off", log::LevelFilter::Off),
            ("rustls=trace", log::LevelFilter::Trace),
            ("warn,rustls=debug", log::LevelFilter::Debug),
            ("info,mio::poll=trace", log::LevelFilter::Trace),
            ("sipnab=debug", log::LevelFilter::Debug),
            ("error,sipnab=info", log::LevelFilter::Info),
            ("off,rustls=warn", log::LevelFilter::Warn),
            ("debug,rustls=error", log::LevelFilter::Debug),
            ("INFO", log::LevelFilter::Info),
        ];
        for (directives, want) in cases {
            assert_eq!(
                bridge_for(directives),
                want,
                "SIPNAB_LOG={directives} gives the bridge {want}"
            );
        }
    }

    /// A span directive can enable records at its level inside the span, so
    /// it counts toward the bridge level like any other directive.
    #[test]
    fn a_span_directive_counts_toward_the_log_bridge_level() {
        assert_eq!(
            bridge_for("warn,[request]=debug"),
            log::LevelFilter::Debug,
            "a span directive at debug raises the bridge to debug"
        );
    }

    /// A directive that filters on a field value is decided per event, so
    /// the subscriber cannot bound it and the bridge keeps every level.
    #[test]
    fn a_field_value_directive_keeps_every_level_at_the_log_bridge() {
        assert_eq!(
            bridge_for("warn,[{peer=example}]=info"),
            log::LevelFilter::Trace,
            "a value filter leaves the bridge at trace"
        );
    }

    /// Environment variable that names the case the child of the log
    /// bridge tests runs; unset in every other process.
    const LOG_BRIDGE_CHILD: &str = "SIPNAB_TEST_LOG_BRIDGE_CHILD";

    /// The levels [`log_bridge_child`] logs a probe at, in its order.
    const PROBE_LEVELS: [log::Level; 5] = [
        log::Level::Error,
        log::Level::Warn,
        log::Level::Info,
        log::Level::Debug,
        log::Level::Trace,
    ];

    /// What [`log_bridge_child`] printed: the `log` crate's level after
    /// logging was set up, and the probe levels that reached the log.
    struct BridgeRun {
        max_level: String,
        delivered: Vec<log::Level>,
    }

    /// Run [`log_bridge_child`] in a process of its own (logging can be set
    /// up once per process), with `SIPNAB_LOG` set to `sipnab_log` or unset,
    /// and `default_level` as the level `init_logging_at` is given.
    fn run_log_bridge_child(
        sipnab_log: Option<&str>,
        default_level: &str,
    ) -> Result<BridgeRun, TestError> {
        use std::io::Read as _;
        use std::os::unix::process::CommandExt as _;
        let module = module_path!()
            .split_once("::")
            .map_or(module_path!(), |(_, module)| module);
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command
            .args(["--exact", &format!("{module}::log_bridge_child")])
            .args(["--ignored", "--nocapture", "--test-threads=1"])
            .env(LOG_BRIDGE_CHILD, default_level)
            .env("NO_COLOR", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .process_group(0);
        match sipnab_log {
            Some(value) => command.env("SIPNAB_LOG", value),
            None => command.env_remove("SIPNAB_LOG"),
        };
        let mut child = command.spawn()?;
        // The child starts no process of its own, so ending it ends its group.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                return Err(format!(
                    "SIPNAB_LOG={sipnab_log:?}: the child passed its 60 s deadline"
                )
                .into());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let mut out = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            stdout.read_to_string(&mut out)?;
        }
        let mut err = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            stderr.read_to_string(&mut err)?;
        }
        let said = format!("{out}{err}");
        assert!(
            status.success(),
            "SIPNAB_LOG={sipnab_log:?}: the child failed:\n{said}"
        );
        assert!(
            said.contains("1 passed"),
            "SIPNAB_LOG={sipnab_log:?}: the child ran no test:\n{said}"
        );
        // The harness prints the child's line after its own `test ... `.
        let max_level = out
            .split_once("log-bridge-max-level=")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .ok_or_else(|| format!("the child printed no level:\n{said}"))?
            .to_owned();
        let delivered = PROBE_LEVELS
            .into_iter()
            .filter(|level| err.contains(&format!("log-bridge-probe-{level}")))
            .collect();
        Ok(BridgeRun {
            max_level,
            delivered,
        })
    }

    /// The child of the log bridge tests: sets logging up as a run does, logs
    /// one probe per level from a dependency's target through the `log`
    /// crate, and prints the `log` crate's level.
    #[test]
    #[ignore = "a child process of the log bridge tests; they run it"]
    fn log_bridge_child() -> Result<(), TestError> {
        use std::io::Write as _;
        let Some(default_level) = std::env::var_os(LOG_BRIDGE_CHILD) else {
            return Ok(());
        };
        init_logging_at(&default_level.to_string_lossy());
        for level in PROBE_LEVELS {
            log::log!(target: "rustls::probe", level, "log-bridge-probe-{level}");
        }
        // Not println!: no program code writes stdout with a print macro
        // (tests/no_raw_stdout_print_test.rs).
        writeln!(
            std::io::stdout().lock(),
            "log-bridge-max-level={}",
            log::max_level()
        )?;
        Ok(())
    }

    /// Check one run of the child: the `log` crate's level, and that exactly
    /// the probes the filter allows reached the log.
    fn assert_log_bridge(
        sipnab_log: Option<&str>,
        default_level: &str,
        max_level: &str,
        delivered: &[log::Level],
    ) -> Result<(), TestError> {
        let run = run_log_bridge_child(sipnab_log, default_level)?;
        assert_eq!(
            run.delivered, delivered,
            "SIPNAB_LOG={sipnab_log:?}, default {default_level}: the probes that reached the log"
        );
        assert_eq!(
            run.max_level, max_level,
            "SIPNAB_LOG={sipnab_log:?}, default {default_level}: the log crate's level"
        );
        Ok(())
    }

    use log::Level::{Debug as D, Error as E, Info as I, Trace as T, Warn as W};

    /// A run at the default level: the `log` crate stops at info, and the
    /// error, warn and info probes are logged.
    #[test]
    fn the_log_bridge_stops_at_info_on_a_default_run() -> Result<(), TestError> {
        assert_log_bridge(None, "info", "INFO", &[E, W, I])
    }

    /// `-q`: warn.
    #[test]
    fn the_log_bridge_stops_at_warn_on_a_quiet_run() -> Result<(), TestError> {
        assert_log_bridge(None, "warn", "WARN", &[E, W])
    }

    /// The TUI: error.
    #[test]
    fn the_log_bridge_stops_at_error_under_the_tui() -> Result<(), TestError> {
        assert_log_bridge(None, "error", "ERROR", &[E])
    }

    /// `SIPNAB_LOG=debug` overrides the default and lets a dependency's
    /// debug record through.
    #[test]
    fn the_log_bridge_delivers_a_dependency_debug_record_at_sipnab_log_debug()
    -> Result<(), TestError> {
        assert_log_bridge(Some("debug"), "error", "DEBUG", &[E, W, I, D])
    }

    /// `SIPNAB_LOG=trace` lets every record through.
    #[test]
    fn the_log_bridge_delivers_every_record_at_sipnab_log_trace() -> Result<(), TestError> {
        assert_log_bridge(Some("trace"), "info", "TRACE", &[E, W, I, D, T])
    }

    /// A directive for the dependency alone still reaches its trace records.
    #[test]
    fn the_log_bridge_delivers_a_dependency_trace_record_its_own_directive_names()
    -> Result<(), TestError> {
        assert_log_bridge(Some("rustls=trace"), "info", "TRACE", &[E, W, I, D, T])
    }

    /// A debug directive for the dependency over a warn default.
    #[test]
    fn the_log_bridge_takes_a_dependency_directive_above_the_default() -> Result<(), TestError> {
        assert_log_bridge(Some("warn,rustls=debug"), "info", "DEBUG", &[E, W, I, D])
    }

    /// A trace directive for another target raises the `log` crate's level,
    /// and this target's records are still filtered at info.
    #[test]
    fn the_log_bridge_level_follows_another_targets_directive() -> Result<(), TestError> {
        assert_log_bridge(Some("info,mio::poll=trace"), "error", "TRACE", &[E, W, I])
    }

    /// `SIPNAB_LOG=off`: nothing is logged, and the `log` crate stops there.
    #[test]
    fn the_log_bridge_is_off_at_sipnab_log_off() -> Result<(), TestError> {
        assert_log_bridge(Some("off"), "info", "OFF", &[])
    }

    /// A `SIPNAB_LOG` that does not parse falls back to the default level.
    #[test]
    fn the_log_bridge_takes_the_default_when_sipnab_log_does_not_parse() -> Result<(), TestError> {
        assert_log_bridge(Some("rustls=loud"), "warn", "WARN", &[E, W])
    }

    /// Baseline non-interactive CLI; mutate the pub fields per test.
    /// RE4 must not transmit on a run reading a file, and the gate is the
    /// PERMIT rather than a flag check: `plan` warns, and this is the arm that
    /// makes the warning true.
    #[test]
    fn a_file_run_never_asks_the_relay() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.rtp_args.rtpengine_control = Some("127.0.0.1:22222".to_owned());
        let file = CaptureSource::File {
            paths: vec![std::path::PathBuf::from("/tmp/evidence.pcap")],
        };

        let control =
            super::relay_startup_snapshot(&cli, &crate::config::Config::default(), Some(&file));

        assert_eq!(
            control.snapshot.taken_at, None,
            "a capture file must not produce a relay transaction, however the \
             flag was set"
        );
        assert!(control.snapshot.links.is_empty());
        Ok(())
    }

    /// No flag, no snapshot -- and `taken_at` stays `None` rather than
    /// recording a moment nothing happened at.
    #[test]
    fn no_flag_means_the_relay_was_never_asked() -> Result<(), TestError> {
        let cli = base_cli();
        let live = CaptureSource::Live {
            device: "eth0".to_owned(),
        };

        let control =
            super::relay_startup_snapshot(&cli, &crate::config::Config::default(), Some(&live));

        assert_eq!(control.snapshot.taken_at, None);
        assert!(control.snapshot.links.is_empty());
        Ok(())
    }

    /// An address that is not an address asks nothing, and says so, rather
    /// than being read as a relay that holds no calls.
    #[test]
    fn an_unparseable_control_address_asks_nothing() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.rtp_args.rtpengine_control = Some("not-an-address".to_owned());
        let live = CaptureSource::Live {
            device: "eth0".to_owned(),
        };

        let control =
            super::relay_startup_snapshot(&cli, &crate::config::Config::default(), Some(&live));

        assert_eq!(
            control.snapshot.taken_at, None,
            "nothing was asked, so nothing may claim a relay answered"
        );
        Ok(())
    }

    fn base_cli() -> Cli {
        let mut cli = Cli::parse_from_args(["sipnab"]);
        cli.mode_args.no_tui = true;
        cli
    }

    /// The startup commands end in the one-shot file-job dispatcher, and a
    /// job that ran exits with its own code.
    #[test]
    fn startup_commands_reach_the_file_job_dispatcher() {
        let mut cli = base_cli();
        assert_eq!(
            run_startup_commands(&cli),
            None,
            "no job: the run continues"
        );
        cli.test_one_shots.push(crate::cli::OneShot {
            name: crate::app::queries::TEST_FILE_JOB,
            active: true,
            implies_no_tui: true,
            owns_stdout: true,
        });
        assert_eq!(
            run_startup_commands(&cli),
            Some(crate::app::queries::TEST_FILE_JOB_EXIT)
        );
    }

    // ── unwritable_output_refusal ─────────────────────────────────────

    /// A run whose `-O` file cannot be created is refused at startup with
    /// exit code 1 and the message the writer gives on the first packet.
    ///
    /// The replay run that found this dropped to `nobody`, read packets for
    /// seven seconds, and only then exited on `Permission denied`. A missing
    /// parent directory stages the same late refusal as any user.
    #[test]
    fn an_output_file_that_cannot_be_created_is_refused_before_capture() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let out = dir.path().join("missing").join("out.pcap");
        let mut cli = base_cli();
        cli.capture_args.output = Some(out.display().to_string());
        let err = unwritable_output_refusal(&cli)
            .err()
            .ok_or("an -O path under a missing directory must be refused")?;
        assert_eq!(
            err.exit_code, 1,
            "an I/O error is exit code 1: {}",
            err.message
        );
        assert!(
            err.message.starts_with(&format!(
                "Failed to create output file '{}': ",
                out.display()
            )),
            "{}",
            err.message
        );
        Ok(())
    }

    /// Every lazily written output is checked, not only `-O`.
    #[test]
    fn every_lazily_written_output_is_checked_before_capture() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"x")?;
        let missing = dir.path().join("missing").join("x");

        let mut spool = base_cli();
        spool.output_args.export_vcon_dir = Some(plain.join("spool"));
        let mut vcon_out = base_cli();
        vcon_out.output_args.vcon_out = Some(missing.clone());
        let mut redact_map = base_cli();
        redact_map.output_args.redact_map = Some(missing.clone());
        for (label, cli, names) in [
            ("--export-vcon-dir", spool, "vCon directory"),
            ("--vcon-out", vcon_out, "--vcon-out"),
            ("--redact-map", redact_map, "--redact-map"),
        ] {
            let err = unwritable_output_refusal(&cli)
                .err()
                .ok_or_else(|| format!("{label} must be refused before capture"))?;
            assert_eq!(err.exit_code, 1, "{label}: {}", err.message);
            assert!(err.message.contains(names), "{label}: {}", err.message);
        }
        Ok(())
    }

    /// Outputs that can be created, and no outputs at all, pass, and the
    /// check leaves nothing behind.
    #[test]
    fn creatable_outputs_pass_the_startup_check_and_nothing_is_created() -> Result<(), TestError> {
        unwritable_output_refusal(&base_cli()).map_err(|e| e.message)?;
        let dir = tempfile::tempdir()?;
        let mut cli = base_cli();
        cli.capture_args.output = Some(dir.path().join("out.pcap").display().to_string());
        cli.output_args.export_vcon_dir = Some(dir.path().join("spool"));
        cli.output_args.vcon_out = Some(dir.path().join("call.vcon.json"));
        cli.output_args.redact_map = Some(dir.path().join("map.tsv"));
        unwritable_output_refusal(&cli).map_err(|e| e.message)?;
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    // ── parse_autostop ─────────────────────────────────────────────────

    /// `duration:N` yields a Duration; `filesize:N` yields a byte threshold.
    ///
    /// Bytes rather than the megabyte count this used to return: the
    /// conversion belongs where the string is read, so the one comparison the
    /// capture loop makes cannot carry a second opinion about the unit.
    #[test]
    fn parse_autostop_duration_and_filesize() -> Result<(), TestError> {
        let (dur, size) = parse_autostop("duration:30")?;
        assert_eq!(dur, Some(std::time::Duration::from_secs(30)));
        assert_eq!(size, None);

        let (dur, size) = parse_autostop("filesize:100")?;
        assert_eq!(dur, None);
        assert_eq!(size, Some(104_857_600));
        Ok(())
    }

    /// Missing colon, non-numeric value, and unknown key are rejected.
    #[test]
    fn parse_autostop_errors() -> Result<(), TestError> {
        assert!(parse_autostop("duration").is_err()); // missing ':'
        assert!(parse_autostop("duration:notanumber").is_err());
        assert!(parse_autostop("unknown:10").is_err()); // unknown key
        Ok(())
    }

    /// An autostop threshold of 0 is rejected: `duration:0` stops the capture
    /// immediately and `filesize:0` after zero bytes, so it captures nothing.
    #[test]
    fn parse_autostop_rejects_zero() -> Result<(), TestError> {
        assert!(parse_autostop("duration:0").is_err());
        assert!(parse_autostop("filesize:0").is_err());
        assert!(parse_autostop("duration:30").is_ok());
        assert!(parse_autostop("filesize:100").is_ok());
        Ok(())
    }

    // ── split_keep_refusal (SPLIT-KEEP-WITHOUT-SPLIT) ──────────────────

    /// The refusal's message for `n` without `--split`, or a failure naming
    /// what was accepted.
    fn split_keep_refused(n: u32) -> Result<PlanError, TestError> {
        split_keep_refusal(Some(n), false)
            .ok_or_else(|| format!("--split-keep {n} without --split was accepted").into())
    }

    #[test]
    fn split_keep_success_with_split_is_accepted() {
        assert!(
            split_keep_refusal(Some(4), true).is_none(),
            "the ring buffer it is for"
        );
    }

    #[test]
    fn split_keep_success_one_with_split_is_accepted() {
        assert!(split_keep_refusal(Some(1), true).is_none(), "keep one file");
    }

    #[test]
    fn split_keep_success_the_largest_with_split_is_accepted() {
        assert!(
            split_keep_refusal(Some(u32::MAX), true).is_none(),
            "any N with --split"
        );
    }

    #[test]
    fn split_keep_success_absent_without_split_is_accepted() {
        assert!(split_keep_refusal(None, false).is_none(), "neither flag");
    }

    #[test]
    fn split_keep_success_absent_with_split_is_accepted() {
        assert!(split_keep_refusal(None, true).is_none(), "--split alone");
    }

    #[test]
    fn split_keep_success_zero_with_split_is_accepted() {
        assert!(
            split_keep_refusal(Some(0), true).is_none(),
            "0 turns the bound off"
        );
    }

    #[test]
    fn split_keep_failure_without_split_is_refused() {
        assert!(
            split_keep_refusal(Some(4), false).is_some(),
            "nothing rotates, nothing to keep"
        );
    }

    #[test]
    fn split_keep_failure_one_without_split_is_refused() {
        assert!(
            split_keep_refusal(Some(1), false).is_some(),
            "keep one of no rotation"
        );
    }

    #[test]
    fn split_keep_failure_the_largest_without_split_is_refused() {
        assert!(
            split_keep_refusal(Some(u32::MAX), false).is_some(),
            "any N above 0"
        );
    }

    #[test]
    fn split_keep_failure_exits_2() -> Result<(), TestError> {
        assert_eq!(split_keep_refused(4)?.exit_code, 2, "a usage error");
        Ok(())
    }

    #[test]
    fn split_keep_failure_names_split() -> Result<(), TestError> {
        let msg = split_keep_refused(4)?.message;
        assert!(
            msg.contains("--split filesize:N"),
            "names the flag it needs: {msg}"
        );
        Ok(())
    }

    #[test]
    fn split_keep_failure_names_the_flag_and_value_given() -> Result<(), TestError> {
        let msg = split_keep_refused(7)?.message;
        assert!(
            msg.starts_with("--split-keep 7 "),
            "names what was given: {msg}"
        );
        Ok(())
    }

    #[test]
    fn split_keep_failure_says_why() -> Result<(), TestError> {
        let msg = split_keep_refused(3)?.message;
        assert!(msg.contains("nothing rotates"), "the reason: {msg}");
        Ok(())
    }

    #[test]
    fn split_keep_failure_says_how_to_turn_it_off() -> Result<(), TestError> {
        let msg = split_keep_refused(3)?.message;
        assert!(
            msg.contains("drop --split-keep"),
            "the other way out: {msg}"
        );
        Ok(())
    }

    #[test]
    fn split_keep_edge_zero_without_split_is_accepted() {
        assert!(
            split_keep_refusal(Some(0), false).is_none(),
            "0 already means off"
        );
    }

    #[test]
    fn split_keep_edge_one_is_the_smallest_refused() {
        assert!(split_keep_refusal(Some(0), false).is_none(), "0 accepted");
        assert!(split_keep_refusal(Some(1), false).is_some(), "1 refused");
    }

    #[test]
    fn split_keep_edge_the_largest_value_prints_whole() -> Result<(), TestError> {
        let msg = split_keep_refused(u32::MAX)?.message;
        assert!(
            msg.starts_with("--split-keep 4294967295 "),
            "u32::MAX in full: {msg}"
        );
        Ok(())
    }

    #[test]
    fn split_keep_edge_the_message_is_one_line() -> Result<(), TestError> {
        let msg = split_keep_refused(2)?.message;
        assert!(!msg.contains('\n'), "one line on stderr: {msg:?}");
        Ok(())
    }

    #[test]
    fn split_keep_edge_every_n_above_zero_is_refused_alone() {
        for n in [1, 2, 3, 10, 100, 1000, u32::MAX - 1, u32::MAX] {
            assert!(
                split_keep_refusal(Some(n), false).is_some(),
                "{n} without --split"
            );
        }
    }

    #[test]
    fn split_keep_edge_every_n_is_accepted_with_split() {
        for n in [0, 1, 2, 3, 10, 100, 1000, u32::MAX] {
            assert!(
                split_keep_refusal(Some(n), true).is_none(),
                "{n} with --split"
            );
        }
    }

    // ── build_filter_expr ──────────────────────────────────────────────

    /// An explicit `--filter` expression compiles into a filter.
    #[test]
    fn build_filter_expr_explicit_flag_wins() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.matching_args.filter = Some("retransmits > 0".to_string());
        let config = Config::default();
        assert!(
            build_filter_expr(&cli, &config)
                .map_err(|e| format!("{e:?}"))?
                .is_some()
        );
        Ok(())
    }

    /// The command line, the MCP server and the REST API compile every
    /// diagnostic alias to the same expression, at the same thresholds.
    ///
    /// The three surfaces route through `crate::sip::dsl::parse_filter`; this
    /// pins the outcome rather than the call, so a surface that grew its own
    /// expansion -- or, as REST did, none -- fails here by name. The
    /// post-dial-delay threshold is moved off its default so a surface that
    /// expanded with the shipped figures instead of the run's would disagree.
    #[cfg(all(feature = "api", feature = "mcp"))]
    #[test]
    fn cli_mcp_and_rest_compile_every_alias_identically() -> Result<(), TestError> {
        let config = Config::default();
        for alias in crate::sip::dsl::DIAGNOSTIC_ALIASES {
            let cli =
                Cli::parse_from_args(["sipnab", "-N", "--pdd-threshold", "3.5", "--filter", alias]);
            let thresholds = cli.alias_thresholds(&config);
            assert!(
                (thresholds.pdd_secs - 3.5).abs() < f64::EPSILON,
                "the flag moved the threshold the surfaces share"
            );
            let expected = crate::sip::dsl::expand_alias(alias, &thresholds)
                .ok_or_else(|| format!("{alias} is a listed alias"))?;

            let by_cli = build_filter_expr(&cli, &config)
                .map_err(|e| format!("--filter {alias}: {}", e.message))?
                .ok_or("--filter compiles to a filter")?;

            let ds = std::sync::Arc::new(parking_lot::RwLock::new(
                crate::sip::dialog_store::DialogStore::new(4, false),
            ));
            let ss = std::sync::Arc::new(parking_lot::RwLock::new(
                crate::rtp::stream_store::StreamStore::new(4),
            ));
            let by_mcp = crate::mcp::SipnabMcp::new(ds, ss)
                .with_alias_thresholds(thresholds)
                .compile_filter(Some(alias))
                .map_err(|e| format!("MCP filter {alias}: {e:?}"))?
                .ok_or("MCP filter compiles to a filter")?;

            let by_rest = crate::output::api::compile_query_filter(&thresholds, Some(alias), None)
                .map_err(|e| format!("REST filter={alias}: {e:?}"))?
                .ok_or("REST filter compiles to a filter")?;

            assert_eq!(by_cli.source(), expected, "CLI --filter {alias}");
            assert_eq!(by_mcp.source(), expected, "MCP filter {alias}");
            assert_eq!(by_rest.source(), expected, "REST filter={alias}");
        }
        Ok(())
    }

    /// A malformed `--filter` expression yields an `Err` (exit code 2),
    /// NOT a process exit — so `plan()` stays testable and composable.
    #[test]
    fn build_filter_expr_invalid_filter_returns_err() -> Result<(), TestError> {
        let mut cli = base_cli();
        // `from.user ==` is the documented invalid-DSL example.
        cli.matching_args.filter = Some("from.user ==".to_string());
        let err = build_filter_expr(&cli, &Config::default())
            .err()
            .ok_or("a malformed --filter must return Err, not exit")?;
        assert_eq!(err.exit_code, 2);
        assert!(
            err.message.contains("Invalid --filter expression"),
            "got: {}",
            err.message
        );
        Ok(())
    }

    /// The TUI's typed filter is `--filter` as typed, which wins over the
    /// config file's expression, as it does for the compiled filter.
    #[cfg(feature = "tui")]
    #[test]
    fn typed_filter_text_prefers_the_command_line() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.matching_args.filter = Some("msg_count > 5".to_string());
        let mut config = Config::default();
        config.filter.expression = Some("@sales".to_string());
        assert_eq!(
            typed_filter_text(&cli, &config).as_deref(),
            Some("msg_count > 5"),
            "--filter wins over [filter] expression"
        );
        Ok(())
    }

    /// With no `--filter`, the config file's expression is the typed filter,
    /// kept as written rather than expanded.
    #[cfg(feature = "tui")]
    #[test]
    fn typed_filter_text_falls_back_to_the_config_expression() -> Result<(), TestError> {
        let mut config = Config::default();
        config.filter.expression = Some("@sales".to_string());
        assert_eq!(
            typed_filter_text(&base_cli(), &config).as_deref(),
            Some("@sales"),
            "the config text, unexpanded"
        );
        Ok(())
    }

    /// `--problems` without `-N` used to open the TUI on every call and say
    /// nothing. The Expression field now holds the flag's alias, and what it
    /// holds selects what the same flags select with `-N`.
    #[cfg(feature = "tui")]
    #[test]
    fn typed_filter_text_carries_the_diagnostic_flags() -> Result<(), TestError> {
        for (args, want) in [
            (&["--problems"][..], "@problems"),
            (&["--problems", "--one-way"][..], "@problems OR @one-way"),
            (
                &["--one-way", "--filter", "method == 'INVITE'"][..],
                "(@one-way) AND (method == 'INVITE')",
            ),
            (
                &["--one-way", "--filter", "short-calls"][..],
                "(@one-way) AND (@short-calls)",
            ),
        ] {
            let mut line = vec!["sipnab"];
            line.extend(args);
            let cli = Cli::parse_from_args(line);
            let mut config = Config::default();
            config.filter.expression = Some("method == 'BYE'".to_string());
            let text = typed_filter_text(&cli, &config).ok_or("the flags give a filter")?;
            assert_eq!(text, want, "the filter of {args:?}");
            let resolved = resolved_filter_text(&text, &cli, &config)
                .map_err(|e| format!("{text}: {}", e.message))?;
            FilterExpr::parse(&resolved).map_err(|e| format!("{resolved}: {e}"))?;
        }
        Ok(())
    }

    /// A run with neither has no typed filter.
    #[cfg(feature = "tui")]
    #[test]
    fn typed_filter_text_is_none_without_either() -> Result<(), TestError> {
        assert_eq!(
            typed_filter_text(&base_cli(), &Config::default()).as_deref(),
            None,
            "no --filter and no [filter] expression"
        );
        Ok(())
    }

    /// A malformed config-file filter expression yields an `Err`, not an
    /// exit, carrying exit code 1: a refused config value.
    #[test]
    fn build_filter_expr_invalid_config_expr_returns_err() -> Result<(), TestError> {
        let mut config = Config::default();
        config.filter.expression = Some("from.user ==".to_string());
        let err = build_filter_expr(&base_cli(), &config)
            .err()
            .ok_or("a malformed config filter must return Err, not exit")?;
        assert_eq!(err.exit_code, 1);
        assert!(
            err.message.contains("Invalid config filter expression"),
            "got: {}",
            err.message
        );
        Ok(())
    }

    /// A config with `sales` and `carrier` defined, `sales` referencing the
    /// other, for the `[filters]` tests below.
    fn config_with_named_filters() -> Config {
        let mut config = Config::default();
        config
            .filters
            .insert("carrier".into(), "src.ip in_subnet '203.0.113.0/24'".into());
        config
            .filters
            .insert("sales".into(), "@carrier AND to.user =~ '^8'".into());
        config
    }

    /// The text `@sales` stands for in [`config_with_named_filters`].
    const SALES: &str = "((src.ip in_subnet '203.0.113.0/24') AND to.user =~ '^8')";

    /// `--filter @name` compiles the named filter's expansion, inside a larger
    /// expression too.
    #[test]
    fn a_named_filter_on_the_filter_flag_means_its_expansion() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.matching_args.filter = Some("@sales AND method == 'INVITE'".into());
        let f = filter_expr_from_sources(&cli, &config_with_named_filters())
            .map_err(|e| e.message)?
            .ok_or("the flag gives a filter")?;
        assert_eq!(f.source(), format!("{SALES} AND method == 'INVITE'"));
        Ok(())
    }

    /// `--export-vcon-when @name` and `[filter] expression = "@name"` mean the
    /// same expansion as `--filter`: one resolver for every CLI source.
    #[test]
    fn a_named_filter_means_the_same_on_every_cli_source() -> Result<(), TestError> {
        let config = config_with_named_filters();
        // `--export-vcon-when` exists only where the exporter does.
        #[cfg(feature = "vcon")]
        {
            let mut cli = base_cli();
            cli.output_args.export_vcon_when = Some("@sales".into());
            let vcon = build_vcon_filter_expr(&cli, &config)
                .map_err(|e| e.message)?
                .ok_or("the flag gives a filter")?;
            assert_eq!(vcon.source(), SALES);
        }

        let mut from_file = config.clone();
        from_file.filter.expression = Some("@sales".into());
        let f = filter_expr_from_sources(&base_cli(), &from_file)
            .map_err(|e| e.message)?
            .ok_or("the config gives a filter")?;
        assert_eq!(f.source(), SALES);
        Ok(())
    }

    /// A config holding `rules`, each `(name, when, dir, audio)`.
    #[cfg(feature = "vcon")]
    fn config_with_rules(rules: &[(&str, &str, Option<&str>, Option<&str>)]) -> Config {
        let mut config = config_with_named_filters();
        config.vcon.rule = rules
            .iter()
            .map(|(name, when, dir, audio)| crate::config::VconRuleConfig {
                name: (*name).to_owned(),
                when: (*when).to_owned(),
                dir: dir.map(std::path::PathBuf::from),
                audio: audio.map(str::to_owned),
                max_inline_media_mib: None,
                audio_url_base: None,
                audio_format: None,
                grouping: None,
                live_audio: None,
                live: None,
                encrypt_to: None,
                sign_key: None,
                sign_cert: None,
                ..Default::default()
            })
            .collect();
        config
    }

    /// Each `[[vcon.rule]]` resolves to a named rule with its filter compiled
    /// through `[filters]`, its directory, and its audio setting (omit when
    /// unset: audio is kept only on the operator's explicit `inline`); `--export-vcon-when` with `--export-vcon-dir` is one more rule,
    /// first, so a flags-only run keeps it as rule 0.
    #[cfg(feature = "vcon")]
    #[test]
    fn vcon_rules_resolve_from_the_config_and_the_flags() -> Result<(), TestError> {
        let config = config_with_rules(&[
            ("sales", "@sales", Some("/spool/sales"), Some("omit")),
            ("all", "method == 'INVITE'", Some("/spool/all"), None),
        ]);
        let mut cli = base_cli();
        cli.output_args.export_vcon_when = Some("method == 'BYE'".into());
        cli.output_args.export_vcon_dir = Some("/spool/flags".into());
        let rules = vcon_rules(&cli, &config).map_err(|e| e.message)?;
        let seen: Vec<(&str, &str, &str, crate::app::batch::RuleAudio)> = rules
            .iter()
            .map(|r| {
                (
                    r.name.as_str(),
                    r.filter.source(),
                    r.dir.to_str().unwrap_or_default(),
                    r.audio,
                )
            })
            .collect();
        assert_eq!(
            seen,
            vec![
                (
                    "--export-vcon-when",
                    "method == 'BYE'",
                    "/spool/flags",
                    crate::app::batch::RuleAudio::Inline
                ),
                (
                    "sales",
                    SALES,
                    "/spool/sales",
                    crate::app::batch::RuleAudio::Omit
                ),
                (
                    "all",
                    "method == 'INVITE'",
                    "/spool/all",
                    crate::app::batch::RuleAudio::Omit
                ),
            ]
        );
        Ok(())
    }

    /// A live capture with a `[[vcon.rule]]` refuses `--redact`, as it does
    /// beside `--export-vcon-when`: the redaction map is written at the end of
    /// a run, which a live run stopped by a signal never reaches. With `-I`
    /// the same combination is fine.
    #[cfg(feature = "vcon")]
    #[test]
    fn a_live_rule_refuses_the_flags_that_only_write_at_the_end() -> Result<(), TestError> {
        let config = config_with_rules(&[("r", "method == 'INVITE'", Some("/d"), None)]);
        let mut live = base_cli();
        live.output_args.redact = true;
        let err = vcon_rules(&live, &config)
            .err()
            .ok_or("a live rule must refuse --redact")?;
        assert_eq!(err.exit_code, 2, "{}", err.message);
        assert!(err.message.contains("--redact"), "{}", err.message);
        assert!(err.message.contains("[[vcon.rule]]"), "{}", err.message);

        let mut file = live.clone();
        file.capture_args.input = vec!["capture.pcap".into()];
        assert!(
            vcon_rules(&file, &config).is_ok(),
            "-I always reaches its end"
        );
        Ok(())
    }

    /// A rule that cannot run refuses the start, exit 1, naming the rule.
    #[cfg(feature = "vcon")]
    #[test]
    fn an_unusable_vcon_rule_is_refused_by_name() -> Result<(), TestError> {
        for (rules, needle) in [
            (
                vec![("x", "method == 'INVITE'", None, None)],
                "'x' has no dir",
            ),
            (vec![("y", "method === 'INVITE'", Some("/d"), None)], "'y'"),
            (vec![("z", "@nobody", Some("/d"), None)], "'@nobody'"),
            (
                vec![("w", "method == 'INVITE'", Some("/d"), Some("loud"))],
                "'w'",
            ),
            (
                vec![
                    ("twice", "method == 'INVITE'", Some("/a"), None),
                    ("twice", "method == 'BYE'", Some("/b"), None),
                ],
                "'twice'",
            ),
            (
                vec![("bad name", "method == 'INVITE'", Some("/d"), None)],
                "bad name",
            ),
        ] {
            let err = vcon_rules(&base_cli(), &config_with_rules(&rules))
                .err()
                .ok_or_else(|| format!("{rules:?} must be refused"))?;
            assert_eq!(err.exit_code, 1, "{}", err.message);
            assert!(err.message.contains(needle), "{needle}: {}", err.message);
        }
        Ok(())
    }

    /// A broken `[filters]` table refuses the run before anything opens, even
    /// when nothing on the command line references it, and names the filter.
    #[test]
    fn a_broken_filters_table_refuses_the_run_naming_the_filter() -> Result<(), TestError> {
        let mut config = Config::default();
        config.filters.insert("loop-a".into(), "@loop-b".into());
        config.filters.insert("loop-b".into(), "@loop-a".into());
        let err = plan(&base_cli(), &config)
            .err()
            .ok_or("a cyclic [filters] table must refuse the run")?;
        assert_eq!(err.exit_code, 1, "a config-file value exits 1");
        assert!(
            err.message.contains("@loop-a -> @loop-b -> @loop-a"),
            "{}",
            err.message
        );
        Ok(())
    }

    /// An unknown `@name` on the command line is refused in those words.
    #[test]
    fn an_unknown_named_filter_on_a_flag_is_refused_by_name() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.matching_args.filter = Some("@nobody".into());
        let err = filter_expr_from_sources(&cli, &config_with_named_filters())
            .err()
            .ok_or("an unknown name must be refused")?;
        assert_eq!(err.exit_code, 2);
        assert!(
            err.message.contains("'@nobody' is not a defined filter"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("carrier, sales"),
            "names what is defined: {}",
            err.message
        );
        Ok(())
    }

    /// Each diagnostic alias flag builds a filter; multiple flags OR together.
    #[test]
    fn build_filter_expr_diagnostic_aliases() -> Result<(), TestError> {
        let config = Config::default();
        // Each diagnostic flag on its own produces a filter.
        let flags: [fn(&mut Cli); 5] = [
            |c| c.alias_args.problems = true,
            |c| c.alias_args.slow_setup = true,
            |c| c.alias_args.short_calls = true,
            |c| c.alias_args.one_way = true,
            |c| c.alias_args.nat_issues = true,
        ];
        for set in flags {
            let mut cli = base_cli();
            set(&mut cli);
            assert!(
                build_filter_expr(&cli, &config)
                    .map_err(|e| format!("{e:?}"))?
                    .is_some()
            );
        }
        // Multiple flags combine with OR.
        let mut cli = base_cli();
        cli.alias_args.problems = true;
        cli.alias_args.one_way = true;
        assert!(
            build_filter_expr(&cli, &config)
                .map_err(|e| format!("{e:?}"))?
                .is_some()
        );
        Ok(())
    }

    /// No sources → `None`; a config-file expression is the fallback source.
    #[test]
    fn build_filter_expr_config_fallback_and_none() -> Result<(), TestError> {
        // No flags, no config -> None.
        assert!(
            build_filter_expr(&base_cli(), &Config::default())
                .map_err(|e| format!("{e:?}"))?
                .is_none()
        );

        // Config fallback expression is used when no CLI flag is set.
        let mut config = Config::default();
        config.filter.expression = Some("retransmits > 0".to_string());
        assert!(
            build_filter_expr(&base_cli(), &config)
                .map_err(|e| format!("{e:?}"))?
                .is_some()
        );
        Ok(())
    }

    /// A diagnostic alias in the config file's `[filter] expression` means
    /// what it means on `--filter`: `short-calls` was refused with
    /// "unexpected input at position 0" while `--filter short-calls` ran.
    #[test]
    fn a_config_filter_alias_compiles_as_the_flag_does() -> Result<(), TestError> {
        for alias in ["short-calls", "problems", "one-way"] {
            let mut config = Config::default();
            config.filter.expression = Some(alias.to_string());
            let from_config = build_filter_expr(&base_cli(), &config)
                .map_err(|e| format!("{alias} in [filter] expression: {e:?}"))?
                .ok_or("a config expression builds a filter")?;
            let mut cli = base_cli();
            cli.matching_args.filter = Some(alias.to_string());
            let from_flag = build_filter_expr(&cli, &Config::default())
                .map_err(|e| format!("--filter {alias}: {e:?}"))?
                .ok_or("--filter builds a filter")?;
            assert_eq!(
                format!("{from_config:?}"),
                format!("{from_flag:?}"),
                "{alias}"
            );
        }
        Ok(())
    }

    // ── build_capture_config ───────────────────────────────────────────

    /// With no flags or config, the hard-coded capture defaults apply.
    #[test]
    fn build_capture_config_defaults() -> Result<(), TestError> {
        let cc =
            build_capture_config(&base_cli(), &Config::default()).map_err(|e| format!("{e:?}"))?;
        assert_eq!(cc.snaplen, 65535);
        assert_eq!(cc.buffer_mb, crate::capture::DEFAULT_BUFFER_MB);
        assert_eq!(cc.bpf_filter, None);
        assert_eq!(cc.count, None);
        assert_eq!(cc.duration, None);
        assert!(!cc.replay);
        Ok(())
    }

    /// Promiscuous mode defaults to on.
    #[test]
    fn build_capture_config_promisc_default_on() -> Result<(), TestError> {
        let cc =
            build_capture_config(&base_cli(), &Config::default()).map_err(|e| format!("{e:?}"))?;
        assert!(cc.promisc, "promiscuous mode should default to on");
        Ok(())
    }

    /// `--no-promisc` disables promiscuous mode.
    #[test]
    fn build_capture_config_no_promisc_flag_disables() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.no_promisc = true;
        let cc = build_capture_config(&cli, &Config::default()).map_err(|e| format!("{e:?}"))?;
        assert!(!cc.promisc, "--no-promisc should disable promiscuous mode");
        Ok(())
    }

    /// `[capture] promisc = false` is honored when the CLI flag is unset.
    #[test]
    fn build_capture_config_promisc_config_fallback() -> Result<(), TestError> {
        let mut config = Config::default();
        config.capture.promisc = Some(false);
        // CLI leaves --no-promisc unset -> config value wins.
        let cc = build_capture_config(&base_cli(), &config).map_err(|e| format!("{e:?}"))?;
        assert!(
            !cc.promisc,
            "[capture] promisc=false should disable promisc"
        );
        Ok(())
    }

    /// `--no-promisc` wins over `[capture] promisc = true`.
    #[test]
    fn build_capture_config_no_promisc_flag_overrides_config() -> Result<(), TestError> {
        let mut config = Config::default();
        config.capture.promisc = Some(true);
        let mut cli = base_cli();
        cli.capture_args.no_promisc = true;
        let cc = build_capture_config(&cli, &config).map_err(|e| format!("{e:?}"))?;
        assert!(
            !cc.promisc,
            "--no-promisc must override [capture] promisc=true"
        );
        Ok(())
    }

    /// CLI snaplen/buffer/count/replay/positional-BPF override the defaults.
    #[test]
    fn build_capture_config_cli_overrides() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.snaplen = Some(1500);
        cli.capture_args.buffer = Some(8);
        cli.capture_args.count = Some(42);
        cli.capture_args.replay = true;
        cli.bpf_filter = vec!["udp".to_string(), "port".to_string(), "5060".to_string()];
        let cc = build_capture_config(&cli, &Config::default()).map_err(|e| format!("{e:?}"))?;
        assert_eq!(cc.snaplen, 1500);
        assert_eq!(cc.buffer_mb, 8);
        assert_eq!(cc.count, Some(42));
        assert!(cc.replay);
        assert_eq!(cc.bpf_filter.as_deref(), Some("udp port 5060"));
        Ok(())
    }

    /// `--bpf-file` contents (trimmed) win over a positional BPF filter.
    #[test]
    fn build_capture_config_bpf_file_takes_precedence() -> Result<(), TestError> {
        // A UNIQUE directory, not a fixed name under the shared temp dir. This
        // test used to write `$TMPDIR/sipnab_test_bpf_filter.txt` and remove it
        // on the way out, so two concurrent runs of this binary raced: one
        // deleted the file while the other was still between `write` and
        // `build_capture_config`, and the loser failed with ENOENT while
        // claiming `--bpf-file` could not be read. Reproduced by running the
        // harness twice at once -- 3170 passed, this one failed. It matters
        // beyond a developer's own machine, because CI runs on a self-hosted
        // runner that shares /tmp with whatever else is building there.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bpf_filter.txt");
        std::fs::write(&path, "  udp and port 5060\n")?;
        let mut cli = base_cli();
        cli.capture_args.bpf_file = Some(path.to_string_lossy().into_owned());
        // positional filter present but --bpf-file wins
        cli.bpf_filter = vec!["tcp".to_string()];
        let cc = build_capture_config(&cli, &Config::default()).map_err(|e| format!("{e:?}"))?;
        assert_eq!(cc.bpf_filter.as_deref(), Some("udp and port 5060"));
        // `dir` cleans itself up on drop; no manual remove to race on.
        Ok(())
    }

    /// `[capture] bpf_filter` is the capture filter when the command line names
    /// none, and both command-line forms replace it (issue #343). Precedence is
    /// `--bpf-file`, then the positional filter, then the key.
    #[test]
    fn build_capture_config_bpf_filter_key_is_the_lowest_source() -> Result<(), TestError> {
        let mut config = Config::default();
        config.capture.bpf_filter = Some("udp dst port 9063".to_string());

        let cc = build_capture_config(&base_cli(), &config).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            cc.bpf_filter.as_deref(),
            Some("udp dst port 9063"),
            "[capture] bpf_filter must reach the capture when no flag names one"
        );
        assert!(
            !cc.bpf_filter_generated,
            "the operator wrote it, so it must not be reported as generated"
        );

        let mut cli = base_cli();
        cli.bpf_filter = vec!["udp".to_string(), "port".to_string(), "5060".to_string()];
        let cc = build_capture_config(&cli, &config).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            cc.bpf_filter.as_deref(),
            Some("udp port 5060"),
            "the positional filter must outrank the key"
        );

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("f.bpf");
        std::fs::write(&path, "tcp port 5061\n")?;
        let mut cli = base_cli();
        cli.capture_args.bpf_file = Some(path.to_string_lossy().into_owned());
        let cc = build_capture_config(&cli, &config).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            cc.bpf_filter.as_deref(),
            Some("tcp port 5061"),
            "--bpf-file must outrank the key"
        );
        Ok(())
    }

    /// Only a filter typed after the options is marked positional: it alone
    /// gets the match-expression hint when it fails to compile.
    #[test]
    fn only_the_positional_filter_is_marked_positional() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.bpf_filter = vec!["INVITE".to_string()];
        assert!(
            build_capture_config(&cli, &Config::default())
                .map_err(|e| format!("{e:?}"))?
                .bpf_filter_positional
        );

        let mut config = Config::default();
        config.capture.bpf_filter = Some("udp".to_string());
        assert!(
            !build_capture_config(&base_cli(), &config)
                .map_err(|e| format!("{e:?}"))?
                .bpf_filter_positional
        );

        let dir = tempfile::tempdir()?;
        let f = dir.path().join("f.bpf");
        std::fs::write(&f, "udp\n")?;
        let mut cli = base_cli();
        cli.capture_args.bpf_file = Some(f.to_string_lossy().into_owned());
        cli.bpf_filter = vec!["tcp".to_string()];
        assert!(
            !build_capture_config(&cli, &Config::default())
                .map_err(|e| format!("{e:?}"))?
                .bpf_filter_positional,
            "--bpf-file wins, so the positional words are not the filter"
        );
        Ok(())
    }

    /// Config-file snaplen/buffer values apply when the CLI leaves them unset.
    #[test]
    fn build_capture_config_config_fallback() -> Result<(), TestError> {
        let mut config = Config::default();
        config.capture.snaplen = Some(256);
        config.capture.buffer = Some(16);
        // CLI leaves snaplen/buffer unset -> config values used.
        let cc = build_capture_config(&base_cli(), &config).map_err(|e| format!("{e:?}"))?;
        assert_eq!(cc.snaplen, 256);
        assert_eq!(cc.buffer_mb, 16);
        Ok(())
    }

    /// A malformed `--duration` yields an `Err` (exit code 2), not a process
    /// exit — the plan must stay composable and testable.
    #[test]
    fn build_capture_config_bad_duration_returns_err() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.duration = Some("abc".to_string());
        let err = build_capture_config(&cli, &Config::default())
            .err()
            .ok_or("a malformed --duration must return Err, not exit")?;
        assert_eq!(err.exit_code, 2);
        assert!(
            err.message.contains("Invalid --duration"),
            "got: {}",
            err.message
        );
        Ok(())
    }

    // ── immediate mode / ring format (CT7) ─────────────────────────────
    //
    // No live interface is available in a test run, so what is asserted is the
    // decision — which run mode gets immediate delivery, and that `plan` puts
    // that answer on the config the capture thread receives. Whether TPACKET_V3
    // is then actually selected is libpcap's side of the contract and needs a
    // real NIC to observe.

    /// Only the interactive TUI keeps immediate mode; every headless mode
    /// trades it for TPACKET_V3's snaplen-independent ring.
    #[test]
    fn immediate_mode_is_the_tui_and_nothing_else() -> Result<(), TestError> {
        #[cfg(feature = "tui")]
        assert!(
            immediate_mode_for(&RunMode::Tui),
            "the TUI keeps per-packet delivery"
        );
        assert!(!immediate_mode_for(&RunMode::Batch));
        assert!(!immediate_mode_for(&RunMode::CoresFile));
        Ok(())
    }

    /// A headless live capture (`-N -d ...`) must reach the capture thread with
    /// immediate mode OFF — the whole point of the change, since that is what
    /// lets libpcap choose TPACKET_V3.
    #[test]
    fn a_capture_source_limit_below_the_hep_senders_it_must_hold_is_refused()
    -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.hep_args.hep_listen = Some("127.0.0.1:0".to_string());
        cli.limits_args.max_capture_sources = Some(100);
        let text = match plan(&cli, &Config::default()) {
            Err(e) => e.message,
            Ok(_) => return Err("100 cannot hold 4096 HEP senders".into()),
        };
        assert!(
            text.contains("max_capture_sources") && text.contains("max_tracked_peers"),
            "the refusal names both settings: {text}"
        );
        Ok(())
    }

    #[test]
    fn an_unknown_mcp_tool_name_refuses_the_run_naming_it() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.mcp_args.mcp_tools = Some("core,minimal".to_string());
        let e = match plan(&cli, &Config::default()) {
            Err(e) => e,
            Ok(_) => return Err("an unknown tool name must refuse the run".into()),
        };
        assert_eq!(e.exit_code, 2);
        assert!(
            e.message.contains("--mcp-tools") && e.message.contains("'minimal'"),
            "{}",
            e.message
        );
        cli.mcp_args.mcp_tools = Some("core,relay".to_string());
        assert!(plan(&cli, &Config::default()).is_ok(), "known names run");
        Ok(())
    }

    #[test]
    fn a_malformed_config_bundle_refuses_the_run_even_unused() -> Result<(), TestError> {
        let cli = base_cli();
        let mut config = Config::default();
        config
            .mcp
            .bundles
            .insert("mine".into(), vec!["nope".into()]);
        let e = match plan(&cli, &config) {
            Err(e) => e,
            Ok(_) => return Err("a bundle naming an unknown tool must refuse the run".into()),
        };
        assert!(e.message.contains("[mcp.bundles] mine"), "{}", e.message);
        Ok(())
    }

    #[test]
    fn a_capture_source_limit_that_covers_the_run_is_accepted_and_carried() -> Result<(), TestError>
    {
        let mut cli = base_cli();
        cli.hep_args.hep_listen = Some("127.0.0.1:0".to_string());
        cli.limits_args.max_capture_sources = Some(5_000);
        let p = plan(&cli, &Config::default())
            .map_err(|e| format!("5000 holds 4096 senders: {e:?}"))?;
        assert_eq!(p.max_capture_sources, 5_000);
        Ok(())
    }

    #[test]
    fn without_hep_the_limit_must_cover_the_inputs() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.input = vec![
            "tests/fixtures/sip_call.pcap".into(),
            "tests/fixtures/ice_checks.pcap".into(),
        ];
        // The set is counted once it is judged: an archive holds more
        // captures than its one name.
        cli.limits_args.max_capture_sources = Some(1);
        let named = plan(&cli, &Config::default())
            .map_err(|e| format!("plan names the set: {e:?}"))?
            .inputs
            .ok_or("a file run names a set")?;
        assert!(
            resolve_planned_inputs(&cli, &Config::default(), named)
                .is_err_and(|e| e.exit_code == 2),
            "one slot cannot hold two input files"
        );
        cli.limits_args.max_capture_sources = Some(2);
        let p = plan(&cli, &Config::default())
            .map_err(|e| format!("two slots hold two files: {e:?}"))?;
        assert_eq!(p.max_capture_sources, 2);
        let named = p.inputs.ok_or("a file run names a set")?;
        assert!(
            resolve_planned_inputs(&cli, &Config::default(), named).is_ok(),
            "two slots hold two files"
        );
        Ok(())
    }

    #[test]
    fn the_default_limit_is_carried_when_nothing_sets_it() -> Result<(), TestError> {
        let p = plan(&base_cli(), &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            p.max_capture_sources,
            crate::capture::packet::DEFAULT_MAX_CAPTURE_SOURCES
        );
        Ok(())
    }

    #[test]
    fn plan_turns_immediate_mode_off_for_headless_capture() -> Result<(), TestError> {
        let mut cli = base_cli(); // -N
        cli.capture_args.device = Some("eth0".to_string());
        let p = plan(&cli, &Config::default()).map_err(|e| format!("plan must succeed: {e:?}"))?;
        assert!(matches!(p.mode, RunMode::Batch));
        assert!(
            !p.capture_config.immediate_mode,
            "a headless capture must let libpcap pick TPACKET_V3"
        );
        Ok(())
    }

    /// `--mcp --mcp-transport http` runs the TUI; `--mcp` over stdio does not.
    ///
    /// The run mode reads the same rule `Cli::normalize` applies, so a `Cli`
    /// built by hand without `-N` still cannot raise a TUI over the stdio
    /// JSON-RPC wire.
    #[cfg(all(feature = "tui", feature = "mcp"))]
    #[test]
    fn mcp_over_http_runs_the_tui_and_stdio_does_not() -> Result<(), TestError> {
        let http =
            Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--mcp", "--mcp-transport", "http"]);
        assert!(
            matches!(select_run_mode(&http), RunMode::Tui),
            "MCP over HTTP must leave the TUI up"
        );
        let stdio = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--mcp"]);
        assert!(matches!(select_run_mode(&stdio), RunMode::Batch));
        // Built by hand, skipping `normalize`: no `no_tui`, stdio transport.
        let mut by_hand = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        by_hand.mcp_args.mcp = true;
        assert!(
            matches!(select_run_mode(&by_hand), RunMode::Batch),
            "stdio MCP owns stdout, so it never shares it with the TUI"
        );
        Ok(())
    }

    // ── The run mode in a build without the TUI (NO-TUI-BUILD-SILENT) ────

    /// With no `-N`, a build with the `tui` feature selects the TUI and a
    /// build without it selects the batch run. Holds in every feature set.
    #[test]
    fn the_default_run_mode_is_the_tui_only_in_a_build_that_has_one() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        let mode = select_run_mode(&cli);
        assert_eq!(
            mode.is_tui(),
            cfg!(feature = "tui"),
            "no -N selects the TUI exactly when the build has the `tui` feature"
        );
        assert_eq!(
            matches!(mode, RunMode::Batch),
            cfg!(not(feature = "tui")),
            "a build without the `tui` feature runs the batch mode instead"
        );
        Ok(())
    }

    /// `-N` selects the batch run in every feature set.
    #[test]
    fn no_tui_selects_the_batch_run_in_every_build() -> Result<(), TestError> {
        for argv in [
            &["sipnab", "-N", "-I", "x.pcap"][..],
            &["sipnab", "-N"][..],
            &["sipnab", "--no-tui", "-d", "eth0"][..],
        ] {
            let mode = select_run_mode(&Cli::parse_from_args(argv));
            assert!(
                matches!(mode, RunMode::Batch),
                "{argv:?} must select the batch run"
            );
            assert!(!mode.is_tui(), "{argv:?} must not select the TUI");
        }
        Ok(())
    }

    /// In a build without the `tui` feature the parsed flags already say the
    /// run is not interactive, so every reader of `no_tui` (the per-message
    /// output, the log level, the output-flag check) agrees with the run
    /// mode. In a build with it, `-N` alone decides.
    #[test]
    fn a_build_without_the_tui_parses_every_run_as_not_interactive() -> Result<(), TestError> {
        for argv in [
            &["sipnab", "-I", "x.pcap"][..],
            &["sipnab"][..],
            &["sipnab", "-d", "eth0"][..],
        ] {
            let cli = Cli::parse_from_args(argv);
            assert_eq!(
                cli.mode_args.no_tui,
                cfg!(not(feature = "tui")),
                "{argv:?}: `no_tui` is set without -N exactly when the build has no TUI"
            );
            assert_eq!(
                select_run_mode(&cli).is_tui(),
                !cli.mode_args.no_tui,
                "{argv:?}: the run mode and `no_tui` must agree"
            );
        }
        Ok(())
    }

    /// No flag combination selects the TUI in a build without one: not a
    /// `Cli` built by hand that skipped `normalize`, and not MCP over HTTP,
    /// which leaves the TUI up in a build that has it.
    #[cfg(not(feature = "tui"))]
    #[test]
    fn nothing_selects_the_tui_in_a_build_without_it() -> Result<(), TestError> {
        let mut by_hand = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        by_hand.mode_args.no_tui = false;
        assert!(
            matches!(select_run_mode(&by_hand), RunMode::Batch),
            "a Cli that skipped normalize still runs the batch mode"
        );
        let mut live = Cli::parse_from_args(["sipnab", "-d", "eth0"]);
        live.mode_args.no_tui = false;
        assert!(
            matches!(select_run_mode(&live), RunMode::Batch),
            "a live capture without -N runs the batch mode"
        );
        #[cfg(feature = "mcp")]
        {
            let http = Cli::parse_from_args([
                "sipnab",
                "-I",
                "x.pcap",
                "--mcp",
                "--mcp-transport",
                "http",
            ]);
            assert!(
                matches!(select_run_mode(&http), RunMode::Batch),
                "MCP over HTTP has no TUI to serve beside"
            );
        }
        Ok(())
    }

    /// The TUI keeps immediate mode: a person is watching messages land, and a
    /// packet held back until its ring block retires is what makes an
    /// interactive tool feel broken.
    #[cfg(feature = "tui")]
    #[test]
    fn plan_keeps_immediate_mode_for_the_tui() -> Result<(), TestError> {
        let mut cli = Cli::parse_from_args(["sipnab"]); // no -N: interactive
        cli.capture_args.device = Some("eth0".to_string());
        let p = plan(&cli, &Config::default()).map_err(|e| format!("plan must succeed: {e:?}"))?;
        assert!(matches!(p.mode, RunMode::Tui));
        assert!(
            p.capture_config.immediate_mode,
            "the interactive path must keep per-packet delivery"
        );
        Ok(())
    }

    /// Whatever the feature set, the flag on the plan always agrees with the
    /// mode on the plan — the two can never drift apart.
    #[test]
    fn plan_immediate_mode_always_matches_the_run_mode() -> Result<(), TestError> {
        for headless in [true, false] {
            let mut cli = Cli::parse_from_args(["sipnab"]);
            cli.mode_args.no_tui = headless;
            cli.capture_args.device = Some("eth0".to_string());
            let p =
                plan(&cli, &Config::default()).map_err(|e| format!("plan must succeed: {e:?}"))?;
            assert_eq!(
                p.capture_config.immediate_mode,
                p.mode.is_tui(),
                "immediate mode must follow the run mode exactly (headless={headless})"
            );
        }
        Ok(())
    }

    /// The `--redact` warning names every output that keeps the real
    /// identities, the text `-N` prints without being asked included, and
    /// says nothing of a run that has none.
    #[test]
    fn the_redact_warning_names_each_unredacted_output() {
        let named = |args: &[&str]| {
            let run = [
                "sipnab",
                "-N",
                "-I",
                "x.pcap",
                "--export-vcon-when",
                "state == 'Failed'",
                "--export-vcon-dir",
                "d",
            ];
            unredacted_outputs(&Cli::parse_from_args(run.iter().chain(args)))
        };
        assert_eq!(named(&[]), None, "nothing is redacted, so nothing is said");
        assert_eq!(
            named(&["--redact", "--no-cli-print"]),
            None,
            "only the vCon files are written"
        );
        assert_eq!(
            named(&["--redact"]).as_deref(),
            Some("the text of each message on standard output (--no-cli-print turns it off)"),
            "the default output, which nobody asked for"
        );
        assert_eq!(
            named(&["--redact", "--text-dump"]).as_deref(),
            Some("--text-dump"),
            "the raw text has its own name"
        );
        assert_eq!(
            named(&[
                "--redact",
                "--no-cli-print",
                "--on-dialog-exec",
                "true",
                "--alert",
                "json",
                "--alert-exec",
                "true",
                "--analyze",
                "--lint",
            ])
            .as_deref(),
            Some("--on-dialog-exec, --alert-exec, --alert-json, --analyze, --lint"),
            "hooks, alert channels and answers are named"
        );
        assert_eq!(
            named(&["--redact", "--json"]).as_deref(),
            Some("--json"),
            "a chosen format takes the place of the text"
        );
    }

    // ── --cores on a source that cannot use it (G6) ────────────────────

    /// The honored case says nothing: `--cores N -I file` is exactly what the
    /// parallel reader is for.
    #[test]
    fn cores_warning_silent_when_cores_are_actually_used() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.limits_args.cores = 8;
        cli.capture_args.input = vec!["capture.pcap".to_string()];
        assert!(cores_ignored_warning(&cli).is_none());
        Ok(())
    }

    /// `--cores 1` is the default and means nothing was asked for, on any
    /// source — warning about it would be noise on every live run.
    #[test]
    fn cores_warning_silent_at_the_default_core_count() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.limits_args.cores = 1;
        cli.capture_args.device = Some("eth0".to_string());
        assert!(cores_ignored_warning(&cli).is_none());
        cli.capture_args.multi_device = true;
        assert!(cores_ignored_warning(&cli).is_none());
        Ok(())
    }

    /// The original defect was `--cores 8 -d eth0` running single-threaded IN
    /// SILENCE, and the fix was this warning. The flag now does something on a
    /// live device — it asks the kernel to spread the interface across N
    /// capture sockets — so the warning would itself be the wrong answer.
    ///
    /// The defect it guarded is still guarded, just not here: when fanout is
    /// unavailable (not Linux, or the kernel refuses the probe),
    /// `capture_live_fanout` warns with the reason and captures on one socket.
    /// That check knows the platform and the kernel's answer, which CLI
    /// validation does not, so it can say "one socket, because X" where this
    /// could only ever have said "ignored".
    #[test]
    fn cores_on_a_live_device_is_not_reported_as_ignored() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.limits_args.cores = 8;
        cli.capture_args.device = Some("eth0".to_string());
        assert_eq!(
            cores_ignored_warning(&cli),
            None,
            "live --cores fans the interface out; calling it ignored is false"
        );
        Ok(())
    }

    /// No source at all is still a live run — the device is auto-detected — so
    /// it fans out for the same reason a named device does, and is not
    /// reported as ignored either.
    #[test]
    fn cores_on_auto_detected_capture_is_not_reported_as_ignored() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.limits_args.cores = 4;
        assert_eq!(cores_ignored_warning(&cli), None);
        Ok(())
    }

    /// `--multi-device` bypasses the parallel reader even with `-I` present,
    /// because the run-mode test excludes it. A warning that keyed only on
    /// "no input" would miss this and leave the same silence behind.
    #[test]
    fn cores_warning_fires_on_multi_device_even_with_input() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.limits_args.cores = 4;
        cli.capture_args.input = vec!["capture.pcap".to_string()];
        cli.capture_args.multi_device = true;
        let msg = cores_ignored_warning(&cli).ok_or("--multi-device must be reported")?;
        assert!(msg.contains("--multi-device"), "got: {msg}");
        Ok(())
    }

    /// The warning fires exactly when `--multi-device` is set, for every
    /// combination of the two inputs that decide it. Pinning the complement is
    /// what stops the two conditions drifting apart later.
    ///
    /// The complement moved when live capture learned to fan out. It used to be
    /// "everything except `--cores N -I file`", because that was the only mode
    /// that honored the flag. Now a live single-device run honors it too (N
    /// capture sockets rather than N reader threads), so the only mode left
    /// that genuinely discards it is `--multi-device`, which already opens one
    /// capture per interface.
    #[test]
    fn cores_warning_is_the_exact_complement_of_the_paths_that_honor_it() -> Result<(), TestError> {
        for (has_input, multi_device) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let mut cli = base_cli();
            cli.limits_args.cores = 4;
            cli.capture_args.multi_device = multi_device;
            if has_input {
                cli.capture_args.input = vec!["capture.pcap".to_string()];
            } else {
                cli.capture_args.device = Some("eth0".to_string());
            }
            let honors_the_flag = !cli.capture_args.multi_device;
            assert_eq!(
                cores_ignored_warning(&cli).is_none(),
                honors_the_flag,
                "input={has_input} multi_device={multi_device}: the warning must \
                 cover every case that does not honor --cores, and no other"
            );
        }
        Ok(())
    }

    /// `--metrics` with `--cores N -I file` must say it will not be served.
    ///
    /// The combination is the last one where the flag is inert, and an inert
    /// metrics flag is invisible: the address parses, a bad bind is still
    /// refused, and the only symptom is a dashboard that never fills in.
    #[cfg(feature = "metrics")]
    #[test]
    fn metrics_warns_when_the_parallel_path_will_not_serve_it() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.limits_args.cores = 4;
        cli.capture_args.input = vec!["capture.pcap".to_string()];
        cli.listener_args.metrics = Some("127.0.0.1:9090".to_string());
        let msg = metrics_ignored_on_cores_warning(&cli)
            .ok_or("--metrics on the parallel path must be reported")?;
        assert!(
            msg.contains("--metrics") && msg.contains("--cores"),
            "the warning must name both flags so the operator knows what to \
             drop: {msg}"
        );
        Ok(())
    }

    /// Silent whenever the endpoint WILL be served, or was never asked for.
    ///
    /// The complement matters as much as the warning: a metrics flag that
    /// warns on a run which then serves metrics teaches operators to ignore
    /// it, and an ignored warning is the same as no warning.
    #[cfg(feature = "metrics")]
    #[test]
    fn metrics_warning_is_silent_wherever_metrics_are_actually_served() -> Result<(), TestError> {
        // Asked for, and the single-threaded headless path serves it.
        let mut served = base_cli();
        served.capture_args.input = vec!["capture.pcap".to_string()];
        served.listener_args.metrics = Some("127.0.0.1:9090".to_string());
        assert!(
            metrics_ignored_on_cores_warning(&served).is_none(),
            "--cores 1 serves metrics; warning here would be false"
        );

        // Parallel path, but no metrics were requested.
        let mut unasked = base_cli();
        unasked.limits_args.cores = 4;
        unasked.capture_args.input = vec!["capture.pcap".to_string()];
        assert!(
            metrics_ignored_on_cores_warning(&unasked).is_none(),
            "nothing was asked for, so nothing is being ignored"
        );

        // `--cores` present but NOT taken (live device): that run is
        // single-threaded and does serve metrics.
        let mut live = base_cli();
        live.limits_args.cores = 4;
        live.capture_args.device = Some("eth0".to_string());
        live.listener_args.metrics = Some("127.0.0.1:9090".to_string());
        assert!(
            metrics_ignored_on_cores_warning(&live).is_none(),
            "a live run falls back to one core and starts the metrics server"
        );
        Ok(())
    }

    // ── a scanner pattern nothing reads ────────────────────────────────

    /// The defect: `--kill-ua` alone detects NOTHING and says nothing.
    ///
    /// `batch::run` builds the scanner detector inside `if kill_scanner_active`
    /// and only then reads `--kill-ua` into it, so the pattern is consumed by
    /// a detector that was never constructed. The flag's own help promised
    /// "Detect specific User-Agent strings associated with scanners" with no
    /// condition attached, and clap declares no `requires`.
    ///
    /// Measured on the shipped binary before the fix:
    /// `--kill-ua sipnab-test` over a capture containing
    /// `User-Agent: sipnab-test/1.0` produced zero alerts, and adding
    /// `--kill-scanner` produced `detection=ua_pattern` on the same capture.
    /// The symptom is silence, which is exactly what a clean network looks
    /// like -- the failure mode this file already refuses one axis of.
    #[test]
    fn a_scanner_pattern_no_detector_will_read_is_refused() -> Result<(), TestError> {
        let mut cli = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        cli.security_args.kill_ua = Some("friendly-scanner".to_owned());

        let msg = scanner_pattern_unread_refusal(&cli, &Config::default())
            .ok_or("a pattern no detector reads must be reported, not ignored")?;

        assert!(
            msg.contains("--kill-ua") && msg.contains("--kill-scanner"),
            "the message must name what the operator typed AND the remedy, \
             since the remedy is a different flag:\n{msg}"
        );
        Ok(())
    }

    /// Armed from the command line: nothing to report.
    #[test]
    fn a_scanner_pattern_is_fine_once_the_detector_is_armed() -> Result<(), TestError> {
        let mut cli = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", "--kill-scanner"]);
        cli.security_args.kill_ua = Some("friendly-scanner".to_owned());

        assert!(
            scanner_pattern_unread_refusal(&cli, &Config::default()).is_none(),
            "the detector is armed, so the pattern reaches it"
        );
        Ok(())
    }

    /// Armed from the CONFIG FILE. This is why the fix is not clap's
    /// `requires`: clap sees command-line arguments and cannot see
    /// `[security] kill_scanner = true`, so it would refuse a run that works.
    #[test]
    fn a_scanner_pattern_is_fine_when_the_config_file_arms_the_detector() -> Result<(), TestError> {
        let mut cli = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        cli.security_args.kill_ua = Some("friendly-scanner".to_owned());
        let mut config = Config::default();
        config.security.kill_scanner = Some(true);

        assert!(
            scanner_pattern_unread_refusal(&cli, &config).is_none(),
            "`[security] kill_scanner = true` arms the same detector"
        );
        Ok(())
    }

    /// The kill worker is wanted by every spelling of "answer scanners": the
    /// flag, the config key, and a `-K` target alone -- and by nothing else.
    ///
    /// One rule for starting the worker. The raw socket used to be opened on
    /// the flag and `-K` only, so `[security] kill_scanner = true` got a
    /// worker that could never spoof even with `CAP_NET_RAW` in hand: the key
    /// did less than the flag it stands for.
    #[test]
    fn every_spelling_of_the_kill_defense_wants_the_worker_and_nothing_else_does()
    -> Result<(), TestError> {
        let plain = Cli::parse_from_args(["sipnab", "-N"]);
        assert!(
            !kill_worker_wanted(&plain, &Config::default()),
            "a run that asks for no kill response must not start a transmitting process"
        );

        let flag = Cli::parse_from_args(["sipnab", "-N", "--kill-scanner"]);
        assert!(kill_worker_wanted(&flag, &Config::default()));

        let target = Cli::parse_from_args(["sipnab", "-N", "-K", "192.0.2.7"]);
        assert!(
            kill_worker_wanted(&target, &Config::default()),
            "-K starts the worker on its own; --kill-scanner is not required"
        );

        let mut config = Config::default();
        config.security.kill_scanner = Some(true);
        assert!(
            kill_worker_wanted(&plain, &config),
            "`[security] kill_scanner = true` is the flag, spelled in the config file"
        );
        config.security.kill_scanner = Some(false);
        assert!(!kill_worker_wanted(&plain, &config));
        Ok(())
    }

    /// Detect-only never wants the worker: not from the flag, not from the
    /// config key, and not when `--kill-scanner` (flag or key) is given too.
    /// Detect-only means nothing is transmitted, so the transmitting process
    /// is never started.
    #[test]
    fn detect_only_never_wants_the_kill_worker() -> Result<(), TestError> {
        let flag = Cli::parse_from_args(["sipnab", "-N", "--kill-scanner-detect-only"]);
        assert!(
            !kill_worker_wanted(&flag, &Config::default()),
            "--kill-scanner-detect-only must not start a transmitting process"
        );

        let both = Cli::parse_from_args([
            "sipnab",
            "-N",
            "--kill-scanner",
            "--kill-scanner-detect-only",
        ]);
        assert!(
            !kill_worker_wanted(&both, &Config::default()),
            "detect-only overrides --kill-scanner's response path"
        );

        let plain = Cli::parse_from_args(["sipnab", "-N"]);
        let mut config = Config::default();
        config.security.kill_scanner = Some(true);
        config.security.kill_scanner_detect_only = Some(true);
        assert!(
            !kill_worker_wanted(&plain, &config),
            "`[security] kill_scanner_detect_only = true` is the flag, spelled in the config file"
        );

        let off = Cli::parse_from_args(["sipnab", "-N", "--no-kill-scanner-detect-only"]);
        assert!(
            kill_worker_wanted(&off, &config),
            "--no-kill-scanner-detect-only restores the response the key turned off"
        );
        Ok(())
    }

    /// `-K` with detect-only is refused, from the flag and from the config
    /// key, and the message names both. Either alone is accepted.
    #[test]
    fn kill_target_with_detect_only_is_refused() -> Result<(), TestError> {
        let flag = Cli::parse_from_args([
            "sipnab",
            "-N",
            "--kill-scanner-detect-only",
            "-K",
            "192.0.2.7",
        ]);
        let msg = kill_target_detect_only_refusal(&flag, &Config::default())
            .ok_or("-K with --kill-scanner-detect-only must be refused")?;
        assert!(
            msg.contains("-K/--kill-target") && msg.contains("--kill-scanner-detect-only"),
            "the message must name both flags:\n{msg}"
        );

        let target = Cli::parse_from_args(["sipnab", "-N", "-K", "192.0.2.7"]);
        let mut config = Config::default();
        config.security.kill_scanner_detect_only = Some(true);
        let msg = kill_target_detect_only_refusal(&target, &config)
            .ok_or("-K with the detect-only key must be refused")?;
        assert!(msg.contains("kill_scanner_detect_only"), "{msg}");

        assert!(kill_target_detect_only_refusal(&target, &Config::default()).is_none());
        let only = Cli::parse_from_args(["sipnab", "-N", "--kill-scanner-detect-only"]);
        assert!(kill_target_detect_only_refusal(&only, &Config::default()).is_none());
        Ok(())
    }

    // ── detection flags on a mode that builds no detector ──────────────

    /// The flags the TUI once refused it now runs.
    ///
    /// The detectors were built in one place, `batch::run`; since the
    /// security-findings view landed they are also built by the TUI's own
    /// processing thread (`app::tui_mode`) — for their findings, not their kill
    /// path. So `sudo sipnab -d eth0 --kill-scanner --fraud-detect --reg-flood`
    /// arms all three and their findings reach `View::SecurityFindings`, where
    /// the refusal used to send the operator to `-N`. Only the `--cores`
    /// parallel reader still builds no detector, so only it still refuses.
    #[cfg(feature = "tui")]
    #[test]
    fn detection_flags_now_arm_in_the_watching_tui() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.mode_args.no_tui = false;
        cli.capture_args.device = Some("eth0".to_string());
        cli.security_args.kill_scanner = true;
        cli.security_args.fraud_detect = true;
        cli.security_args.reg_flood = true;
        assert!(
            security_detection_unarmed_refusal(&cli, &Config::default(), &RunMode::Tui).is_none(),
            "the TUI thread runs these detectors now; refusing them would send \
             an operator to -N for findings the TUI already shows"
        );
        Ok(())
    }

    /// The operator-facing effect of wiring detectors into the TUI: a watching
    /// run that asks for detection now STARTS. It exited 2 before the findings
    /// view — asserting the message flipped is not enough, because `plan` is
    /// what an operator hits, so this asserts the plan.
    #[cfg(feature = "tui")]
    #[test]
    fn a_watching_tui_run_with_detection_flags_plans() -> Result<(), TestError> {
        let mut cli = Cli::parse_from_args(["sipnab"]); // no -N: interactive
        cli.capture_args.device = Some("eth0".to_string());
        cli.security_args.fraud_detect = true;
        let p = plan(&cli, &Config::default())
            .map_err(|e| format!("a watching run that detects must start, not exit 2: {e:?}"))?;
        assert!(
            matches!(p.mode, RunMode::Tui),
            "anti-vacuity: this must be the TUI mode, the one that used to refuse"
        );
        Ok(())
    }

    /// The parallel offline reader is the same hole, reached a different way.
    ///
    /// `run_cores_file` hands the files to `parallel::run_offline_parallel_file`
    /// and never builds a detector either, so adding `--cores 8` to a headless
    /// invocation for speed silently turns detection off — the same shape as
    /// the `--cores`/`--metrics` combination beside it, with a security answer
    /// instead of a dashboard.
    #[test]
    fn detection_flags_are_refused_on_the_parallel_offline_reader_too() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.limits_args.cores = 8;
        cli.capture_args.input = vec!["capture.pcap".to_string()];
        cli.security_args.kill_scanner = true;
        let msg = security_detection_unarmed_refusal(&cli, &Config::default(), &RunMode::CoresFile)
            .ok_or("detection flags on the parallel path must be reported")?;
        assert!(
            msg.contains("--kill-scanner") && msg.contains("--cores"),
            "the warning must name the flag and the reason it is inert: {msg}"
        );
        Ok(())
    }

    /// Silent wherever the detectors actually run, and wherever none was asked
    /// for.
    ///
    /// The complement carries the weight: a warning that fires on the headless
    /// run which then detects normally teaches operators to ignore it, and an
    /// ignored security warning is worse than none.
    #[test]
    fn detection_refusal_is_silent_where_the_detectors_actually_run() -> Result<(), TestError> {
        let mut headless = base_cli();
        headless.capture_args.device = Some("eth0".to_string());
        headless.security_args.kill_scanner = true;
        headless.security_args.fraud_detect = true;
        headless.security_args.reg_flood = true;
        headless.security_args.digest_leak = true;
        assert!(
            security_detection_unarmed_refusal(&headless, &Config::default(), &RunMode::Batch)
                .is_none(),
            "batch::run builds every one of these; warning here would be false"
        );

        #[cfg(feature = "tui")]
        {
            let mut watching = base_cli();
            watching.mode_args.no_tui = false;
            watching.capture_args.device = Some("eth0".to_string());
            assert!(
                security_detection_unarmed_refusal(&watching, &Config::default(), &RunMode::Tui)
                    .is_none(),
                "nothing was asked for, so nothing is being ignored"
            );
        }
        Ok(())
    }

    /// A detector armed from the CONFIG FILE is seen just as a flag is.
    ///
    /// `[security] kill_scanner = true` arms the same detector `--kill-scanner`
    /// does (`batch.rs` ORs the two), and it is the likelier of the pair to be
    /// forgotten: it is set once and never retyped, so the operator has no flag
    /// in front of them to reconsider when the run mode changes. On the
    /// `--cores` reader — the one mode that still builds no detector — it is
    /// refused like a flag would be.
    #[test]
    fn detection_refusal_reads_the_config_file_too() -> Result<(), TestError> {
        let mut config = Config::default();
        config.security.kill_scanner = Some(true);
        let mut cli = base_cli();
        cli.limits_args.cores = 8;
        cli.capture_args.input = vec!["capture.pcap".to_string()];
        let msg = security_detection_unarmed_refusal(&cli, &config, &RunMode::CoresFile)
            .ok_or("a config-armed detector must be reported like a flag-armed one")?;
        assert!(msg.contains("--kill-scanner"), "{msg}");
        Ok(())
    }

    /// `--stir-shaken` is a detection flag like the others, and `--cores`
    /// drops it the same way: `batch::run` logs each Identity claim per
    /// message, and the parallel reader never reaches that code. Measured on
    /// 0.5.224: a one-INVITE capture with an `Identity:` header logged its
    /// attestation without `--cores` and printed nothing, exit 0, with
    /// `--cores 2`. It is refused by the same rule, through `plan`, exit 2.
    #[test]
    fn stir_shaken_is_refused_on_the_parallel_reader_like_the_other_detectors()
    -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.input = vec!["tests/fixtures/sip_call.pcap".to_string()];
        cli.mode_args.no_tui = true;
        cli.security_args.stir_shaken = true;
        cli.limits_args.cores = 2;
        let err = plan(&cli, &Config::default())
            .err()
            .ok_or("--stir-shaken under --cores reports nothing, so it must be refused")?;
        assert_eq!(err.exit_code, 2, "{err:?}");
        assert!(
            err.message.contains("--stir-shaken"),
            "the refusal must name the flag: {}",
            err.message
        );
        // Anti-vacuity: without --cores the same request plans.
        cli.limits_args.cores = 1;
        assert!(plan(&cli, &Config::default()).is_ok());
        Ok(())
    }

    /// The warning must stop being true before it stops being printed.
    ///
    /// It claims two modes build no detector. That claim is only checkable
    /// where the modes are written, so it is checked there: wire a detector
    /// into the TUI thread or the parallel reader and this fails, which is the
    /// moment the warning turns into a lie and has to go.
    /// `plan` REFUSES — it does not merely produce a message.
    ///
    /// Every other test here asserts the string. None of them asserted that the
    /// run stops, so the whole warn-to-refuse change could have been reverted
    /// with all of them still green. This one asserts the EFFECT: a non-zero
    /// exit and no plan, which is what an operator experiences.
    ///
    /// Exit 2 rather than 1 on purpose — it is the code the other
    /// misconfiguration refusals use (a non-loopback bind without auth), and an
    /// operator scripting sipnab can tell "you asked for something impossible"
    /// apart from "the capture failed".
    #[test]
    fn plan_refuses_a_run_whose_detection_flags_would_arm_nothing() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.input = vec!["tests/fixtures/sip_call.pcap".to_string()];
        cli.mode_args.no_tui = true;
        cli.security_args.fraud_detect = true;
        cli.limits_args.cores = 2;

        let err = plan(&cli, &Config::default())
            .err()
            .ok_or("a run that would detect nothing must not start")?;
        assert_eq!(
            err.exit_code, 2,
            "refusals of an impossible request exit 2, matching the other \
             misconfiguration refusals: {err:?}"
        );
        assert!(
            err.message.contains("--fraud-detect"),
            "the refusal must name the flag the operator typed: {}",
            err.message
        );

        // Anti-vacuity: the SAME cli without --cores plans successfully, so the
        // refusal is about the mode and not about the fixture or the flags.
        let mut ok = base_cli();
        ok.capture_args.input = vec!["tests/fixtures/sip_call.pcap".to_string()];
        ok.mode_args.no_tui = true;
        ok.security_args.fraud_detect = true;
        assert!(
            plan(&ok, &Config::default()).is_ok(),
            "headless detection must still plan — this refusal is scoped to the \
             modes that build no detector"
        );
        Ok(())
    }

    /// The refusal claims a mode builds no detector, and that claim is only
    /// checkable where the mode is written. The TUI thread graduated — it wires
    /// the detectors in now, which is why it left the refusal — so the parallel
    /// offline reader is the last mode this covers. Wire a detector into it and
    /// this fails, the moment the refusal turns into a lie and has to go.
    #[test]
    fn the_modes_this_refuses_still_build_no_detector() -> Result<(), TestError> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for rel in ["src/parallel.rs"] {
            let full =
                std::fs::read_to_string(root.join(rel)).map_err(|e| format!("read {rel}: {e}"))?;
            // Code only. A file is allowed to EXPLAIN that it builds no
            // detector, and a gate that reads prose reports whatever the prose
            // says — which is how the sibling band gate came to be silenced by
            // a comment about itself.
            let text: String = full
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            for detector in [
                "ScannerDetector",
                "FraudDetector",
                "RegFloodDetector",
                "DigestLeakDetector",
            ] {
                assert!(
                    !text.contains(detector),
                    "{rel} now builds a {detector}, so \
                     `security_detection_unarmed_refusal` is telling operators \
                     their detection is off while it runs. Delete that mode \
                     from the warning."
                );
            }
        }
        Ok(())
    }

    // ── truncating --snaplen feeding -O (CT3) ──────────────────────────

    /// The defect: a truncating `--snaplen` on a live capture writes a short
    /// pcap through `-O` with nothing in the file to mark it short. The warning
    /// must name the snaplen, the `-O` output it feeds, and that the analysis
    /// itself is intact — only the re-emitted file is truncated.
    #[test]
    fn snaplen_truncation_warning_fires_on_live_capture_writing_output() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".to_string());
        cli.capture_args.snaplen = Some(262);
        cli.capture_args.output = Some("out.pcap".to_string());
        let msg = snaplen_truncation_warning(&cli, &Config::default())
            .ok_or("a truncating snaplen feeding -O must be reported")?;
        assert!(msg.contains("262"), "names the snaplen: {msg}");
        assert!(msg.contains("-O"), "names the output it feeds: {msg}");
        assert!(
            msg.contains("analysis is unaffected"),
            "says the analysis is intact, only the file is short: {msg}"
        );
        Ok(())
    }

    /// A small snaplen with no `-O` truncates only the in-memory capture, which
    /// is the point of setting it — nothing is written, so there is nothing to
    /// warn about. A warning here would fire on every deliberate signaling
    /// capture and train operators to ignore it.
    #[test]
    fn snaplen_truncation_warning_silent_without_output() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".to_string());
        cli.capture_args.snaplen = Some(262);
        assert!(snaplen_truncation_warning(&cli, &Config::default()).is_none());
        Ok(())
    }

    /// The full-frame default keeps whole packets, so `-O` writes a complete
    /// pcap: neither the unset default nor an explicit 65535 truncates.
    #[test]
    fn snaplen_truncation_warning_silent_at_the_full_frame_default() -> Result<(), TestError> {
        let mut unset = base_cli();
        unset.capture_args.device = Some("eth0".to_string());
        unset.capture_args.output = Some("out.pcap".to_string());
        assert!(
            snaplen_truncation_warning(&unset, &Config::default()).is_none(),
            "the unset default is 65535 — whole frames"
        );
        unset.capture_args.snaplen = Some(65535);
        assert!(
            snaplen_truncation_warning(&unset, &Config::default()).is_none(),
            "an explicit 65535 truncates nothing"
        );
        Ok(())
    }

    /// A saved-file read (`-I`) copies whole records; `--snaplen` never shortens
    /// it, so re-emitting through `-O` loses nothing and the warning stays
    /// silent even with a small snaplen present.
    #[test]
    fn snaplen_truncation_warning_silent_on_file_input() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.input = vec!["capture.pcap".to_string()];
        cli.capture_args.snaplen = Some(262);
        cli.capture_args.output = Some("out.pcap".to_string());
        assert!(snaplen_truncation_warning(&cli, &Config::default()).is_none());
        Ok(())
    }

    /// The snaplen resolves from the config file too, so a small
    /// `[capture] snaplen` with `-O` on a live source is caught even when the
    /// CLI flag is absent — the truncation is the same whichever set it.
    #[test]
    fn snaplen_truncation_warning_catches_a_config_file_snaplen() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".to_string());
        cli.capture_args.output = Some("out.pcap".to_string());
        let mut config = Config::default();
        config.capture.snaplen = Some(320);
        let msg = snaplen_truncation_warning(&cli, &config)
            .ok_or("a config-file snaplen truncates just as a CLI one does")?;
        assert!(msg.contains("320"), "names the resolved snaplen: {msg}");
        Ok(())
    }

    // ── truncating --snaplen feeding --retain-audio (CT3) ───────────────

    /// The defect: a truncating `--snaplen` on a live capture with
    /// `--retain-audio` armed retains truncated RTP payload with nothing
    /// marking it short. Unlike the `-O` warning, this one must say the
    /// analysis itself (the exported audio) is affected, not intact.
    #[test]
    fn snaplen_audio_retention_warning_fires_on_live_capture_with_retain_audio()
    -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".to_string());
        cli.capture_args.snaplen = Some(262);
        cli.mcp_args.mcp = true;
        cli.mcp_args.retain_audio = true;
        let msg = snaplen_audio_retention_warning(&cli, &Config::default())
            .ok_or("a truncating snaplen feeding retained audio must be reported")?;
        assert!(msg.contains("262"), "names the snaplen: {msg}");
        assert!(
            msg.contains("export_audio"),
            "names the tool the truncation reaches: {msg}"
        );
        assert!(
            msg.contains("retain-audio"),
            "names the flag that arms retention: {msg}"
        );
        Ok(())
    }

    /// A small snaplen with no `--retain-audio` never buffers RTP payload, so
    /// there is nothing retained to corrupt — silent, matching the `-O`
    /// warning's silence when nothing is written.
    #[test]
    fn snaplen_audio_retention_warning_silent_without_retain_audio() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".to_string());
        cli.capture_args.snaplen = Some(262);
        assert!(snaplen_audio_retention_warning(&cli, &Config::default()).is_none());
        Ok(())
    }

    /// The full-frame default keeps whole packets, so retained RTP payload is
    /// always complete: neither the unset default nor an explicit 65535
    /// truncates.
    #[test]
    fn snaplen_audio_retention_warning_silent_at_the_full_frame_default() -> Result<(), TestError> {
        let mut unset = base_cli();
        unset.capture_args.device = Some("eth0".to_string());
        unset.mcp_args.mcp = true;
        unset.mcp_args.retain_audio = true;
        assert!(
            snaplen_audio_retention_warning(&unset, &Config::default()).is_none(),
            "the unset default is 65535 — whole frames"
        );
        unset.capture_args.snaplen = Some(65535);
        assert!(
            snaplen_audio_retention_warning(&unset, &Config::default()).is_none(),
            "an explicit 65535 truncates nothing"
        );
        Ok(())
    }

    /// A saved-file read (`-I`) copies whole records; `--snaplen` never
    /// shortens it, so retained RTP payload is complete even with a small
    /// snaplen present.
    #[test]
    fn snaplen_audio_retention_warning_silent_on_file_input() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.input = vec!["capture.pcap".to_string()];
        cli.capture_args.snaplen = Some(262);
        cli.mcp_args.mcp = true;
        cli.mcp_args.retain_audio = true;
        assert!(snaplen_audio_retention_warning(&cli, &Config::default()).is_none());
        Ok(())
    }

    /// The snaplen resolves from the config file too, so a small
    /// `[capture] snaplen` with `--retain-audio` on a live source is caught
    /// even when the CLI flag is absent — the truncation is the same
    /// whichever set it.
    #[test]
    fn snaplen_audio_retention_warning_catches_a_config_file_snaplen() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".to_string());
        cli.mcp_args.mcp = true;
        cli.mcp_args.retain_audio = true;
        let mut config = Config::default();
        config.capture.snaplen = Some(320);
        let msg = snaplen_audio_retention_warning(&cli, &config)
            .ok_or("a config-file snaplen truncates just as a CLI one does")?;
        assert!(msg.contains("320"), "names the resolved snaplen: {msg}");
        Ok(())
    }

    /// An unreadable `--bpf-file` yields an `Err` (exit code 2), not an exit.
    #[test]
    fn build_capture_config_unreadable_bpf_file_returns_err() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.bpf_file = Some(
            std::env::temp_dir()
                .join("sipnab_no_such_bpf_file_xyzzy.txt")
                .to_string_lossy()
                .into_owned(),
        );
        let err = build_capture_config(&cli, &Config::default())
            .err()
            .ok_or("an unreadable --bpf-file must return Err, not exit")?;
        assert_eq!(err.exit_code, 2);
        assert!(
            err.message.contains("Failed to read BPF filter file"),
            "got: {}",
            err.message
        );
        Ok(())
    }

    // ── Encapsulation-aware auto BPF filter ────────────────────────────
    //
    // Every count below was first measured with tcpdump 4.99.4 / libpcap
    // 1.10.4 against the same bytes these tests build, and the assertions
    // pin those measurements. `> 0` would pass against a filter that
    // matched the whole link.

    /// `DLT_NULL` — BSD loopback.
    const DLT_NULL: u32 = 0;
    /// `DLT_EN10MB` — Ethernet.
    const DLT_EN10MB: u32 = 1;
    /// `DLT_RAW` — bare IP, as written into a pcap file (tun devices).
    const DLT_RAW: u32 = 101;
    /// `DLT_LOOP` — OpenBSD loopback; `DLT_NULL` with a big-endian AF word.
    const DLT_LOOP: u32 = 108;
    /// `DLT_LINUX_SLL` — the Linux cooked header the `any` device used to use.
    const DLT_LINUX_SLL: u32 = 113;
    /// `DLT_LINUX_SLL2` — the cooked header the `any` device uses today.
    const DLT_LINUX_SLL2: u32 = 276;

    /// A SIP body small enough to keep every fixture frame in one datagram.
    const SIP_BODY: &[u8] = b"OPTIONS sip:probe@example.com SIP/2.0\r\n\r\n";

    /// Write `frames` as a little-endian classic pcap file with `linktype`.
    ///
    /// Hand-rolled rather than pulled from a crate so the fixtures are exactly
    /// the bytes the assertions describe — the whole point here is that the
    /// kernel filter sees a known frame layout.
    fn write_pcap(
        path: &std::path::Path,
        linktype: u32,
        frames: &[Vec<u8>],
    ) -> Result<(), TestError> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&linktype.to_le_bytes());
        for (i, f) in frames.iter().enumerate() {
            out.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(f.len() as u32).to_le_bytes());
            out.extend_from_slice(&(f.len() as u32).to_le_bytes());
            out.extend_from_slice(f);
        }
        std::fs::write(path, out).map_err(|e| format!("write fixture pcap: {e:?}"))?;
        Ok(())
    }

    /// IPv4 (IHL 5, DF, no options) + UDP carrying `payload`.
    ///
    /// The flags/fragment word is `0x4000` on purpose: Don't-Fragment set with
    /// a zero offset, so it exercises the filter's `& 0x1fff = 0` mask instead
    /// of passing it trivially.
    fn ipv4_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut v: Vec<u8> = vec![0x45, 0x00];
        v.extend_from_slice(&(total as u16).to_be_bytes());
        v.extend_from_slice(&[0x00, 0x2a, 0x40, 0x00, 64, 17, 0x00, 0x00]);
        v.extend_from_slice(&[192, 0, 2, 1]);
        v.extend_from_slice(&[198, 51, 100, 1]);
        v.extend_from_slice(&sport.to_be_bytes());
        v.extend_from_slice(&dport.to_be_bytes());
        v.extend_from_slice(&(udp_len as u16).to_be_bytes());
        v.extend_from_slice(&[0x00, 0x00]);
        v.extend_from_slice(payload);
        v
    }

    /// IPv6 (no extension headers) + UDP carrying `payload`.
    fn ipv6_udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut v: Vec<u8> = vec![0x60, 0x00, 0x00, 0x00];
        v.extend_from_slice(&(udp_len as u16).to_be_bytes());
        v.extend_from_slice(&[17, 64]);
        v.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v.extend_from_slice(&sport.to_be_bytes());
        v.extend_from_slice(&dport.to_be_bytes());
        v.extend_from_slice(&(udp_len as u16).to_be_bytes());
        v.extend_from_slice(&[0x00, 0x00]);
        v.extend_from_slice(payload);
        v
    }

    /// A 14-byte Ethernet header (RFC 7042 documentation MACs) with `ethertype`.
    fn eth(ethertype: u16) -> Vec<u8> {
        let mut v: Vec<u8> = vec![
            0x00, 0x00, 0x5e, 0x00, 0x53, 0x01, 0x00, 0x00, 0x5e, 0x00, 0x53, 0x02,
        ];
        v.extend_from_slice(&ethertype.to_be_bytes());
        v
    }

    /// A 16-byte `DLT_LINUX_SLL` header carrying `ethertype`.
    ///
    /// Field order is `struct sll_header` from libpcap's `pcap/sll.h`: packet
    /// type, hardware type, address length, an 8-byte address field, and the
    /// protocol LAST, at offset 14. The prose above that struct lists the
    /// fields in a different order and is wrong; the struct is what libpcap
    /// writes and what `pcap_compile` indexes.
    fn sll(ethertype: u16) -> Vec<u8> {
        let mut v: Vec<u8> = vec![0x00, 0x00, 0x00, 0x01, 0x00, 0x06];
        v.extend_from_slice(&[0x00, 0x00, 0x5e, 0x00, 0x53, 0x01, 0x00, 0x00]);
        v.extend_from_slice(&ethertype.to_be_bytes());
        v
    }

    /// A 20-byte `DLT_LINUX_SLL2` header carrying `ethertype`.
    ///
    /// `struct sll2_header` puts the protocol FIRST, at offset 0, then a
    /// must-be-zero halfword, a 4-byte interface index, hardware type, packet
    /// type, address length and an 8-byte address.
    fn sll2(ethertype: u16) -> Vec<u8> {
        let mut v: Vec<u8> = Vec::with_capacity(20);
        v.extend_from_slice(&ethertype.to_be_bytes());
        v.extend_from_slice(&[0x00, 0x00]);
        v.extend_from_slice(&[0x00, 0x00, 0x00, 0x02]);
        v.extend_from_slice(&[0x00, 0x01, 0x00, 0x06]);
        v.extend_from_slice(&[0x00, 0x00, 0x5e, 0x00, 0x53, 0x01, 0x00, 0x00]);
        v
    }

    /// Builds a link-layer header announcing the protocol it is given.
    type LinkHeader = fn(u16) -> Vec<u8>;

    /// The link-layer headers a live capture can put in front of SIP, each
    /// paired with the pcap link type that names it.
    ///
    /// Ethernet, Linux cooked v1 and Linux cooked v2 are the three that carry
    /// a protocol field, so they are the three the encapsulated arms have to
    /// cover. `sipnab` opens cooked when no `-d` names an interface on Linux,
    /// which makes the second and third entries the DEFAULT invocation.
    const LINK_HEADERS: &[(&str, u32, LinkHeader)] = &[
        ("Ethernet", DLT_EN10MB, eth as LinkHeader),
        ("Linux cooked v1", DLT_LINUX_SLL, sll as LinkHeader),
        ("Linux cooked v2", DLT_LINUX_SLL2, sll2 as LinkHeader),
    ];

    /// A 4-byte 802.1Q/802.1ad tag body: TCI followed by the next EtherType.
    fn tag(vid: u16, next: u16) -> Vec<u8> {
        let mut v = Vec::with_capacity(4);
        v.extend_from_slice(&vid.to_be_bytes());
        v.extend_from_slice(&next.to_be_bytes());
        v
    }

    /// A 4-byte MPLS label stack entry (`label`, TTL 64, bottom-of-stack `s`).
    fn mpls(label: u32, s: bool) -> Vec<u8> {
        let word = (label << 12) | (u32::from(s) << 8) | 64;
        word.to_be_bytes().to_vec()
    }

    /// An 8-byte PPPoE Session header + PPP protocol field for `inner`
    /// (`0x0021` IPv4, `0x0057` IPv6).
    fn pppoe(inner_len: usize, ppp_proto: u16) -> Vec<u8> {
        let mut v: Vec<u8> = vec![0x11, 0x00, 0x00, 0x01];
        v.extend_from_slice(&((inner_len + 2) as u16).to_be_bytes());
        v.extend_from_slice(&ppp_proto.to_be_bytes());
        v
    }

    /// Every encapsulation the default filter claims, each wrapping the same
    /// IPv4/UDP SIP datagram, behind the link-layer header `link` builds:
    /// `(label, frame)`.
    ///
    /// The link header is a parameter because the encapsulated arms are the
    /// part that used to be Ethernet-shaped: the identical set of frames has
    /// to match behind a cooked header too.
    fn encapsulated_sip_frames_on(link: LinkHeader) -> Vec<(&'static str, Vec<u8>)> {
        let ip = ipv4_udp(5060, 5060, SIP_BODY);
        let ip6 = ipv6_udp(5061, 5061, SIP_BODY);
        let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();

        let mut f = link(0x0800);
        f.extend_from_slice(&ip);
        out.push(("untagged", f));

        let mut f = link(0x8100);
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(&ip);
        out.push(("802.1Q", f));

        let mut f = link(0x88a8);
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(&ip);
        out.push(("802.1ad single tag", f));

        let mut f = link(0x9100);
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(&ip);
        out.push(("0x9100 single tag", f));

        let mut f = link(0x88a8);
        f.extend_from_slice(&tag(10, 0x8100));
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(&ip);
        out.push(("QinQ", f));

        let mut f = link(0x8100);
        f.extend_from_slice(&tag(10, 0x8100));
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(&ip);
        out.push(("QinQ, 0x8100 outer", f));

        let mut f = link(0x8864);
        f.extend_from_slice(&pppoe(ip.len(), 0x0021));
        f.extend_from_slice(&ip);
        out.push(("PPPoE Session", f));

        let mut f = link(0x8100);
        f.extend_from_slice(&tag(100, 0x8864));
        f.extend_from_slice(&pppoe(ip.len(), 0x0021));
        f.extend_from_slice(&ip);
        out.push(("802.1Q over PPPoE", f));

        let mut f = link(0x8847);
        f.extend_from_slice(&mpls(16, true));
        f.extend_from_slice(&ip);
        out.push(("MPLS, 1 label", f));

        let mut f = link(0x8848);
        f.extend_from_slice(&mpls(16, false));
        f.extend_from_slice(&mpls(17, true));
        f.extend_from_slice(&ip);
        out.push(("MPLS, 2 labels", f));

        let mut f = link(0x8100);
        f.extend_from_slice(&tag(100, 0x86dd));
        f.extend_from_slice(&ip6);
        out.push(("802.1Q over IPv6", f));

        out
    }

    /// [`encapsulated_sip_frames_on`] behind an Ethernet header.
    fn encapsulated_sip_frames() -> Vec<(&'static str, Vec<u8>)> {
        encapsulated_sip_frames_on(eth)
    }

    /// Non-SIP traffic in the same encapsulations: RTP on ports 10000/10002,
    /// behind the link-layer header `link` builds.
    /// None of it may reach the ring — this is the "not a firehose" gate.
    fn encapsulated_non_sip_frames_on(link: LinkHeader) -> Vec<(&'static str, Vec<u8>)> {
        let rtp = ipv4_udp(
            10000,
            10002,
            &[0x80, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0],
        );
        let mut out: Vec<(&'static str, Vec<u8>)> = Vec::new();

        let mut f = link(0x0800);
        f.extend_from_slice(&rtp);
        out.push(("untagged RTP", f));

        let mut f = link(0x8100);
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(&rtp);
        out.push(("802.1Q RTP", f));

        let mut f = link(0x88a8);
        f.extend_from_slice(&tag(10, 0x8100));
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(&rtp);
        out.push(("QinQ RTP", f));

        let mut f = link(0x8864);
        f.extend_from_slice(&pppoe(rtp.len(), 0x0021));
        f.extend_from_slice(&rtp);
        out.push(("PPPoE RTP", f));

        let mut f = link(0x8847);
        f.extend_from_slice(&mpls(16, true));
        f.extend_from_slice(&rtp);
        out.push(("MPLS RTP", f));

        out
    }

    /// [`encapsulated_non_sip_frames_on`] behind an Ethernet header.
    fn encapsulated_non_sip_frames() -> Vec<(&'static str, Vec<u8>)> {
        encapsulated_non_sip_frames_on(eth)
    }

    /// Frames of every UDP-tunnel flavor the opt-in flag covers, each an
    /// outer IPv4/UDP datagram on the tunnel port.
    fn udp_tunnel_frames() -> Vec<(&'static str, Vec<u8>)> {
        [("GTP-U", 2152u16), ("VXLAN", 4789), ("GENEVE", 6081)]
            .into_iter()
            .map(|(name, port)| {
                let mut f = eth(0x0800);
                f.extend_from_slice(&ipv4_udp(40000, port, SIP_BODY));
                (name, f)
            })
            .collect()
    }

    /// How many frames of `path` the compiled `filter` accepts.
    ///
    /// Goes through libpcap itself, not a re-implementation: this is the same
    /// `pcap_compile`/`pcap_setfilter` pair the capture thread hands the
    /// kernel, so a filter that passes here is one the kernel will run.
    fn count_matching(path: &std::path::Path, filter: &str) -> Result<usize, TestError> {
        let mut cap = pcap::Capture::from_file(path).map_err(|e| format!("open fixture: {e:?}"))?;
        cap.filter(filter, true)
            .map_err(|e| format!("filter must compile: {e:?}"))?;
        let mut n = 0usize;
        loop {
            match cap.next_packet() {
                Ok(_) => n += 1,
                Err(pcap::Error::NoMorePackets) => return Ok(n),
                Err(e) => return Err(format!("reading {}: {e}", path.display()).into()),
            }
        }
    }

    /// Write `frames` to a one-off fixture under `dir` and count the matches.
    fn count_frames(
        dir: &std::path::Path,
        name: &str,
        linktype: u32,
        frames: &[Vec<u8>],
        filter: &str,
    ) -> Result<usize, TestError> {
        let path = dir.join(format!("{name}.pcap"));
        write_pcap(&path, linktype, frames)?;
        count_matching(&path, filter)
    }

    /// The checked-in PPPoE capture that proved the defect: 32 frames, every
    /// one of them PPPoE-encapsulated SIP.
    fn pppoe_fixture() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/pcap-samples/DTMFsipinfo.pcap")
    }

    /// A plain-Ethernet SIP capture: 23 frames, all on 5060.
    fn plain_fixture() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/pcap-samples/sip-problem-call.pcap")
    }

    /// The regression itself, stated as a number.
    ///
    /// `portrange 5060-5061` — what sipnab generated for every live capture —
    /// matches 0 of the 32 PPPoE-encapsulated SIP frames in `DTMFsipinfo.pcap`,
    /// and the filter this change generates matches all 32. The drop happened
    /// in the kernel, so no userspace counter could ever have shown it.
    #[test]
    fn auto_filter_sees_pppoe_encapsulated_sip_that_portrange_alone_drops() -> Result<(), TestError>
    {
        let fixture = pppoe_fixture();
        assert_eq!(
            count_matching(&fixture, "portrange 5060-5061")?,
            0,
            "the old auto-filter is supposed to be blind here; if this is \
             non-zero the fixture changed and the rest of this test proves \
             nothing"
        );
        assert_eq!(
            count_matching(&fixture, &auto_bpf_filter(5060, 5061, &[]))?,
            32,
            "the auto-filter must see every PPPoE-encapsulated SIP frame"
        );
        Ok(())
    }

    /// Adding encapsulation coverage must not cost the untagged case.
    #[test]
    fn auto_filter_still_matches_plain_ethernet_exactly() -> Result<(), TestError> {
        let fixture = plain_fixture();
        assert_eq!(count_matching(&fixture, "portrange 5060-5061")?, 23);
        assert_eq!(
            count_matching(&fixture, &auto_bpf_filter(5060, 5061, &[]))?,
            23,
            "a union that loses the untagged case is the naive `vlan and ...` \
             bug in the other direction"
        );
        Ok(())
    }

    /// Every encapsulation the filter claims, one frame each, all matched.
    #[test]
    fn auto_filter_matches_every_claimed_encapsulation() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);
        for (label, frame) in encapsulated_sip_frames() {
            assert_eq!(
                count_frames(dir.path(), "one", DLT_EN10MB, &[frame], &filter)?,
                1,
                "{label}: SIP in this encapsulation is invisible to the kernel"
            );
        }
        Ok(())
    }

    /// And the whole set at once, so a filter that matched only the last
    /// disjunct built cannot pass.
    #[test]
    fn auto_filter_matches_the_whole_encapsulation_set_in_one_capture() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let frames: Vec<Vec<u8>> = encapsulated_sip_frames()
            .into_iter()
            .map(|(_, f)| f)
            .collect();
        assert_eq!(frames.len(), 11, "fixture set changed; update the count");
        assert_eq!(
            count_frames(
                dir.path(),
                "all",
                DLT_EN10MB,
                &frames,
                &auto_bpf_filter(5060, 5061, &[])
            )?,
            11
        );
        Ok(())
    }

    /// Not a firehose: encapsulated NON-SIP traffic stays out of the ring.
    ///
    /// The failure this guards is the tempting fix — `portrange ... or vlan or
    /// mpls or pppoes` — which on a trunk port delivers the entire link.
    #[test]
    fn auto_filter_matches_no_encapsulated_non_sip_traffic() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);
        for (label, frame) in encapsulated_non_sip_frames() {
            assert_eq!(
                count_frames(dir.path(), "neg", DLT_EN10MB, &[frame], &filter)?,
                0,
                "{label}: the filter is delivering traffic that is not SIP"
            );
        }
        Ok(())
    }

    /// The IPv6 arm is load-bearing, not decoration: SIP over IPv6 inside a
    /// VLAN is matched, and the IPv4-only offsets would miss it.
    #[test]
    fn auto_filter_matches_encapsulated_ipv6_sip() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let mut frame = eth(0x8100);
        frame.extend_from_slice(&tag(100, 0x86dd));
        frame.extend_from_slice(&ipv6_udp(5060, 5060, SIP_BODY));
        assert_eq!(
            count_frames(
                dir.path(),
                "v6",
                DLT_EN10MB,
                &[frame],
                &auto_bpf_filter(5060, 5061, &[])
            )?,
            1
        );
        Ok(())
    }

    /// Both port fields are checked, not just one.
    ///
    /// A UA sending from an ephemeral port to a proxy on 5060 is the ordinary
    /// case, and the reply comes back the other way round. Checking only the
    /// source (or only the destination) loses half of every call, which on a
    /// dialog view looks like one-way signaling rather than a filter bug.
    #[test]
    fn encapsulated_arms_check_both_the_source_and_the_destination_port() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);
        for (sport, dport, expected, what) in [
            (40000u16, 5060u16, 1usize, "request to the proxy"),
            (5060, 40000, 1, "reply from the proxy"),
            (5061, 40000, 1, "top of the range, source side"),
            (40000, 5061, 1, "top of the range, destination side"),
            (40000, 40001, 0, "neither side is signaling"),
            (5059, 40000, 0, "just below the range"),
            (40000, 5062, 0, "just above the range"),
        ] {
            let mut frame = eth(0x8100);
            frame.extend_from_slice(&tag(100, 0x0800));
            frame.extend_from_slice(&ipv4_udp(sport, dport, SIP_BODY));
            assert_eq!(
                count_frames(dir.path(), "pair", DLT_EN10MB, &[frame], &filter)?,
                expected,
                "{sport} -> {dport} inside a VLAN ({what})"
            );
        }
        Ok(())
    }

    /// An IPv4 header with `proto`, fragment word `frag`, and a payload whose
    /// first four bytes are the port pair 5060/5060.
    ///
    /// The point is that the port bytes are ALWAYS in signaling range, so the
    /// only thing that can decide the match is the field under test.
    fn ipv4_with(proto: u8, frag: u16) -> Vec<u8> {
        let payload: [u8; 12] = [
            0x13, 0xc4, 0x13, 0xc4, 0x00, 0x14, 0x00, 0x00, 0x41, 0x42, 0x43, 0x44,
        ];
        let total = 20 + payload.len();
        let mut v: Vec<u8> = vec![0x45, 0x00];
        v.extend_from_slice(&(total as u16).to_be_bytes());
        v.extend_from_slice(&[0x00, 0x2a]);
        v.extend_from_slice(&frag.to_be_bytes());
        v.extend_from_slice(&[64, proto, 0x00, 0x00]);
        v.extend_from_slice(&[192, 0, 2, 1]);
        v.extend_from_slice(&[198, 51, 100, 1]);
        v.extend_from_slice(&payload);
        v
    }

    /// The same IPv4 bytes wrapped in one VLAN tag.
    fn vlan_wrap(ip: &[u8]) -> Vec<u8> {
        let mut f = eth(0x8100);
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(ip);
        f
    }

    /// The encapsulated arms check the IP protocol, and it matters: without
    /// it any protocol whose 21st and 23rd payload bytes happen to read as a
    /// signaling port would be delivered.
    ///
    /// The frames differ in exactly one byte — the protocol field. SCTP
    /// (132) puts its ports where UDP and TCP do, and sipnab reads SIP in it
    /// (SCTP-REASSEMBLED-NOT-READ: tagged SCTP was dropped in the kernel).
    #[test]
    fn encapsulated_arms_match_udp_tcp_and_sctp_and_nothing_else() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);
        for (proto, expected) in [(17u8, 1usize), (6, 1), (132, 1), (47, 0), (50, 0), (1, 0)] {
            assert_eq!(
                count_frames(
                    dir.path(),
                    "proto",
                    DLT_EN10MB,
                    &[vlan_wrap(&ipv4_with(proto, 0x4000))],
                    &filter
                )?,
                expected,
                "IP protocol {proto} inside a VLAN"
            );
        }
        Ok(())
    }

    /// A trailing fragment carries no ports, so the bytes at the port offsets
    /// are payload — the port test must not read them as ports.
    ///
    /// Until issue #926 this test expected trailing fragments to be dropped,
    /// which was the defect: the kernel discarded every later fragment of a
    /// tagged SIP message and reassembly never completed it. They now pass
    /// on the fragment test, which reads no port, so the port test still
    /// never fires on payload: a trailing fragment of a protocol reassembly
    /// does not read stays out even when its payload spells port 5060.
    ///
    /// These frames differ from the matching one only in the fragment word.
    #[test]
    fn encapsulated_arms_skip_trailing_fragments() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);
        for (proto, frag, expected, what) in [
            (17u8, 0x0000u16, 1usize, "no flags, offset 0"),
            (17, 0x4000, 1, "DF, offset 0"),
            (
                17,
                0x2000,
                1,
                "MF, offset 0 — the FIRST fragment does carry ports",
            ),
            (17, 0x0001, 1, "offset 1, taken by the fragment test"),
            (17, 0x20b9, 1, "MF, offset 185, taken by the fragment test"),
            (
                47,
                0x0001,
                0,
                "a GRE trailing fragment whose payload spells 5060",
            ),
            (
                47,
                0x20b9,
                0,
                "a GRE middle fragment whose payload spells 5060",
            ),
        ] {
            assert_eq!(
                count_frames(
                    dir.path(),
                    "frag",
                    DLT_EN10MB,
                    &[vlan_wrap(&ipv4_with(proto, frag))],
                    &filter
                )?,
                expected,
                "protocol {proto}, fragment word {frag:#06x} ({what})"
            );
        }
        Ok(())
    }

    /// A KNOWN GAP, pinned so it cannot change silently: on the encapsulated
    /// arms, IPv4 headers carrying options are not matched.
    ///
    /// BPF byte-slice indices must be constants, so the arm cannot multiply
    /// the IHL nibble into the port offset the way libpcap's own `portrange`
    /// does. The untagged arm IS a real `portrange`, so the gap exists only
    /// for encapsulated traffic — which the second half of this test proves,
    /// so the limitation is never mistaken for a whole-filter one.
    #[test]
    fn encapsulated_arms_do_not_match_ipv4_options_but_the_untagged_arm_does()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);

        // IHL 6: 20 bytes of header + one 4-byte option (RFC 791 NOP padding).
        let mut ip: Vec<u8> = vec![0x46, 0x00, 0x00, 0x28];
        ip.extend_from_slice(&[0x00, 0x2a, 0x40, 0x00, 64, 17, 0x00, 0x00]);
        ip.extend_from_slice(&[192, 0, 2, 1]);
        ip.extend_from_slice(&[198, 51, 100, 1]);
        ip.extend_from_slice(&[0x01, 0x01, 0x01, 0x00]);
        ip.extend_from_slice(&[0x13, 0xc4, 0x13, 0xc4, 0x00, 0x0c, 0x00, 0x00]);

        assert_eq!(
            count_frames(
                dir.path(),
                "opt-vlan",
                DLT_EN10MB,
                &[vlan_wrap(&ip)],
                &filter
            )?,
            0,
            "known gap: IPv4 options inside an encapsulation are not reached"
        );

        let mut untagged = eth(0x0800);
        untagged.extend_from_slice(&ip);
        assert_eq!(
            count_frames(dir.path(), "opt-plain", DLT_EN10MB, &[untagged], &filter)?,
            1,
            "untagged IPv4-with-options must still match — the gap is the \
             encapsulated arms only, and if this ever returns 0 the base \
             `portrange` arm has been broken"
        );
        Ok(())
    }

    /// The filter must COMPILE on every link type a live capture can open.
    ///
    /// This is the gate that rules out libpcap's `vlan` / `mpls` / `pppoes`
    /// qualifiers, which are what a first reading of pcap-filter(7) suggests.
    /// They are `pcap_compile` ERRORS on `DLT_LINUX_SLL` (the Linux `any`
    /// pseudo-device — sipnab's default when `-d` is omitted), on `DLT_RAW`
    /// (tun) and on `DLT_NULL` (BSD loopback): "no VLAN support for Linux
    /// cooked v1". A filter that fails to compile does not merely miss
    /// traffic, it stops the capture from starting at all.
    #[test]
    fn auto_filter_compiles_on_every_link_type_a_live_capture_can_open() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[2152]);
        let ip = ipv4_udp(5060, 5060, SIP_BODY);

        for (label, linktype, frame) in [
            ("Ethernet", DLT_EN10MB, {
                let mut f = eth(0x0800);
                f.extend_from_slice(&ip);
                f
            }),
            ("Linux cooked v1", DLT_LINUX_SLL, {
                let mut f = sll(0x0800);
                f.extend_from_slice(&ip);
                f
            }),
            ("Linux cooked v2", DLT_LINUX_SLL2, {
                let mut f = sll2(0x0800);
                f.extend_from_slice(&ip);
                f
            }),
            ("Raw IP", DLT_RAW, ip.clone()),
            ("BSD loopback", DLT_NULL, {
                let mut f: Vec<u8> = vec![0x02, 0x00, 0x00, 0x00];
                f.extend_from_slice(&ip);
                f
            }),
            ("OpenBSD loopback", DLT_LOOP, {
                let mut f: Vec<u8> = vec![0x00, 0x00, 0x00, 0x02];
                f.extend_from_slice(&ip);
                f
            }),
        ] {
            // Compiles (count_matching panics if it does not) AND still
            // delivers the plain SIP frame on that link type.
            assert_eq!(
                count_frames(dir.path(), "dlt", linktype, &[frame], &filter)?,
                1,
                "{label}: the auto-filter must compile and still pass untagged \
                 SIP on this link type"
            );
        }
        Ok(())
    }

    // ── Cooked (Linux `any`) captures ──────────────────────────────────

    /// The whole encapsulation set behind a COOKED link header, which is what
    /// `sipnab` opens when no `-d` names an interface.
    ///
    /// This is the residual gap the absolute-offset arms left behind. They
    /// were written against the Ethernet header, so `ether[12:2]` read the
    /// EtherType on Ethernet and two bytes of the padded link-layer address on
    /// `DLT_LINUX_SLL` — a field that is never a tag EtherType. The arms
    /// compiled, ran, and matched nothing: measured 1 of these 11 frames on
    /// cooked v1 and 1 of 11 on cooked v2 (the untagged one, via the base
    /// `portrange`) against 11 of 11 on Ethernet.
    ///
    /// The link types are the real ones, not a stand-in: `DLT_LINUX_SLL` is
    /// the Linux `any` device before libpcap 1.10 and `DLT_LINUX_SLL2` after
    /// it, so between them they are the default invocation on every Linux
    /// host sipnab runs on.
    #[test]
    fn auto_filter_sees_encapsulated_sip_behind_a_cooked_link_header() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);
        for (label, linktype, link) in LINK_HEADERS {
            let frames = encapsulated_sip_frames_on(*link);
            assert_eq!(frames.len(), 11, "fixture set changed; update the count");
            for (what, frame) in &frames {
                assert_eq!(
                    count_frames(
                        dir.path(),
                        "cooked-one",
                        *linktype,
                        std::slice::from_ref(frame),
                        &filter
                    )?,
                    1,
                    "{label}: SIP in {what} is invisible to the kernel"
                );
            }
            let all: Vec<Vec<u8>> = frames.into_iter().map(|(_, f)| f).collect();
            assert_eq!(
                count_frames(dir.path(), "cooked-all", *linktype, &all, &filter)?,
                11,
                "{label}: the whole encapsulation set in one capture"
            );
        }
        Ok(())
    }

    /// And the cooked arms are not a firehose either: the same RTP set that
    /// must stay out on Ethernet must stay out behind a cooked header.
    ///
    /// Worth its own test because the cooked arms probe the inner IP header at
    /// offsets that belong to a DIFFERENT link header, so a widened arm would
    /// show up here first.
    #[test]
    fn auto_filter_matches_no_encapsulated_non_sip_traffic_on_any_link_header()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);
        for (label, linktype, link) in LINK_HEADERS {
            for (what, frame) in encapsulated_non_sip_frames_on(*link) {
                assert_eq!(
                    count_frames(dir.path(), "cooked-neg", *linktype, &[frame], &filter)?,
                    0,
                    "{label}: {what} is being delivered and it is not SIP"
                );
            }
        }
        Ok(())
    }

    /// The outer test is the LINK-AWARE `ether proto`, not the Ethernet-only
    /// `ether[12:2]`, and that is the whole fix.
    ///
    /// `ether proto N` is not a byte comparison at a fixed offset: libpcap
    /// resolves it per link type at compile time — `ether[12:2]` on Ethernet,
    /// `ether[14:2]` on cooked v1, `ether[0:2]` on cooked v2, and a constant
    /// FALSE on raw-IP and loopback, which have no protocol field at all.
    /// Measured with `tcpdump -d` on each. It carries no state, so it does not
    /// bring back the `vlan` / `mpls` / `pppoes` defect the byte offsets were
    /// chosen to avoid.
    #[test]
    fn auto_filter_selects_encapsulation_with_the_link_aware_ether_proto() -> Result<(), TestError>
    {
        let f = auto_bpf_filter(5060, 5061, &[]);
        for ethertype in ["0x8100", "0x88a8", "0x9100", "0x8864", "0x8847", "0x8848"] {
            assert_eq!(
                f.matches(&format!("ether proto {ethertype}")).count(),
                1,
                "{ethertype} must be selected once, through `ether proto`: {f}"
            );
        }
        assert_eq!(
            f.matches("ether[12:2]").count(),
            0,
            "`ether[12:2]` is the EtherType on Ethernet ONLY; on a cooked \
             capture it reads the link-layer address and the arm sits inert: {f}"
        );
        Ok(())
    }

    /// The inner IP header is probed at every (link-header length, encapsulation
    /// depth) pair, because one filter string has to serve all three link types.
    ///
    /// Link-header lengths 14 (Ethernet), 16 (cooked v1) and 20 (cooked v2);
    /// depths 4 (one VLAN tag or one MPLS label), 8 (QinQ, PPPoE Session, two
    /// MPLS labels) and 12 (one VLAN tag over PPPoE). Nine pairs, seven
    /// distinct offsets — 24 and 28 each arise twice.
    #[test]
    fn auto_filter_probes_every_link_header_length_and_encapsulation_depth() -> Result<(), TestError>
    {
        let f = auto_bpf_filter(5060, 5061, &[]);
        let mut want: Vec<usize> = LINK_HEADER_LENS
            .iter()
            .flat_map(|b| ENCAP_DEPTHS.iter().map(move |d| b + d))
            .collect();
        want.sort_unstable();
        want.dedup();
        assert_eq!(want, vec![18usize, 20, 22, 24, 26, 28, 32]);
        for ip_off in &want {
            assert_eq!(
                f.matches(&format!("ether[{ip_off}] = 0x45")).count(),
                1,
                "no IPv4 probe at offset {ip_off}: {f}"
            );
            assert_eq!(
                f.matches(&format!("ether[{ip_off}] & 0xf0 = 0x60")).count(),
                1,
                "no IPv6 probe at offset {ip_off}: {f}"
            );
        }
        assert_eq!(
            f.matches("] = 0x45").count(),
            7,
            "exactly seven IPv4 probes, one per distinct offset: {f}"
        );
        Ok(())
    }

    /// The exact outer type test is what keeps the offset union honest.
    ///
    /// Seven offsets are probed on every link type, four of which belong to a
    /// different link header than the one in front of the packet. The only
    /// thing stopping that from reaching ordinary traffic is that the arm
    /// fires solely for the six encapsulating link-layer protocols.
    ///
    /// The frame below is the proof: an ordinary IPv4/UDP datagram on ports
    /// 40000/40001 whose own header bytes, read four octets in, spell a second
    /// IPv4/UDP header on port 5060 — identification `0x4500` supplies the
    /// `0x45`, the source address supplies protocol 17, the header checksum
    /// supplies a zero fragment word and the UDP checksum supplies the port.
    /// Untagged it must be dropped; with a tag EtherType in front of the very
    /// same bytes it must be delivered, which proves the bytes really are what
    /// the encapsulated arms accept.
    #[test]
    fn the_outer_link_type_test_keeps_untagged_traffic_out_of_the_encapsulated_arms()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_bpf_filter(5060, 5061, &[]);

        let mut decoy: Vec<u8> = vec![0x45, 0x00, 0x00, 0x2a];
        decoy.extend_from_slice(&[0x45, 0x00]); // identification -> the 0x45
        decoy.extend_from_slice(&[0x40, 0x00]); // flags / fragment offset
        decoy.extend_from_slice(&[64, 17]); // TTL, UDP
        decoy.extend_from_slice(&[0x00, 0x00]); // checksum -> the zero frag word
        decoy.extend_from_slice(&[192, 17, 2, 1]); // source -> the 17
        decoy.extend_from_slice(&[198, 51, 100, 1]); // destination
        decoy.extend_from_slice(&40000u16.to_be_bytes());
        decoy.extend_from_slice(&40001u16.to_be_bytes());
        decoy.extend_from_slice(&22u16.to_be_bytes()); // UDP length
        decoy.extend_from_slice(&5060u16.to_be_bytes()); // UDP checksum -> the port
        decoy.extend_from_slice(b"not sip at all");

        let mut untagged = eth(0x0800);
        untagged.extend_from_slice(&decoy);
        assert_eq!(
            count_frames(dir.path(), "decoy-plain", DLT_EN10MB, &[untagged], &filter)?,
            0,
            "an untagged datagram must never be read at an encapsulated offset"
        );

        let mut tagged = eth(0x8100);
        tagged.extend_from_slice(&decoy);
        assert_eq!(
            count_frames(dir.path(), "decoy-tagged", DLT_EN10MB, &[tagged], &filter)?,
            1,
            "the same bytes behind a tag EtherType must match, or the frame \
             above proves nothing about the outer test"
        );
        Ok(())
    }

    /// The stateful qualifiers must never appear in a generated filter.
    ///
    /// Stated as a source-level gate as well as the compile gate above,
    /// because the compile failure only shows up on a link type the test
    /// machine may not have — and because these three words are exactly what
    /// the next person will reach for.
    #[test]
    fn auto_filter_uses_no_stateful_libpcap_qualifier() -> Result<(), TestError> {
        for (lo, hi) in [(5060u16, 5061u16), (5060, 5060)] {
            let f = auto_bpf_filter(lo, hi, &[2152, 4789, 6081]);
            for word in ["vlan", "mpls", "pppoes"] {
                assert!(
                    !f.contains(word),
                    "generated filter contains the stateful qualifier `{word}`: \
                     it re-bases offsets for everything to its right (so a union \
                     of them silently mis-decodes) and it is a pcap_compile error \
                     on Linux cooked, raw-IP and loopback link types. Filter: {f}"
                );
            }
        }
        Ok(())
    }

    /// A single-port range spells the base term `port N`, not `portrange N-N`,
    /// and narrows every encapsulated arm to the same single port.
    #[test]
    fn auto_filter_single_port_range_uses_port() -> Result<(), TestError> {
        let f = auto_bpf_filter(5060, 5060, &[]);
        assert!(f.starts_with("port 5060 or "), "got: {f}");
        assert!(!f.contains("portrange"), "got: {f}");
        assert!(!f.contains(">= 5060"), "got: {f}");
        assert!(f.contains("ether[38:2] = 5060"), "got: {f}");
        Ok(())
    }

    /// The base term is the untagged `portrange`, first and unchanged.
    #[test]
    fn auto_filter_leads_with_the_plain_portrange() -> Result<(), TestError> {
        assert!(
            auto_bpf_filter(5060, 5061, &[]).starts_with("portrange 5060-5061 or "),
            "the untagged case must stay a plain libpcap portrange — it is the \
             only arm that handles IPv4 options, fragments and every link type \
             correctly"
        );
        assert!(auto_bpf_filter(5080, 5090, &[]).starts_with("portrange 5080-5090 or "));
        Ok(())
    }

    /// A non-default portrange reaches every encapsulated arm, not just the
    /// base term.
    #[test]
    fn auto_filter_carries_a_custom_portrange_into_every_arm() -> Result<(), TestError> {
        let f = auto_bpf_filter(5080, 5090, &[]);
        assert_eq!(
            f.matches("5080").count(),
            29,
            "one base term + 4 lower bounds (source and destination, v4 and \
             v6) at each of the 7 inner offsets: {f}"
        );
        assert!(!f.contains("5060"), "the default range leaked in: {f}");

        // And it behaves: SIP on 5080 inside a VLAN is matched, 5060 is not.
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        for (port, expected) in [(5080u16, 1usize), (5090, 1), (5060, 0), (5091, 0)] {
            let mut frame = eth(0x8100);
            frame.extend_from_slice(&tag(100, 0x0800));
            frame.extend_from_slice(&ipv4_udp(port, port, SIP_BODY));
            assert_eq!(
                count_frames(dir.path(), "range", DLT_EN10MB, &[frame], &f)?,
                expected,
                "port {port} inside a VLAN"
            );
        }
        Ok(())
    }

    // ── Opt-in UDP tunnel ports ────────────────────────────────────────

    /// The default filter must NOT carry the UDP tunnel ports.
    ///
    /// BPF cannot walk a GTP-U extension-header chain to the inner port, so
    /// covering these means capturing EVERYTHING on the port. On a mobile core
    /// that is the whole user plane.
    #[test]
    fn auto_filter_omits_udp_tunnel_ports_by_default() -> Result<(), TestError> {
        let f = auto_bpf_filter(5060, 5061, &[]);
        for port in TUNNEL_PORTS_DEFAULT {
            assert!(
                !f.contains(&port.to_string()),
                "port {port} is in the default filter: {f}"
            );
        }
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        for (label, frame) in udp_tunnel_frames() {
            assert_eq!(
                count_frames(dir.path(), "tun", DLT_EN10MB, &[frame], &f)?,
                0,
                "{label} traffic must not reach the ring unless asked for"
            );
        }
        Ok(())
    }

    /// Asking for them adds exactly one `udp port` term per port, and they
    /// then match.
    #[test]
    fn requested_udp_tunnel_ports_are_appended_and_match() -> Result<(), TestError> {
        let f = auto_bpf_filter(5060, 5061, TUNNEL_PORTS_DEFAULT);
        assert!(
            f.ends_with(" or udp port 2152 or udp port 4789 or udp port 6081"),
            "got: {f}"
        );
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        for (label, frame) in udp_tunnel_frames() {
            assert_eq!(
                count_frames(dir.path(), "tun", DLT_EN10MB, &[frame], &f)?,
                1,
                "{label} was requested and must be captured"
            );
        }
        // Still not a firehose in the other direction: ordinary RTP on a
        // non-tunnel port stays out.
        for (label, frame) in encapsulated_non_sip_frames() {
            assert_eq!(
                count_frames(dir.path(), "neg", DLT_EN10MB, &[frame], &f)?,
                0,
                "{label}"
            );
        }
        Ok(())
    }

    /// The three defaults are the IANA-assigned tunnel ports.
    #[test]
    fn default_tunnel_ports_are_the_iana_assignments() -> Result<(), TestError> {
        assert_eq!(TUNNEL_PORTS_DEFAULT, &[2152u16, 4789, 6081]);
        Ok(())
    }

    /// `--capture-tunnels` with no value means the three defaults; with a
    /// value it means exactly the ports named, in order, de-duplicated.
    #[test]
    fn capture_tunnels_flag_resolves_to_ports() -> Result<(), TestError> {
        let mut cli = base_cli();
        assert_eq!(
            resolve_tunnel_ports(&cli).map_err(|e| format!("no flag: {e:?}"))?,
            Vec::<u16>::new()
        );

        cli.capture_args.capture_tunnels = Some(TUNNEL_PORTS_DEFAULT_LIST.to_string());
        assert_eq!(
            resolve_tunnel_ports(&cli).map_err(|e| format!("bare flag: {e:?}"))?,
            TUNNEL_PORTS_DEFAULT.to_vec()
        );

        cli.capture_args.capture_tunnels = Some("8472, 4789 ,8472".to_string());
        assert_eq!(
            resolve_tunnel_ports(&cli).map_err(|e| format!("explicit list: {e:?}"))?,
            vec![8472u16, 4789],
            "order is the operator's, duplicates collapse"
        );
        Ok(())
    }

    /// A malformed port list is an argument error, not a silently empty set.
    #[test]
    fn capture_tunnels_rejects_a_malformed_port_list() -> Result<(), TestError> {
        let mut cli = base_cli();
        for bad in ["", "http", "70000", "2152,", "0"] {
            cli.capture_args.capture_tunnels = Some(bad.to_string());
            let err = resolve_tunnel_ports(&cli)
                .err()
                .ok_or_else(|| format!("'{bad}' must be refused"))?;
            assert_eq!(err.exit_code, 2, "'{bad}'");
            assert!(
                err.message.contains("--capture-tunnels"),
                "'{bad}': the error must name the flag, got: {}",
                err.message
            );
        }
        Ok(())
    }

    /// A list with no port in it gets the message that says so, not the
    /// per-port one quoting an empty port.
    ///
    /// The empty-list message used to be checked after the per-port loop, and
    /// the loop refused the first blank field as "Invalid --capture-tunnels
    /// port ''" before the check was reached, so it could never print.
    #[test]
    fn capture_tunnels_names_an_empty_list_as_empty() -> Result<(), TestError> {
        let mut cli = base_cli();
        for empty in ["", " ", ",", " , "] {
            cli.capture_args.capture_tunnels = Some(empty.to_string());
            let err = resolve_tunnel_ports(&cli)
                .err()
                .ok_or_else(|| format!("'{empty}' must be refused"))?;
            assert_eq!(err.exit_code, 2, "'{empty}'");
            assert!(
                err.message.contains("was given an empty port list"),
                "'{empty}': got: {}",
                err.message
            );
        }
        Ok(())
    }

    // ── The notices ────────────────────────────────────────────────────

    /// A `[capture] bpf_filter` that reaches a capture FILE is named, with the
    /// way out; one the command line replaced, or one on a live capture where
    /// it is the point, says nothing (issue #343).
    #[test]
    fn config_filter_on_a_file_says_where_it_came_from() -> Result<(), TestError> {
        let config = |f: Option<&str>| {
            let mut c = Config::default();
            c.capture.bpf_filter = f.map(str::to_string);
            c
        };
        let file =
            config_filter_file_notice(&base_cli(), &config(Some("udp dst port 9063")), false)
                .ok_or("a file run filtered by the config must say so")?;
        assert!(
            file.contains("[capture] bpf_filter") && file.contains("udp dst port 9063"),
            "the notice must name the key and quote the filter: {file}"
        );
        assert!(
            file.contains("--no-config"),
            "the notice must name the way to read the whole file: {file}"
        );
        assert_eq!(
            config_filter_file_notice(&base_cli(), &config(Some("udp")), true),
            None,
            "a live capture is what the key is for"
        );
        assert_eq!(
            config_filter_file_notice(&base_cli(), &config(None), false),
            None,
            "no key, nothing to say"
        );
        let mut cli = base_cli();
        cli.bpf_filter = vec!["udp".to_string()];
        assert_eq!(
            config_filter_file_notice(&cli, &config(Some("tcp")), false),
            None,
            "the positional filter replaced the key, so the key did nothing"
        );
        let mut cli = base_cli();
        cli.capture_args.bpf_file = Some("f.bpf".to_string());
        assert_eq!(
            config_filter_file_notice(&cli, &config(Some("tcp")), false),
            None,
            "--bpf-file replaced the key, so the key did nothing"
        );
        Ok(())
    }

    /// The default path SAYS it does not cover UDP-tunneled SIP, and names
    /// the flag that does. A silent omission recreates the bug one level up.
    #[test]
    fn tunnel_omission_notice_fires_by_default_and_names_the_flag() -> Result<(), TestError> {
        let msg = tunnel_omission_notice(&[]).ok_or("the default path must say so")?;
        assert!(msg.contains("--capture-tunnels"), "got: {msg}");
        for name in ["GTP-U", "VXLAN", "GENEVE"] {
            assert!(msg.contains(name), "the notice must name {name}: {msg}");
        }
        assert_eq!(
            tunnel_omission_notice(TUNNEL_PORTS_DEFAULT),
            None,
            "nothing to warn about once the ports are covered"
        );
        Ok(())
    }

    /// An operator's own filter is never rewritten, but one that cannot see
    /// past an encapsulation gets a sentence about it.
    #[test]
    fn explicit_filter_encap_notice_fires_only_on_a_blind_port_filter() -> Result<(), TestError> {
        let msg = explicit_filter_notice("udp port 5060", &["eth0"], false)
            .ok_or("a bare port filter is encapsulation-blind")?;
        assert!(msg.contains("not modified"), "got: {msg}");
        assert!(msg.contains("--capture-tunnels"), "got: {msg}");

        // Already encapsulation-aware, by qualifier or by raw offset.
        assert_eq!(
            explicit_filter_notice("vlan and port 5060", &["eth0"], false),
            None
        );
        assert_eq!(
            explicit_filter_notice("pppoes and port 5060", &["eth0"], false),
            None
        );
        assert_eq!(
            explicit_filter_notice("mpls and port 5060", &["eth0"], false),
            None
        );
        assert_eq!(
            explicit_filter_notice("port 5060 or ether[12:2] = 0x8100", &["eth0"], false),
            None
        );
        // No port term at all: the operator is filtering on something else
        // entirely and this notice would be noise.
        assert_eq!(
            explicit_filter_notice("host 192.0.2.1", &["eth0"], false),
            None
        );
        Ok(())
    }

    /// On a loopback interface the notice would be wrong: `lo` carries no
    /// VLAN tag, QinQ, PPPoE or MPLS, so a port filter there misses nothing.
    /// Reported by a user sniffing an OpenSIPS HEP copy on `lo` with
    /// `udp dst port 9063`. Any non-loopback member, `any`, or an unknown
    /// device keeps the notice.
    #[test]
    fn explicit_filter_encap_notice_is_silent_on_loopback_only() -> Result<(), TestError> {
        let filter = "udp dst port 9063";
        assert_eq!(explicit_filter_notice(filter, &["lo"], false), None);
        assert_eq!(explicit_filter_notice(filter, &["lo0"], false), None);
        assert_eq!(explicit_filter_notice(filter, &["lo", "lo0"], false), None);
        for devices in [&["eth0"][..], &["lo", "eth0"], &["any"], &[]] {
            assert!(
                explicit_filter_notice(filter, devices, false).is_some(),
                "{devices:?} can carry encapsulated SIP, so the notice stays"
            );
        }
        Ok(())
    }

    // ── IP fragments in the generated filter (issue #926) ───────────────

    use crate::capture::fragment_filter::test_frames as frag;

    /// The issue's 3,500-byte OPTIONS as the three IPv4 fragments a 1500-byte
    /// MTU makes of it.
    fn issue_926_fragments() -> Vec<Vec<u8>> {
        let datagram = frag::udp(5060, 5060, &frag::issue_926_options());
        frag::ipv4_fragments(17, &datagram, 1500)
    }

    /// `ip` in every encapsulation the generated filter claims, behind the
    /// link-layer header `link` builds: `(label, frame)`.
    fn encapsulations_of(link: LinkHeader, ip: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
        let et = frag::ethertype_of(ip);
        let ppp = if et == 0x86dd { 0x0057 } else { 0x0021 };
        let shapes: [(&'static str, u16, Vec<u8>); 9] = [
            ("802.1Q", 0x8100, tag(100, et)),
            ("802.1ad single tag", 0x88a8, tag(100, et)),
            ("0x9100 single tag", 0x9100, tag(100, et)),
            ("QinQ", 0x88a8, [tag(10, 0x8100), tag(100, et)].concat()),
            (
                "QinQ, 0x8100 outer",
                0x8100,
                [tag(10, 0x8100), tag(100, et)].concat(),
            ),
            ("PPPoE Session", 0x8864, pppoe(ip.len(), ppp)),
            (
                "802.1Q over PPPoE",
                0x8100,
                [tag(100, 0x8864), pppoe(ip.len(), ppp)].concat(),
            ),
            ("MPLS, 1 label", 0x8847, mpls(16, true)),
            (
                "MPLS, 2 labels",
                0x8848,
                [mpls(16, false), mpls(17, true)].concat(),
            ),
        ];
        shapes
            .into_iter()
            .map(|(name, outer, between)| {
                let mut f = link(outer);
                f.extend_from_slice(&between);
                f.extend_from_slice(ip);
                (name, f)
            })
            .collect()
    }

    /// `ip` directly behind the link-layer header `link` builds.
    fn untagged(link: LinkHeader, ip: &[u8]) -> Vec<u8> {
        let mut f = link(frag::ethertype_of(ip));
        f.extend_from_slice(ip);
        f
    }

    /// The defect itself: the default filter dropped the second and third
    /// fragments of the issue's OPTIONS in the kernel. All three pass now, on
    /// Ethernet and on the cooked headers `-d any` opens.
    #[test]
    fn the_generated_filter_passes_all_three_fragments_of_the_issue_926_request()
    -> Result<(), TestError> {
        let frags = issue_926_fragments();
        assert_eq!(
            frags.len(),
            3,
            "the issue's message is three fragments at MTU 1500"
        );
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        for (name, dlt, link) in LINK_HEADERS {
            let frames: Vec<Vec<u8>> = frags.iter().map(|ip| untagged(*link, ip)).collect();
            for filter in [
                auto_bpf_filter(5060, 5061, &[]),
                auto_capture_filter(5060, 5061, &[], true),
            ] {
                assert_eq!(
                    count_frames(dir.path(), "issue926", *dlt, &frames, &filter)?,
                    3,
                    "{name}: every fragment must reach reassembly"
                );
            }
        }
        Ok(())
    }

    /// Every encapsulated arm carries the fragment test too: a later IPv4 or
    /// IPv6 fragment inside a VLAN tag, QinQ, PPPoE or MPLS passes, behind
    /// every link-layer header.
    #[test]
    fn the_generated_filter_passes_later_fragments_in_every_encapsulation() -> Result<(), TestError>
    {
        let filter = auto_bpf_filter(5060, 5061, &[]);
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let later4 = frag::ipv4(17, 185, &[], &[b'X'; 96]);
        let later6 = frag::ipv6_fragment(17, 181, false, &[b'X'; 96]);
        for (link_name, dlt, link) in LINK_HEADERS {
            for ip in [&later4, &later6] {
                for (name, frame) in encapsulations_of(*link, ip) {
                    assert_eq!(
                        count_frames(dir.path(), "encap", *dlt, &[frame], &filter)?,
                        1,
                        "{link_name}, {name}, IPv{}: a later fragment must pass",
                        ip[0] >> 4
                    );
                }
            }
        }
        Ok(())
    }

    /// An IPv6 first fragment names next header 44, so libpcap's `portrange`
    /// never matched it, and the later ones carry no ports at all.
    #[test]
    fn the_generated_filter_passes_a_fragmented_ipv6_request() -> Result<(), TestError> {
        let filter = auto_bpf_filter(5060, 5061, &[]);
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let datagram = frag::udp(5060, 5060, &frag::issue_926_options());
        let first = frag::ipv6_fragment(17, 0, true, &datagram[..1448]);
        let last = frag::ipv6_fragment(17, 181, false, &datagram[1448..]);
        for (name, dlt, link) in LINK_HEADERS {
            let frames = vec![untagged(*link, &first), untagged(*link, &last)];
            assert_eq!(
                count_frames(dir.path(), "v6", *dlt, &frames, &filter)?,
                2,
                "{name}: both IPv6 fragments must pass"
            );
        }
        Ok(())
    }

    /// The encapsulated port arms are pinned to a 20-byte IPv4 header, so a
    /// first fragment with options inside a VLAN missed them; the fragment
    /// arm reads only fixed fields and takes it.
    #[test]
    fn the_generated_filter_passes_a_tagged_first_fragment_with_ip_options() -> Result<(), TestError>
    {
        let filter = auto_bpf_filter(5060, 5061, &[]);
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let first = frag::ipv4(
            17,
            frag::MF,
            &[1, 1, 1, 0],
            &frag::udp(5060, 5060, &[b'X'; 96]),
        );
        let mut f = eth(0x8100);
        f.extend_from_slice(&tag(100, 0x0800));
        f.extend_from_slice(&first);
        assert_eq!(
            count_frames(dir.path(), "opts", DLT_EN10MB, &[f], &filter)?,
            1,
            "a first fragment with IPv4 options inside a VLAN must pass"
        );
        Ok(())
    }

    /// A later SCTP fragment passes untagged and in every encapsulation the
    /// generated filter probes (SCTP-REASSEMBLED-NOT-READ).
    #[test]
    fn the_generated_filter_passes_sctp_fragments_in_every_encapsulation() -> Result<(), TestError>
    {
        let filter = auto_bpf_filter(5060, 5061, &[]);
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let later = frag::ipv4(132, 185, &[], &[0u8; 96]);
        let mut frames = vec![untagged(eth, &later)];
        let encapsulated = encapsulations_of(eth, &later);
        let count = 1 + encapsulated.len();
        frames.extend(encapsulated.into_iter().map(|(_, f)| f));
        assert_eq!(
            count_frames(dir.path(), "sctp", DLT_EN10MB, &frames, &filter)?,
            count,
            "every SCTP fragment passes"
        );
        let v6 = frag::ipv6_fragment(132, 181, false, &[0u8; 96]);
        let mut frames6 = vec![untagged(eth, &v6)];
        frames6.extend(encapsulations_of(eth, &v6).into_iter().map(|(_, f)| f));
        let count6 = frames6.len();
        assert_eq!(
            count_frames(dir.path(), "sctp6", DLT_EN10MB, &frames6, &filter)?,
            count6,
            "every IPv6 SCTP fragment passes"
        );
        Ok(())
    }

    /// A whole SCTP datagram to a signaling port passes untagged and in every
    /// encapsulation the generated filter probes.
    #[test]
    fn the_generated_filter_passes_tagged_whole_sctp() -> Result<(), TestError> {
        let filter = auto_bpf_filter(5060, 5061, &[]);
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let mut sctp = vec![0x13, 0xc4, 0x13, 0xc4, 0, 0, 0, 1, 0, 0, 0, 0];
        sctp.extend_from_slice(&[0u8; 32]);
        let whole = frag::ipv4(132, 0x4000, &[], &sctp);
        let mut frames = vec![untagged(eth, &whole)];
        frames.extend(encapsulations_of(eth, &whole).into_iter().map(|(_, f)| f));
        let count = frames.len();
        assert_eq!(
            count_frames(dir.path(), "sctpw", DLT_EN10MB, &frames, &filter)?,
            count,
            "every whole SCTP datagram to port 5060 passes"
        );
        Ok(())
    }

    /// Fragments of protocols reassembly reads nothing from stay in the
    /// kernel, tagged or not: the fragment arm is not a firehose.
    #[test]
    fn the_generated_filter_rejects_fragments_of_other_protocols() -> Result<(), TestError> {
        let filter = auto_bpf_filter(5060, 5061, &[]);
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        for proto in [1u8, 47, 51] {
            let later = frag::ipv4(proto, 185, &[], &[0u8; 96]);
            let mut frames = vec![untagged(eth, &later)];
            frames.extend(encapsulations_of(eth, &later).into_iter().map(|(_, f)| f));
            assert_eq!(
                count_frames(dir.path(), "other", DLT_EN10MB, &frames, &filter)?,
                0,
                "protocol {proto} fragments must not pass"
            );
        }
        let icmp6 = frag::ipv6_fragment(58, 181, false, &[0u8; 96]);
        assert_eq!(
            count_frames(
                dir.path(),
                "icmp6",
                DLT_EN10MB,
                &[untagged(eth, &icmp6)],
                &filter
            )?,
            0,
            "an ICMPv6 fragment must not pass"
        );
        Ok(())
    }

    /// `--capture-tunnels` appends ports; the fragment arm stays.
    #[test]
    fn the_generated_filter_with_tunnel_ports_keeps_the_fragment_arm() -> Result<(), TestError> {
        let filter = auto_bpf_filter(5060, 5061, TUNNEL_PORTS_DEFAULT);
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let frames: Vec<Vec<u8>> = issue_926_fragments()
            .iter()
            .map(|ip| untagged(eth, ip))
            .collect();
        assert_eq!(
            count_frames(dir.path(), "tunnels", DLT_EN10MB, &frames, &filter)?,
            3,
            "every fragment must pass with tunnel ports added"
        );
        Ok(())
    }

    /// A composite's interface takes media only, because its HEP listener
    /// delivers the signaling. Passing SIP fragments there would deliver a
    /// large message twice, so the media-only filter stays as it was.
    #[test]
    fn the_composite_media_filter_takes_no_signaling_fragments() -> Result<(), TestError> {
        let filter = generated_capture_filter((5060, 5061), &[], true, true);
        assert_eq!(
            filter, MEDIA_FILTER_ARM,
            "the composite filter is the media arm"
        );
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let frames: Vec<Vec<u8>> = issue_926_fragments()[1..]
            .iter()
            .map(|ip| untagged(eth, ip))
            .collect();
        assert_eq!(
            count_frames(dir.path(), "composite", DLT_EN10MB, &frames, &filter)?,
            0,
            "later SIP fragments are the HEP mirror's to deliver"
        );
        Ok(())
    }

    /// The whole generated filter still compiles on every link type sipnab
    /// opens, and the optimized program stays well inside the classic BPF
    /// limit of 4096 instructions (`BPF_MAXINSNS`).
    #[test]
    fn the_generated_filter_with_fragment_arms_fits_classic_bpf() -> Result<(), TestError> {
        for filter in [
            auto_bpf_filter(5060, 5061, &[]),
            auto_capture_filter(5060, 5061, TUNNEL_PORTS_DEFAULT, true),
        ] {
            for lt in [
                pcap::Linktype::ETHERNET,
                pcap::Linktype::LINUX_SLL,
                pcap::Linktype::LINUX_SLL2,
                pcap::Linktype(12),
                pcap::Linktype::NULL,
            ] {
                let cap = pcap::Capture::dead(lt).map_err(|e| format!("dead: {e}"))?;
                let prog = cap
                    .compile(&filter, true)
                    .map_err(|e| format!("must compile on {lt:?}: {e}"))?;
                let n = prog.get_instructions().len();
                assert!(n < 4096, "{lt:?}: {n} instructions is past BPF_MAXINSNS");
            }
        }
        Ok(())
    }

    /// The fragment arm sits beside the port test at every inner offset.
    #[test]
    fn every_inner_offset_carries_an_ipv4_and_an_ipv6_fragment_test() -> Result<(), TestError> {
        let f = auto_bpf_filter(5060, 5061, &[]);
        for off in [18usize, 20, 22, 24, 26, 28, 32] {
            let v4 = crate::capture::fragment_filter::ipv4_fragment_at(off);
            let v6 = crate::capture::fragment_filter::ipv6_fragment_at(off);
            assert!(
                !v4.is_empty() && f.contains(&v4),
                "offset {off}: IPv4 fragment test missing"
            );
            assert!(
                !v6.is_empty() && f.contains(&v6),
                "offset {off}: IPv6 fragment test missing"
            );
        }
        let arm = crate::capture::fragment_filter::fragment_arm();
        assert!(
            !arm.is_empty() && f.contains(&arm),
            "the untagged fragment arm is missing: {f}"
        );
        Ok(())
    }

    // ── the used-as-given notice and later fragments (issue #926) ───────

    #[test]
    fn the_used_as_given_notice_names_later_fragments_and_the_fixed_filter() -> Result<(), TestError>
    {
        let filter = "port 5060 or port 5061";
        let msg = explicit_filter_notice(filter, &["eth0"], true)
            .ok_or("a port-only filter with reassembly on gets the notice")?;
        assert!(
            msg.starts_with("Your BPF filter is used as given"),
            "got: {msg}"
        );
        assert!(
            msg.contains("later fragments"),
            "the fragment loss is named: {msg}"
        );
        let fixed = crate::capture::fragment_filter::with_fragment_clause(filter);
        assert!(
            msg.contains(&fixed),
            "the exact filter to use is given: {msg}"
        );
        assert!(
            msg.contains("VLAN"),
            "the encapsulation sentence stays: {msg}"
        );
        Ok(())
    }

    #[test]
    fn the_fragment_sentence_needs_reassembly() -> Result<(), TestError> {
        let msg = explicit_filter_notice("udp port 5060", &["eth0"], false)
            .ok_or("the encapsulation sentence is still owed")?;
        assert!(
            !msg.contains("fragment"),
            "--no-reassembly reads fragments alone: {msg}"
        );
        assert_eq!(
            msg,
            "Your BPF filter is used as given and was not modified. Note that a \
             port-based filter is matched against the outer headers only: it will \
             not see SIP inside a VLAN tag, QinQ, PPPoE or MPLS, and the packets \
             are dropped in the kernel where no sipnab counter can report them. \
             Drop the filter to get sipnab's encapsulation-aware one, or add \
             --capture-tunnels for UDP-tunneled signaling.",
            "without the fragment sentence the notice is the one documented before #926"
        );
        Ok(())
    }

    #[test]
    fn an_encapsulation_aware_port_filter_still_gets_the_fragment_sentence() -> Result<(), TestError>
    {
        let msg = explicit_filter_notice("vlan and port 5060", &["eth0"], true)
            .ok_or("vlan does not make a port test see later fragments")?;
        assert!(msg.contains("later fragments"), "got: {msg}");
        assert!(
            !msg.contains("outer headers only"),
            "no encapsulation sentence: {msg}"
        );
        Ok(())
    }

    #[test]
    fn the_workaround_filter_gets_no_fragment_sentence() -> Result<(), TestError> {
        let filter = "(port 5060 or port 5061) or (ip[6:2] & 0x1fff != 0)";
        let msg = explicit_filter_notice(filter, &["eth0"], true)
            .ok_or("it is still encapsulation-blind")?;
        assert!(
            !msg.contains("later fragments"),
            "the clause is there: {msg}"
        );
        Ok(())
    }

    #[test]
    fn no_fragment_sentence_on_loopback_or_for_a_host_filter() -> Result<(), TestError> {
        assert_eq!(
            explicit_filter_notice("udp dst port 9063", &["lo"], true),
            None,
            "lo has a 64 KiB MTU: SIP is not fragmented there"
        );
        assert_eq!(
            explicit_filter_notice("host 192.0.2.1", &["eth0"], true),
            None,
            "a host filter passes the fragments of what it selects"
        );
        Ok(())
    }

    // ── media in the default live filter (LIVE-MEDIA-1) ─────────────────

    /// An RTP version-2 packet: `0x80` (V=2, no padding, extension or CSRC),
    /// payload type 8, then sequence, timestamp and SSRC, then 20 bytes of
    /// audio.
    fn rtp_payload() -> Vec<u8> {
        let mut p = vec![0x80, 0x08, 0x12, 0x34];
        p.extend_from_slice(&0x0000_1000u32.to_be_bytes());
        p.extend_from_slice(&0xdee0_ee8fu32.to_be_bytes());
        p.extend_from_slice(&[0xd5; 20]);
        p
    }

    /// The defect: with no filter given, a live capture admitted SIP ports
    /// only, so the kernel dropped every RTP packet, and a call through an
    /// rtpengine relay on Ubuntu 24.04 reported 13 SIP messages and 0 RTP
    /// packets. Media uses whatever ports SDP negotiated, so the default must
    /// admit RTP on any port: here a relay port to a phone's, on the cooked
    /// header `-d any` uses, over IPv4 and IPv6, and on plain Ethernet.
    #[test]
    fn a_default_live_filter_admits_rtp_on_any_port() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_capture_filter(5060, 5061, &[], true);
        let mut v4 = sll2(0x0800);
        v4.extend_from_slice(&ipv4_udp(31452, 7000, &rtp_payload()));
        let mut v6 = sll2(0x86dd);
        v6.extend_from_slice(&ipv6_udp(31452, 7000, &rtp_payload()));
        let mut ether = eth(0x0800);
        ether.extend_from_slice(&ipv4_udp(6000, 34356, &rtp_payload()));
        assert_eq!(
            count_frames(dir.path(), "rtp-any", DLT_LINUX_SLL2, &[v4, v6], &filter)?,
            2,
            "RTP on a negotiated port must reach sipnab on the any device"
        );
        assert_eq!(
            count_frames(dir.path(), "rtp-eth", DLT_EN10MB, &[ether], &filter)?,
            1,
            "RTP on a negotiated port must reach sipnab on an Ethernet device"
        );
        Ok(())
    }

    /// The relay's HEP mirror needs no configuration, as the rtpengine page
    /// says: the default filter, compiled by libpcap, admits every packet of a
    /// recorded one. Its first byte is `H`, so the media test alone took none.
    #[cfg(feature = "hep")]
    #[test]
    fn a_default_live_filter_admits_a_relays_hep_mirror() -> Result<(), TestError> {
        let mirror = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rtpengine-ng-hep.pcap");
        let all = count_matching(&mirror, "")?;
        assert!(all > 0, "the capture holds packets");
        let filter = auto_capture_filter(5060, 5061, &[], true);
        assert_eq!(
            count_matching(&mirror, &filter)?,
            all,
            "a packet of the mirror stays out of the default filter"
        );
        Ok(())
    }

    /// Admitting media is not admitting everything: a datagram whose first
    /// byte is not RTP version 2 stays out, so a DNS query to port 53 costs
    /// the process nothing.
    #[test]
    fn the_media_arm_leaves_other_udp_out() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_capture_filter(5060, 5061, &[], true);
        let mut dns = sll2(0x0800);
        dns.extend_from_slice(&ipv4_udp(40000, 53, &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0]));
        assert_eq!(
            count_frames(dir.path(), "dns", DLT_LINUX_SLL2, &[dns], &filter)?,
            0
        );
        Ok(())
    }

    /// SIP still gets in with media admitted.
    #[test]
    fn the_media_filter_still_admits_sip() -> Result<(), TestError> {
        let with_media = auto_capture_filter(5060, 5061, &[], true);
        assert_eq!(
            count_matching(&plain_fixture(), &with_media)?,
            count_matching(&plain_fixture(), &auto_bpf_filter(5060, 5061, &[]))?,
        );
        Ok(())
    }

    /// With RTP analysis off (`--no-rtp`), the default stays signaling-only:
    /// nothing would read the media, so the kernel should not copy it.
    #[test]
    fn with_rtp_off_the_default_stays_signaling_only() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let filter = auto_capture_filter(5060, 5061, &[], false);
        assert_eq!(filter, auto_bpf_filter(5060, 5061, &[]));
        let mut v4 = sll2(0x0800);
        v4.extend_from_slice(&ipv4_udp(31452, 7000, &rtp_payload()));
        assert_eq!(
            count_frames(dir.path(), "rtp-off", DLT_LINUX_SLL2, &[v4], &filter)?,
            0
        );
        Ok(())
    }

    /// The plan gives a live capture the media-admitting default.
    #[test]
    fn plan_admits_media_in_a_live_capture_by_default() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("any".into());
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            plan.capture_config.bpf_filter.as_deref(),
            Some(auto_capture_filter(5060, 5061, &[], true).as_str())
        );
        assert_ne!(
            plan.capture_config.bpf_filter.as_deref(),
            Some(auto_bpf_filter(5060, 5061, &[]).as_str()),
            "the signaling-only filter is the defect"
        );
        Ok(())
    }

    /// `--no-rtp` keeps the plan's default signaling-only.
    #[test]
    fn plan_keeps_the_default_signaling_only_with_no_rtp() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("any".into());
        cli.capture_args.no_rtp = true;
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            plan.capture_config.bpf_filter.as_deref(),
            Some(auto_bpf_filter(5060, 5061, &[]).as_str())
        );
        Ok(())
    }

    // ── plan() wiring ──────────────────────────────────────────────────

    /// A live capture with no explicit filter gets the encapsulation-aware
    /// signaling filter plus the media arm — the exact string, not something
    /// like it.
    #[test]
    fn plan_generates_the_encapsulation_aware_filter_for_a_live_capture() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".into());
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            plan.capture_config.bpf_filter.as_deref(),
            Some(auto_capture_filter(5060, 5061, &[], true).as_str())
        );
        Ok(())
    }

    /// `--capture-tunnels` reaches the generated filter.
    #[test]
    fn plan_adds_requested_tunnel_ports_to_the_generated_filter() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".into());
        cli.capture_args.capture_tunnels = Some(TUNNEL_PORTS_DEFAULT_LIST.to_string());
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            plan.capture_config.bpf_filter.as_deref(),
            Some(auto_capture_filter(5060, 5061, TUNNEL_PORTS_DEFAULT, true).as_str())
        );
        Ok(())
    }

    /// `--portrange` reaches the generated filter.
    #[test]
    fn plan_generates_the_filter_for_a_custom_portrange() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".into());
        cli.capture_args.portrange = Some("5080-5090".into());
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            plan.capture_config.bpf_filter.as_deref(),
            Some(auto_capture_filter(5080, 5090, &[], true).as_str())
        );
        Ok(())
    }

    /// An explicit filter goes to the kernel verbatim. Never rewritten,
    /// never extended, whatever sipnab thinks of it.
    #[test]
    fn plan_never_rewrites_an_explicit_filter() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".into());
        cli.bpf_filter = vec!["udp".into(), "port".into(), "5060".into()];
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            plan.capture_config.bpf_filter.as_deref(),
            Some("udp port 5060"),
            "the operator's expression must reach the kernel unmodified"
        );
        Ok(())
    }

    /// Reading a file still gets no auto-filter at all.
    #[test]
    fn plan_generates_no_filter_when_reading_a_file() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.input = vec![FIXTURE_FILE.to_string()];
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(plan.capture_config.bpf_filter, None);
        Ok(())
    }

    /// A real capture, for the `-I` paths that resolve their input.
    const FIXTURE_FILE: &str = "tests/pcap-samples/sip-rtp-g711.pcap";

    // ── The composite source: -d with -L ───────────────────────────────

    /// A HEP source shaped as `plan_hep_source` builds one.
    pub(super) fn hep_src(bind: &str) -> CaptureSource {
        CaptureSource::Hep {
            bind_addr: bind.to_string(),
            #[cfg(feature = "hep")]
            allowlist: Vec::new(),
            rate_limit: 0,
            per_peer_rate_limit: 0,
            max_tracked_peers: crate::cli::Cli::DEFAULT_MAX_TRACKED_PEERS,
            auth_key: None,
            #[cfg(feature = "hep")]
            auth_mode: crate::cli::HepAuthMode::default(),
            #[cfg(feature = "hep")]
            hmac_window_secs: crate::capture::hep::DEFAULT_HMAC_WINDOW_SECS,
            #[cfg(feature = "hep")]
            listen_transport: crate::cli::HepTransport::default(),
            #[cfg(feature = "hep")]
            tls_cert: None,
            #[cfg(feature = "hep")]
            tls_key: None,
            #[cfg(feature = "hep")]
            silence_warn_after: crate::capture::hep_roster::HEP_IDLE_WARN_AFTER,
        }
    }

    /// The last arm that can still swallow `-L` says so.
    ///
    /// `--uprobe-tls` outranks `--hep-listen` in the chain and cannot compose
    /// with it (a uprobe read carries no addressing), so the listener is
    /// genuinely dropped. Dropping it in SILENCE is the SRC1 defect, and this
    /// is the one place it can still happen.
    #[test]
    fn hep_listen_warning_fires_where_a_uprobe_run_swallows_the_listener() -> Result<(), TestError>
    {
        let mut cli = base_cli();
        cli.hep_args.hep_listen = Some("127.0.0.1:19060".into());
        let uprobe = CaptureSource::Uprobe {
            targets: Vec::new(),
            backend: capture::UprobeBackend::Tracefs,
        };
        let msg = hep_listen_ignored_warning(&cli, Some(&uprobe))
            .ok_or("a dropped listener must never be silent")?;
        assert!(msg.contains("--hep-listen/-L"), "name the flag: {msg}");
        assert!(msg.contains("127.0.0.1:19060"), "name the address: {msg}");
        assert!(
            msg.contains("--uprobe-tls"),
            "name what took precedence, so the operator knows what to drop: {msg}"
        );
        Ok(())
    }

    /// Silent wherever the listener is actually bound — alone, or as a
    /// composite member. Keyed on the RESOLVED source, so a new arm in the
    /// chain cannot reintroduce a silent drop without tripping the test above.
    #[test]
    fn hep_listen_warning_is_silent_wherever_the_listener_is_bound() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.hep_args.hep_listen = Some("127.0.0.1:19060".into());

        assert_eq!(
            hep_listen_ignored_warning(&cli, Some(&hep_src("127.0.0.1:19060"))),
            None,
            "-L alone binds the listener"
        );

        let composite = CaptureSource::Composite(vec![
            CaptureSource::Live {
                device: "eth0".into(),
            },
            hep_src("127.0.0.1:19060"),
        ]);
        assert_eq!(
            hep_listen_ignored_warning(&cli, Some(&composite)),
            None,
            "a composite binds it too"
        );

        // And no `-L` at all is nothing to say.
        let bare = base_cli();
        assert_eq!(
            hep_listen_ignored_warning(&bare, Some(&hep_src("127.0.0.1:19060"))),
            None
        );
        Ok(())
    }

    /// A composite with no BPF filter and RTP off measures no media and
    /// doubles every dialog, and the auto-generated filter is what makes that happen — so
    /// the warning has to arrive with it, not instead of it.
    #[test]
    fn th_mapping_filter_notice_fires_only_for_the_media_only_composite() -> Result<(), TestError> {
        let composite = CaptureSource::Composite(vec![
            CaptureSource::Live {
                device: "eth0".into(),
            },
            hep_src("127.0.0.1:19060"),
        ]);
        let device = CaptureSource::Live {
            device: "eth0".into(),
        };
        let notice = th_mapping_filter_notice(Some(&composite), false, true, true)
            .ok_or("a composite with the generated filter and an allowlist gets the notice")?;
        for part in [
            "E_SIPNAB_TH_MAP",
            "media only",
            "udp port 5060 or udp[8] & 0xc0 = 0x80",
            "opensips-sipnab.md",
        ] {
            assert!(notice.contains(part), "`{part}` missing from: {notice}");
        }
        assert_eq!(
            th_mapping_filter_notice(Some(&composite), true, true, true),
            None,
            "the operator's own filter is theirs to have chosen"
        );
        assert_eq!(
            th_mapping_filter_notice(Some(&composite), false, true, false),
            None,
            "with no allowlist no event is accepted, so there is nothing to join"
        );
        assert_eq!(
            th_mapping_filter_notice(Some(&device), false, true, true),
            None,
            "a device alone takes the signaling"
        );
        assert_eq!(
            th_mapping_filter_notice(Some(&composite), false, false, true),
            None,
            "with media off the generated filter is signaling, and keeps the SIP"
        );
        Ok(())
    }

    #[test]
    fn composite_filter_warning_fires_when_nothing_names_the_media_ports() -> Result<(), TestError>
    {
        let composite = CaptureSource::Composite(vec![
            CaptureSource::Live {
                device: "eth0".into(),
            },
            hep_src("127.0.0.1:19060"),
        ]);
        let msg = composite_filter_warning(Some(&composite), false, false)
            .ok_or("a composite with no filter and no media captures no media")?;
        assert!(
            msg.contains("no media"),
            "say what will be missing, not merely that a filter is absent: {msg}"
        );
        assert!(
            msg.contains("portrange"),
            "and give a filter they can paste: {msg}"
        );

        assert_eq!(
            composite_filter_warning(Some(&composite), true, false),
            None,
            "an operator who named their ports needs no advice"
        );
        assert_eq!(
            composite_filter_warning(Some(&composite), false, true),
            None,
            "with media on, the default is media-only: nothing is missing and \
             nothing is doubled"
        );
        Ok(())
    }

    /// Never fires on a single source. A `-d`-only run with the signaling
    /// filter is the long-standing, correct default and must stay quiet.
    #[test]
    fn composite_filter_warning_is_silent_on_a_single_source() -> Result<(), TestError> {
        let live = CaptureSource::Live {
            device: "eth0".into(),
        };
        assert_eq!(composite_filter_warning(Some(&live), false, false), None);
        assert_eq!(
            composite_filter_warning(Some(&hep_src("127.0.0.1:19060")), false, false),
            None
        );
        assert_eq!(composite_filter_warning(None, false, false), None);
        Ok(())
    }

    /// The composite's NIC member gets a generated filter, and it is the media.
    ///
    /// `is_live` used to be `matches!(source, Live | None)`, and a composite is
    /// neither — so a composite would have opened its interface with NO filter
    /// and handed every frame on the link to the parser. Then it got the
    /// signaling default, which is the wrong half: the HEP listener already
    /// delivers the signaling, so every message arrived twice, and the RTP the
    /// interface member is there for never arrived at all (LIVE-MEDIA-1).
    #[test]
    fn a_composite_interface_gets_the_media_only_default() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".into());
        cli.hep_args.hep_listen = Some("127.0.0.1:19060".into());
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert!(
            matches!(plan.source, Some(CaptureSource::Composite(_))),
            "the pair must compose: {:?}",
            plan.source
        );
        assert_eq!(
            plan.capture_config.bpf_filter.as_deref(),
            Some(MEDIA_FILTER_ARM),
            "the interface member needs a filter, and it is the media: the \
             mirror carries the signaling"
        );
        Ok(())
    }

    /// With `--no-rtp`, a composite's interface keeps the signaling default:
    /// there is no media to take, and the warning says what that costs.
    #[test]
    fn a_composite_with_rtp_off_keeps_the_signaling_default() -> Result<(), TestError> {
        let mut cli = base_cli();
        cli.capture_args.device = Some("eth0".into());
        cli.capture_args.no_rtp = true;
        cli.hep_args.hep_listen = Some("127.0.0.1:19060".into());
        let plan = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            plan.capture_config.bpf_filter.as_deref(),
            Some(auto_bpf_filter(5060, 5061, &[]).as_str())
        );
        Ok(())
    }

    /// A run mixing a HEP member with a locally-captured one mixes two clocks
    /// (F4), and must say so.
    ///
    /// Nothing can fix the skew, and sipnab cannot detect a forward one at
    /// all. What it can do costs nothing: state that the run mixed two clocks,
    /// so a reader can discount a duration that looks wrong instead of
    /// treating it as measured.
    #[test]
    fn two_clocks_warning_fires_on_a_hep_member_beside_a_local_one() -> Result<(), TestError> {
        let composite = CaptureSource::Composite(vec![
            CaptureSource::Live {
                device: "eth0".into(),
            },
            hep_src("127.0.0.1:19060"),
        ]);
        let msg = two_clocks_warning(Some(&composite)).ok_or(
            "a HEP member beside a live one is two clocks with no discipline \
             between them",
        )?;
        assert!(
            msg.contains("clock"),
            "name the thing that disagrees: {msg}"
        );
        assert!(
            msg.contains("eth0") && msg.contains("127.0.0.1:19060"),
            "name BOTH members, so an operator reading a log knows which run \
             they are looking at: {msg}"
        );
        Ok(())
    }

    /// The warning names which HEP versions carry the sender's time: v3 and
    /// v2 do (v2 in its `struct hep_timehdr`), v1 does not. It said a v2
    /// mirror carries none, which was the parser's misreading of the v2
    /// header, not the format.
    #[test]
    fn two_clocks_warning_names_the_hep_versions_that_carry_a_time() -> Result<(), TestError> {
        let composite = CaptureSource::Composite(vec![
            CaptureSource::Live {
                device: "eth0".into(),
            },
            hep_src("127.0.0.1:19060"),
        ]);
        let msg = two_clocks_warning(Some(&composite)).ok_or("two clocks")?;
        assert!(
            msg.contains("HEP v3 and v2 carry the sender's own time"),
            "{msg}"
        );
        assert!(
            msg.contains("a v1 mirror carries none and is stamped locally"),
            "{msg}"
        );
        Ok(())
    }

    /// Silent on one clock. A `-L`-only run reads every timestamp from the
    /// same senders it always did, and a `-d`-only run from the local kernel;
    /// a warning that fires on every run is one operators skim past.
    #[test]
    fn two_clocks_warning_is_silent_on_a_single_source() -> Result<(), TestError> {
        let live = CaptureSource::Live {
            device: "eth0".into(),
        };
        assert_eq!(two_clocks_warning(Some(&live)), None);
        assert_eq!(two_clocks_warning(Some(&hep_src("127.0.0.1:19060"))), None);
        assert_eq!(two_clocks_warning(None), None);
        Ok(())
    }
}

#[cfg(test)]
mod cores_live_meaning_tests {
    use super::*;
    type TestError = Box<dyn std::error::Error>;

    /// A live `--cores` run must NOT be told the flag is ignored.
    ///
    /// It was true until the fanout wiring landed: live capture was one socket
    /// and one drainer, so the warning was correct and useful. It is now false
    /// — `--cores N` on a live device asks the kernel for N capture sockets —
    /// and a warning that says a working flag does nothing is worse than none,
    /// because the operator turns it off.
    #[test]
    fn a_live_cores_run_is_not_told_the_flag_is_ignored() -> Result<(), TestError> {
        let mut cli = Cli::parse_from_args(["sipnab"]);
        cli.limits_args.cores = 4;
        assert_eq!(
            cores_ignored_warning(&cli),
            None,
            "live --cores now fans the interface out; saying it is ignored is wrong"
        );
        Ok(())
    }

    /// `--multi-device` still ignores it, and still says so: that path already
    /// opens one capture per interface, so there is nothing for fanout to add.
    #[test]
    fn multi_device_still_reports_cores_as_ignored() -> Result<(), TestError> {
        let mut cli = Cli::parse_from_args(["sipnab"]);
        cli.limits_args.cores = 4;
        cli.capture_args.multi_device = true;
        let msg = cores_ignored_warning(&cli).ok_or("multi-device still warns")?;
        assert!(
            msg.contains("--multi-device"),
            "warning names the reason: {msg}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod capture_profile_tests {
    use super::*;
    type TestError = Box<dyn std::error::Error>;

    /// The profile must actually reach the capture, and an explicit number
    /// must beat it. A profile that resolves correctly in isolation but never
    /// reaches `CaptureConfig` is the same as no profile at all.
    #[test]
    fn the_profile_reaches_the_capture_and_an_explicit_snaplen_wins() -> Result<(), TestError> {
        let config = Config::default();

        let mut cli = Cli::parse_from_args(["sipnab"]);
        cli.capture_args.capture_profile = Some(crate::cli::CaptureProfile::Signaling);
        let cc = build_capture_config(&cli, &config).map_err(|e| format!("builds: {e:?}"))?;
        assert_eq!(
            cc.snaplen,
            crate::cli::CaptureProfile::Signaling.snaplen(),
            "the profile must reach the capture config"
        );

        cli.capture_args.snaplen = Some(9000);
        let cc = build_capture_config(&cli, &config).map_err(|e| format!("builds: {e:?}"))?;
        assert_eq!(
            cc.snaplen, 9000,
            "an explicit --snaplen must beat the profile"
        );
        Ok(())
    }

    /// No profile and no flag is unchanged: the whole frame, as always.
    #[test]
    fn without_a_profile_the_default_is_still_the_full_frame() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab"]);
        let cc =
            build_capture_config(&cli, &Config::default()).map_err(|e| format!("builds: {e:?}"))?;
        assert_eq!(cc.snaplen, 65535);
        Ok(())
    }
}

/// Startup-path behavior that needs no capture device: the sandbox's path
/// grants, the mode mappings, the HEP and uprobe planning refusals, the
/// one-shot commands' refusals, the config sections `load_config` refuses, the
/// privileged keylog opener and the token minter's refusals.
#[cfg(test)]
mod startup_refusal_tests {
    use super::*;
    type TestError = Box<dyn std::error::Error>;

    /// A CLI parsed from `args`, `sipnab` included as argv[0].
    fn cli_from(args: &[&str]) -> Cli {
        let mut argv = vec!["sipnab"];
        argv.extend_from_slice(args);
        Cli::parse_from_args(argv)
    }

    // ── The path sandbox ──────────────────────────────────────────────

    /// Every `-I` is granted as an input, and `-O` is granted as its
    /// DIRECTORY: the writer opens lazily and `--split` invents siblings, so a
    /// rule on the file would deny both.
    #[test]
    fn the_sandbox_grants_each_input_and_the_output_directory_not_the_file() -> Result<(), TestError>
    {
        let cli = cli_from(&[
            "-N",
            "-I",
            "a.pcap",
            "-I",
            "caps/",
            "-O",
            "/srv/out/run.pcap",
        ]);
        let paths = sandbox_paths(&cli, &Config::default(), &[], None);
        assert_eq!(
            paths.inputs,
            vec![
                std::path::PathBuf::from("a.pcap"),
                std::path::PathBuf::from("caps/")
            ]
        );
        assert_eq!(
            paths.output_dirs,
            vec![std::path::PathBuf::from("/srv/out")],
            "the output's parent directory, never the file itself"
        );
        Ok(())
    }

    /// Where `-I` unpacked an archive is granted as a writable directory: the
    /// capture thread reads the members there, and the run deletes them.
    #[test]
    fn the_sandbox_grants_the_archive_extraction_directory() -> Result<(), TestError> {
        let extracted = std::path::PathBuf::from("/tmp/sipnab-archive-test");
        let paths = sandbox_paths(
            &cli_from(&["-N", "-I", "set.tgz"]),
            &Config::default(),
            std::slice::from_ref(&extracted),
            None,
        );
        assert_eq!(paths.inputs, vec![std::path::PathBuf::from("set.tgz")]);
        assert_eq!(paths.output_dirs, vec![extracted]);
        Ok(())
    }

    /// A bare output filename is written into the working directory, which is
    /// granted by a name that opens, never by the empty path.
    #[test]
    fn a_bare_output_filename_grants_the_working_directory() -> Result<(), TestError> {
        let paths = sandbox_paths(
            &cli_from(&["-N", "-O", "run.pcap"]),
            &Config::default(),
            &[],
            None,
        );
        assert_eq!(paths.output_dirs, vec![std::path::PathBuf::from(".")]);
        Ok(())
    }

    /// `--mcp-file-root` is granted as a directory to read and write, since
    /// the MCP file tools open, write and create directories in it; a run
    /// without it grants nothing for MCP.
    #[test]
    fn the_sandbox_grants_the_mcp_file_root_only_when_named() -> Result<(), TestError> {
        let root = std::path::PathBuf::from("/srv/sipnab-mcp");
        let named = cli_from(&[
            "-N",
            "-I",
            "a.pcap",
            "--mcp",
            "--mcp-file-root",
            "/srv/sipnab-mcp",
        ]);
        let paths = sandbox_paths(&named, &Config::default(), &[], None);
        assert_eq!(
            paths.output_dirs,
            vec![root.clone()],
            "the MCP file root must be writable under the sandbox"
        );
        let unnamed = cli_from(&["-N", "-I", "a.pcap", "--mcp"]);
        let paths = sandbox_paths(&unnamed, &Config::default(), &[], None);
        assert!(
            !paths.output_dirs.contains(&root) && paths.output_dirs.is_empty(),
            "nothing is granted for MCP without --mcp-file-root: {:?}",
            paths.output_dirs
        );
        Ok(())
    }

    /// The keylog and the TLS private key are read for the life of the run,
    /// so both are granted as read-only files.
    #[cfg(feature = "tls")]
    #[test]
    fn the_keylog_and_the_tls_key_are_granted_as_files_to_read() -> Result<(), TestError> {
        let cli = cli_from(&["--keylog", "keys.log", "--tls-key", "server.pem"]);
        let paths = sandbox_paths(&cli, &Config::default(), &[], None);
        for file in ["keys.log", "server.pem"] {
            assert!(
                paths.read_files.contains(&std::path::PathBuf::from(file)),
                "{file}: {:?}",
                paths.read_files
            );
        }
        Ok(())
    }

    /// The allowlist `--seccomp enforce` reads is read after the ruleset is in
    /// force, so it is granted as a file to read; without it the two
    /// controls could not run together.
    #[test]
    fn the_seccomp_allowlist_is_granted_as_a_file_to_read() -> Result<(), TestError> {
        let cli = cli_from(&["-I", "a.pcap"]);
        let list = std::path::Path::new("/etc/sipnab/seccomp.allow");
        let paths = sandbox_paths(&cli, &Config::default(), &[], Some(list));
        assert!(
            paths.read_files.contains(&list.to_path_buf()),
            "the allowlist enforce reads after the ruleset must be readable under it"
        );
        Ok(())
    }

    /// The crash directory granted is the one the panic hook writes to,
    /// resolved from the same `[crash]` section.
    #[test]
    fn the_crash_directory_granted_is_the_configured_report_directory() -> Result<(), TestError> {
        let mut config = Config::default();
        config.crash.report_dir = Some(std::path::PathBuf::from("/var/crash/sipnab"));
        let paths = sandbox_paths(&cli_from(&[]), &config, &[], None);
        assert_eq!(
            paths.crash_dir,
            Some(std::path::PathBuf::from("/var/crash/sipnab"))
        );
        Ok(())
    }

    /// Each `--sandbox` spelling reaches the mode the sandbox module models,
    /// and no flag is `Off` — the default no existing run changes under.
    #[test]
    fn each_sandbox_flag_value_maps_to_its_own_mode() -> Result<(), TestError> {
        use crate::sandbox::SandboxMode;
        assert_eq!(sandbox_mode(&cli_from(&[])), SandboxMode::Off);
        assert_eq!(
            sandbox_mode(&cli_from(&["--sandbox", "best-effort"])),
            SandboxMode::BestEffort
        );
        assert_eq!(
            sandbox_mode(&cli_from(&["--sandbox", "required"])),
            SandboxMode::Required
        );
        Ok(())
    }

    /// Each `--seccomp` spelling reaches its own mode; `enforce` is the one
    /// that can end a run, so it must never read as `log`.
    #[test]
    fn each_seccomp_flag_value_maps_to_its_own_mode() -> Result<(), TestError> {
        use crate::seccomp::SeccompMode;
        assert_eq!(seccomp_mode(&cli_from(&[])), SeccompMode::Off);
        assert_eq!(
            seccomp_mode(&cli_from(&["--seccomp", "log"])),
            SeccompMode::Log
        );
        assert_eq!(
            seccomp_mode(&cli_from(&["--seccomp", "enforce"])),
            SeccompMode::Enforce
        );
        Ok(())
    }

    // ── HEP and uprobe planning ───────────────────────────────────────

    /// Planning a HEP source with no `--hep-listen` is refused rather than
    /// resolved to a bind address nobody asked for.
    #[test]
    fn a_hep_source_with_no_listen_address_is_refused_not_defaulted() -> Result<(), TestError> {
        let err = plan_hep_source(&cli_from(&[]), &Config::default())
            .err()
            .ok_or("no -L must not plan a listener")?;
        assert_eq!(err.exit_code, 2);
        assert!(err.message.contains("--hep-listen"), "{}", err.message);
        Ok(())
    }

    /// A malformed `--hep-allow` entry is an argument error naming the entry,
    /// not an allowlist that silently admits everyone.
    #[cfg(feature = "hep")]
    #[test]
    fn a_malformed_hep_allow_entry_refuses_the_plan_and_names_it() -> Result<(), TestError> {
        let cli = cli_from(&["-N", "-L", "127.0.0.1:9060", "--hep-allow", "not-a-cidr"]);
        let err = plan(&cli, &Config::default())
            .err()
            .ok_or("a malformed CIDR must refuse the run")?;
        assert_eq!(err.exit_code, 2);
        assert!(
            err.message
                .contains("Invalid --hep-allow CIDR 'not-a-cidr'"),
            "{}",
            err.message
        );
        Ok(())
    }

    /// The reported case: a routable `-L` with no secret and no allowlist is
    /// a refused flag, exit 2, refused while the run is planned, as the
    /// REST, MCP and metrics refusals of a routable bind are. It used to be
    /// refused by the listener thread and reported as a capture that failed
    /// to open, exit 1.
    #[cfg(feature = "hep")]
    #[test]
    fn a_routable_hep_listen_is_refused_at_plan_time_with_exit_2() -> Result<(), TestError> {
        let cli = cli_from(&["-N", "-L", "0.0.0.0:9060"]);
        let err = plan(&cli, &Config::default())
            .err()
            .ok_or("an unguarded routable HEP bind must refuse the run")?;
        assert_eq!(err.exit_code, 2, "{}", err.message);
        assert!(
            err.message
                .starts_with("HEP listener refuses to start: --hep-listen 0.0.0.0:9060"),
            "{}",
            err.message
        );
        Ok(())
    }

    /// The same refusal when the listener joins a live interface in a
    /// composite (`-d lo -L ...`): one plan function builds both.
    #[cfg(feature = "hep")]
    #[test]
    fn a_routable_hep_listen_beside_a_device_is_refused_with_exit_2() -> Result<(), TestError> {
        let cli = cli_from(&["-N", "-d", "lo", "-L", "198.51.100.7:9060"]);
        let err = plan(&cli, &Config::default())
            .err()
            .ok_or("an unguarded routable HEP bind must refuse the composite")?;
        assert_eq!(err.exit_code, 2, "{}", err.message);
        assert!(
            err.message.contains("--hep-listen 198.51.100.7:9060"),
            "{}",
            err.message
        );
        Ok(())
    }

    /// A `-L` value that is not an address is a refused flag, exit 2, while
    /// the run is planned, with or without an allowlist or a secret. With
    /// one of them the value used to pass the plan and fail in the listener
    /// thread's bind (`Failed to bind HEP listener on 'x'`).
    #[cfg(feature = "hep")]
    #[test]
    fn a_hep_listen_value_that_is_not_an_address_is_refused_at_plan_time_with_exit_2()
    -> Result<(), TestError> {
        for value in ["x", "", "0", "127.0.0.1", ":9060"] {
            for guard in [
                &[][..],
                &["--hep-allow", "192.0.2.0/24"][..],
                &["--hep-auth", "example-secret"][..],
            ] {
                let mut argv = vec!["-N", "-L", value];
                argv.extend_from_slice(guard);
                let err = plan(&cli_from(&argv), &Config::default())
                    .err()
                    .ok_or_else(|| format!("{argv:?} must refuse the run"))?;
                assert_eq!(err.exit_code, 2, "{argv:?}: {}", err.message);
                assert_eq!(
                    err.message,
                    format!(
                        "HEP listener refuses to start: --hep-listen {value:?} is not an \
                         address. Give it as IP:PORT, for example 127.0.0.1:9060."
                    ),
                    "the refusal of {argv:?}"
                );
            }
        }
        Ok(())
    }

    /// A host name with a port and nothing guarding the listener is refused
    /// at plan time in words of its own. The same name with an allowlist
    /// plans.
    #[cfg(feature = "hep")]
    #[test]
    fn a_hep_listen_host_name_is_refused_unguarded_and_planned_guarded() -> Result<(), TestError> {
        let err = plan(
            &cli_from(&["-N", "-L", "collector.example.com:9060"]),
            &Config::default(),
        )
        .err()
        .ok_or("an unguarded host name must refuse the run")?;
        assert_eq!(err.exit_code, 2, "{}", err.message);
        assert!(
            err.message.starts_with(
                "HEP listener refuses to start: --hep-listen collector.example.com:9060 \
                 names a host, and sipnab does not resolve a name"
            ),
            "{}",
            err.message
        );
        plan_hep_source(
            &cli_from(&[
                "-N",
                "-L",
                "collector.example.com:9060",
                "--hep-allow",
                "192.0.2.0/24",
            ]),
            &Config::default(),
        )
        .map_err(|e| format!("a guarded host name must plan: {}", e.message))?;
        Ok(())
    }

    /// A loopback bind, and a routable one constrained by an allowlist or a
    /// shared secret, pass the plan-time check.
    #[test]
    fn a_guarded_or_loopback_hep_listen_passes_the_plan_check() -> Result<(), TestError> {
        for argv in [
            &["-N", "-L", "127.0.0.1:9060"][..],
            &["-N", "-L", "[::1]:9060"][..],
            &["-N", "-L", "0.0.0.0:9060", "--hep-allow", "192.0.2.0/24"][..],
            &["-N", "-L", "0.0.0.0:9060", "--hep-auth", "example-secret"][..],
        ] {
            plan_hep_source(&cli_from(argv), &Config::default())
                .map_err(|e| format!("{argv:?} must pass: {}", e.message))?;
        }
        Ok(())
    }

    /// `--uprobe-list` answers "what would this command probe", and
    /// `--uprobe-library` replaces discovery in the capture, so the listing
    /// lists the named libraries and not what discovery found. On 0.5.224 it
    /// ignored the flag: `--uprobe-list --uprobe-library /nonexistent/...`
    /// printed the discovered table and exited 0. A named library that does
    /// not exist is listed as MISSING and exits 1, as a listing that finds
    /// nothing does; one sipnab cannot classify without `--uprobe-symbol` is
    /// refused with the capture's own message, exit 2.
    #[cfg(all(target_os = "linux", feature = "native"))]
    #[test]
    fn uprobe_list_lists_the_named_libraries_instead_of_discovering() -> Result<(), TestError> {
        use crate::capture::uprobe::discover::{Flavor, TlsLibrary};
        let discovered = || {
            vec![TlsLibrary {
                path: std::path::PathBuf::from("/usr/lib/discovered/libssl.so.3"),
                inode: 7,
                flavor: Flavor::OpenSsl,
                pids: vec![1],
            }]
        };
        let present = "/srv/named/libssl.so.3";
        let absent = "/nonexistent/libwolfssl.so.42";
        let exists = |p: &std::path::Path| p == std::path::Path::new(present);

        let mut cli = cli_from(&["--uprobe-list"]);
        cli.tls_args.uprobe_library = vec![present.to_string()];
        let l = uprobe_listing(&cli, &discovered, &exists);
        assert_eq!(l.exit_code(), 0, "{l:?}");
        let UprobeListing::Named { rows, missing } = l else {
            return Err(format!("a named library replaces discovery: {l:?}").into());
        };
        let table = rows.join("\n");
        assert!(
            table.contains(present) && table.contains("SSL_write"),
            "the named library and the symbol the capture would probe: {table}"
        );
        assert!(
            !table.contains("/usr/lib/discovered"),
            "the discovered library is not probed: {table}"
        );
        assert!(missing.is_empty(), "{missing:?}");

        cli.tls_args.uprobe_library = vec![present.to_string(), absent.to_string()];
        let l = uprobe_listing(&cli, &discovered, &exists);
        assert_eq!(
            l.exit_code(),
            1,
            "a named library that does not exist: {l:?}"
        );
        let UprobeListing::Named { rows, missing } = l else {
            return Err(format!("{l:?}").into());
        };
        assert!(rows.join("\n").contains(&format!("{absent} (MISSING)")));
        assert_eq!(missing, [absent]);

        cli.tls_args.uprobe_library = vec!["/srv/named/libcustom.so".to_string()];
        let l = uprobe_listing(&cli, &discovered, &exists);
        assert_eq!(l.exit_code(), 2, "{l:?}");
        assert!(
            matches!(&l, UprobeListing::Refused(e) if e.contains("--uprobe-symbol")),
            "{l:?}"
        );

        // Anti-vacuity: without the flag the discovered library is listed.
        cli.tls_args.uprobe_library.clear();
        let l = uprobe_listing(&cli, &discovered, &exists);
        assert!(
            matches!(&l, UprobeListing::Discovered { rows, .. }
                if rows.join("\n").contains("/usr/lib/discovered")),
            "{l:?}"
        );
        Ok(())
    }

    /// An unknown uprobe flavor stops `--uprobe-list` with exit 2 before
    /// anything is discovered. clap admits only the known spellings, so this
    /// is the second line of the same refusal.
    #[cfg(all(target_os = "linux", feature = "native"))]
    #[test]
    fn an_unknown_uprobe_flavor_is_an_argument_error_for_the_listing() -> Result<(), TestError> {
        let mut cli = cli_from(&["--uprobe-list"]);
        cli.tls_args.uprobe_flavor = vec!["gnutls".to_string()];
        assert_eq!(uprobe_list(&cli), 2);
        Ok(())
    }

    /// The same unknown flavor refuses a `--uprobe-tls` plan, rather than
    /// probing every library as if no flavor had been named.
    #[cfg(all(target_os = "linux", feature = "native"))]
    #[test]
    fn an_unknown_uprobe_flavor_refuses_the_uprobe_plan() -> Result<(), TestError> {
        let mut cli = cli_from(&["-N", "--uprobe-tls"]);
        cli.tls_args.uprobe_flavor = vec!["gnutls".to_string()];
        let err = plan(&cli, &Config::default())
            .err()
            .ok_or("an unknown flavor must refuse the plan")?;
        assert_eq!(err.exit_code, 2);
        assert!(err.message.contains("gnutls"), "{}", err.message);
        Ok(())
    }

    // ── One-shot commands ─────────────────────────────────────────────

    /// `--strip-secrets` with nothing to read is refused with exit 1.
    #[test]
    fn strip_secrets_without_an_input_is_refused() -> Result<(), TestError> {
        assert_eq!(
            run_startup_commands(&cli_from(&["--strip-secrets", "clean.pcapng"])),
            Some(1)
        );
        Ok(())
    }

    /// The smallest pcapng a reader accepts: a Section Header Block and one
    /// Ethernet Interface Description Block, no packets, no secrets.
    fn empty_pcapng(path: &std::path::Path) -> Result<(), TestError> {
        let mut b: Vec<u8> = Vec::new();
        // SHB: type, length 28, byte-order magic, version 1.0, unknown
        // section length, length again.
        b.extend_from_slice(&0x0A0D_0D0A_u32.to_le_bytes());
        b.extend_from_slice(&28u32.to_le_bytes());
        b.extend_from_slice(&0x1A2B_3C4D_u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&(-1i64).to_le_bytes());
        b.extend_from_slice(&28u32.to_le_bytes());
        // IDB: type 1, length 20, LINKTYPE_ETHERNET, reserved, snaplen.
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&20u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&65535u32.to_le_bytes());
        b.extend_from_slice(&20u32.to_le_bytes());
        std::fs::write(path, b).map_err(|e| format!("write pcapng: {e:?}"))?;
        Ok(())
    }

    /// The anti-vacuity partner of the refusals below: the same command on a
    /// readable pcapng, with no config in the way, succeeds and writes the
    /// sanitized copy.
    #[test]
    fn strip_secrets_on_a_readable_pcapng_writes_the_copy() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let input = dir.path().join("in.pcapng");
        empty_pcapng(&input)?;
        let out = dir.path().join("clean.pcapng");
        let cli = cli_from(&[
            "--no-config",
            "-I",
            input.to_str().ok_or("utf-8 path")?,
            "--strip-secrets",
            out.to_str().ok_or("utf-8 path")?,
        ]);
        assert_eq!(run_startup_commands(&cli), Some(0));
        assert!(out.exists(), "the sanitized copy is written");
        Ok(())
    }

    /// A startup command's success line reaches its writer whatever the log
    /// filter is: the commands draw no TUI, and the line is their result.
    #[test]
    fn a_startup_command_prints_its_success_line() -> Result<(), TestError> {
        let mut out = Vec::new();
        let code = finish_startup_command_to(Ok("Stripped 1 thing: a -> b".to_string()), &mut out);
        assert_eq!(code, 0, "a successful startup command exits 0");
        assert_eq!(
            String::from_utf8(out)?,
            "Stripped 1 thing: a -> b\n",
            "the success line, once, with its newline"
        );
        Ok(())
    }

    /// A failure keeps its exit code and writes no success line.
    #[test]
    fn a_failed_startup_command_writes_no_success_line() -> Result<(), TestError> {
        let mut out = Vec::new();
        let code =
            finish_startup_command_to(Err(PlanError::new(2, "refused".to_string())), &mut out);
        assert_eq!(code, 2, "the failure's own exit code");
        assert!(out.is_empty(), "{:?}", String::from_utf8_lossy(&out));
        Ok(())
    }

    /// The `--strip-secrets` line names what it removed and where it wrote.
    #[test]
    fn the_strip_secrets_line_names_the_count_and_the_output() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let input = dir.path().join("in.pcapng");
        empty_pcapng(&input)?;
        let out = dir.path().join("clean.pcapng");
        let out_s = out.to_str().ok_or("utf-8 path")?;
        let cli = cli_from(&[
            "--no-config",
            "-I",
            input.to_str().ok_or("utf-8 path")?,
            "--strip-secrets",
            out_s,
        ]);
        let line = strip_secrets_copy(&cli, out_s).map_err(|e| e.message)?;
        assert!(
            line.starts_with("Stripped 0 Decryption Secrets Blocks (the input had none): "),
            "{line}"
        );
        assert!(line.ends_with(&format!(" -> {out_s}")), "{line}");
        Ok(())
    }

    /// A config file that does not exist stops `--strip-secrets` with the
    /// config loader's own exit code, before the capture is read -- on an
    /// input the command would otherwise strip successfully.
    #[test]
    fn strip_secrets_stops_on_a_config_file_that_does_not_exist() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let input = dir.path().join("in.pcapng");
        empty_pcapng(&input)?;
        let missing = dir.path().join("absent.toml");
        let out = dir.path().join("clean.pcapng");
        let cli = cli_from(&[
            "--config",
            missing.to_str().ok_or("utf-8 path")?,
            "-I",
            input.to_str().ok_or("utf-8 path")?,
            "--strip-secrets",
            out.to_str().ok_or("utf-8 path")?,
        ]);
        assert_eq!(run_startup_commands(&cli), Some(1));
        assert!(!out.exists(), "nothing may be written after a refusal");
        Ok(())
    }

    /// An input that does not resolve stops `--strip-secrets` with exit 1 and
    /// writes nothing.
    #[test]
    fn strip_secrets_stops_on_an_input_that_does_not_resolve() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let missing = dir.path().join("absent.pcapng");
        let out = dir.path().join("clean.pcapng");
        let cli = cli_from(&[
            "--no-config",
            "-I",
            missing.to_str().ok_or("utf-8 path")?,
            "--strip-secrets",
            out.to_str().ok_or("utf-8 path")?,
        ]);
        assert_eq!(run_startup_commands(&cli), Some(1));
        assert!(!out.exists(), "nothing may be written after a refusal");
        Ok(())
    }

    // ── Config sections load_config refuses ───────────────────────────

    /// `load_config` over a config file holding `body`.
    fn load_body(body: &str) -> Result<Result<LoadedConfig, PlanError>, TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("sipnabrc.toml");
        std::fs::write(&path, body).map_err(|e| format!("write config: {e:?}"))?;
        Ok(load_config(&cli_from(&[
            "--config",
            path.to_str().ok_or("utf-8 path")?,
        ])))
    }

    /// Assert `body` is refused with exit 1 and a message containing `needle`.
    fn assert_refused(body: &str, needle: &str) -> Result<(), TestError> {
        match load_body(body)? {
            Ok(_) => return Err(format!("config {body:?} must be refused").into()),
            Err(e) => {
                assert_eq!(e.exit_code, 1, "{body:?}");
                assert!(
                    e.message.contains(needle),
                    "{body:?}: expected {needle:?} in {:?}",
                    e.message
                );
            }
        }
        Ok(())
    }

    /// A zero `[sip]` correlation window is refused, as the flag refuses 0.
    #[test]
    fn a_zero_sip_correlation_window_in_the_config_is_refused() -> Result<(), TestError> {
        assert_refused(
            "[sip]\nleg_correlation_window_ms = 0\n",
            "leg_correlation_window_ms",
        )?;
        Ok(())
    }

    /// A zero `[security]` registration-flood threshold is refused.
    #[test]
    fn a_zero_security_reg_flood_threshold_in_the_config_is_refused() -> Result<(), TestError> {
        assert_refused(
            "[security]\nreg_flood_threshold = 0\n",
            "reg_flood_threshold",
        )?;
        Ok(())
    }

    /// A negative `[diagnosis]` threshold would report every call as broken.
    #[test]
    fn a_negative_diagnosis_threshold_in_the_config_is_refused() -> Result<(), TestError> {
        assert_refused(
            "[diagnosis]\npost_dial_delay_secs = -1.0\n",
            "post_dial_delay_secs",
        )?;
        Ok(())
    }

    /// A codec impairment at or above the E-model's ceiling is refused rather
    /// than clamped to a number the operator did not write.
    #[test]
    fn an_out_of_range_codec_impairment_in_the_config_is_refused() -> Result<(), TestError> {
        assert_refused("[media.codec_ie]\nPCMU = 1000.0\n", "[media.codec_ie] PCMU")?;
        Ok(())
    }

    /// A zero `[names]` DNS cache would evict on every insert.
    #[test]
    fn a_zero_names_dns_cache_in_the_config_is_refused() -> Result<(), TestError> {
        assert_refused("[names]\ndns_cache_entries = 0\n", "dns_cache_entries")?;
        Ok(())
    }

    /// A `[quality]` warn boundary above its bad boundary leaves no value that
    /// could ever be a warning, and the refusal says which section it is.
    #[test]
    fn an_unreachable_quality_band_in_the_config_is_refused() -> Result<(), TestError> {
        assert_refused(
            "[quality]\njitter_warn_ms = 80.0\njitter_bad_ms = 20.0\n",
            "[quality] jitter_warn_ms",
        )?;
        Ok(())
    }

    // ── The privileged keylog opener ──────────────────────────────────

    /// An ordinary keylog file is opened in the privileged window, and what
    /// it held stays readable through that handle after access to the path
    /// is gone, which is what a privilege drop does to a proxy's private
    /// keylog. Removing read permission stands in for the drop: a unit test
    /// cannot drop privileges without taking the test binary with it, so the
    /// real drop is covered by `a_keylog_only_root_can_read_is_loaded_before_the_drop`
    /// in `tests/privilege_drop_test.rs`.
    #[cfg(all(feature = "tls", unix))]
    #[test]
    fn an_ordinary_keylog_file_is_opened_while_still_privileged() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let mut file = tempfile::NamedTempFile::new().map_err(|e| format!("tempfile: {e:?}"))?;
        std::io::Write::write_all(&mut file, b"CLIENT_RANDOM aa bb\n")
            .map_err(|e| format!("write: {e:?}"))?;
        let cli = cli_from(&["--keylog", file.path().to_str().ok_or("utf-8 path")?]);
        let mut source =
            open_privileged_keylog_source(&cli).ok_or("an ordinary keylog is opened now")?;
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o000))
            .map_err(|e| format!("revoke access: {e:?}"))?;
        let lines = source.poll().map_err(|e| format!("poll: {e:?}"))?.lines;
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("restore access: {e:?}"))?;
        assert_eq!(
            lines, "CLIENT_RANDOM aa bb\n",
            "read through the held handle"
        );
        Ok(())
    }

    /// A keylog file that does not exist yields no source here; the decryptor
    /// reports it, with its cause, so the operator reads one error.
    #[cfg(feature = "tls")]
    #[test]
    fn a_missing_keylog_file_is_left_for_the_decryptor_to_report() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let missing = dir.path().join("absent.keys");
        let cli = cli_from(&["--keylog", missing.to_str().ok_or("utf-8 path")?]);
        assert!(open_privileged_keylog_source(&cli).is_none());
        Ok(())
    }

    /// A keylog FIFO is opened now, while still privileged, as a live stream
    /// — and opening it does not wait for a writer.
    #[cfg(all(feature = "tls", unix))]
    #[test]
    fn a_keylog_fifo_is_opened_as_a_live_stream_without_a_writer() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let fifo = dir.path().join("keys.fifo");
        // mkfifo(1) rather than libc::mkfifo: no `unsafe` block for a fixture.
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map_err(|e| format!("run mkfifo: {e:?}"))?;
        assert!(made.success(), "mkfifo failed: {made}");
        let cli = cli_from(&["--keylog", fifo.to_str().ok_or("utf-8 path")?]);
        let source = open_privileged_keylog_source(&cli).ok_or("a FIFO is a stream")?;
        assert!(!source.is_exhausted(), "a fresh stream has not reached EOF");
        Ok(())
    }

    /// An inherited descriptor is read as a live stream.
    #[cfg(all(feature = "tls", unix))]
    #[test]
    fn an_inherited_keylog_descriptor_is_read_as_a_live_stream() -> Result<(), TestError> {
        use std::os::fd::AsRawFd;
        let file = tempfile::tempfile().map_err(|e| format!("tempfile: {e:?}"))?;
        let mut cli = cli_from(&[]);
        cli.tls_args.keylog_fd = Some(file.as_raw_fd());
        assert!(open_privileged_keylog_source(&cli).is_some());
        Ok(())
    }

    /// A descriptor that is not open is reported and downgraded to "no
    /// stream" rather than killing a run that can still capture.
    #[cfg(all(feature = "tls", unix))]
    #[test]
    fn a_keylog_descriptor_that_is_not_open_yields_no_stream() -> Result<(), TestError> {
        let mut cli = cli_from(&[]);
        // Far beyond any open-file limit, so it cannot name a live descriptor.
        cli.tls_args.keylog_fd = Some(i32::MAX);
        assert!(open_privileged_keylog_source(&cli).is_none());
        Ok(())
    }

    // ── Token minting refusals ────────────────────────────────────────

    /// `--mint-token` with no signing key names the flags that supply one.
    #[cfg(any(feature = "api", feature = "mcp"))]
    #[test]
    fn minting_without_a_signing_key_names_the_flags_that_supply_one() -> Result<(), TestError> {
        let cli = cli_from(&["--mint-token"]);
        let err = mint_token(&cli).err().ok_or("no key, no token")?;
        // Not echoed on failure: the refusal is built beside the token TTL,
        // and CodeQL reads a panic message as a log (rust/cleartext-logging).
        assert!(
            err.contains("--api-signing-key"),
            "the refusal does not name --api-signing-key"
        );
        assert_eq!(run_mint_token(&cli), Some(2));
        Ok(())
    }

    /// A TTL of zero would mint a token that expired as it was printed.
    #[cfg(feature = "api")]
    #[test]
    fn minting_with_a_zero_ttl_is_refused() -> Result<(), TestError> {
        let cli = cli_from(&[
            "--mint-token",
            "--api-signing-key",
            "k-0123456789abcdef0123456789abcdef",
            "--api-token-ttl",
            "0",
        ]);
        assert_eq!(
            mint_token(&cli).err().ok_or("a zero TTL is refused")?,
            "token TTL must be positive, got 0"
        );
        Ok(())
    }

    /// A `fleet-report` token needs its lifetime given: a member token that
    /// expires unnoticed silences the member (OPS-01). Given, it mints; any
    /// other scope still takes the hour.
    #[cfg(feature = "api")]
    #[test]
    fn a_fleet_report_token_needs_its_lifetime_given() -> Result<(), TestError> {
        let key = crate::test_material::key_str("fleet-report-ttl");
        let base = [
            "--mint-token",
            "--api-signing-key",
            key,
            "--token-id",
            "edge-a",
        ];
        let without = cli_from(&[&base[..], &["--token-scope", "fleet-report"]].concat());
        let refusal = mint_token(&without)
            .err()
            .ok_or("a fleet-report token without --api-token-ttl is refused")?;
        assert!(
            refusal.starts_with("--token-scope fleet-report needs --api-token-ttl"),
            "the refusal names the flag: {refusal}"
        );
        let with = cli_from(
            &[
                &base[..],
                &[
                    "--token-scope",
                    "fleet-report",
                    "--api-token-ttl",
                    "7776000",
                ],
            ]
            .concat(),
        );
        let token = mint_token(&with)?;
        let exp = crate::auth::unverified_expiry(&token).ok_or("the token carries exp")?;
        let left = exp - chrono::Utc::now().timestamp();
        assert!(
            (7_775_990..=7_776_000).contains(&left),
            "the lifetime given is the one minted: {left}"
        );
        let full = mint_token(&cli_from(&base))?;
        let exp = crate::auth::unverified_expiry(&full).ok_or("the token carries exp")?;
        let left = exp - chrono::Utc::now().timestamp();
        assert!(
            (3_590..=3_600).contains(&left),
            "another scope still defaults to an hour: {left}"
        );
        Ok(())
    }

    /// `--token-members` is taken on a fleet center's reader only, and each
    /// pattern must be able to match a member id.
    #[cfg(any(feature = "api", feature = "mcp"))]
    #[test]
    fn failure_token_members_bound_only_a_fleet_centers_reader() {
        use crate::auth::{AUDIENCE_API, AUDIENCE_FLEET};
        let east = vec!["edge-*".to_string()];
        assert_eq!(
            token_members_problem(AUDIENCE_FLEET, "inventory", &east),
            Ok(()),
            "an inventory reader of a center"
        );
        assert_eq!(
            token_members_problem(AUDIENCE_API, "full", &[]),
            Ok(()),
            "no patterns, nothing to refuse"
        );
        for (audience, scope) in [
            (AUDIENCE_API, "full"),
            (AUDIENCE_FLEET, "fleet-report"),
            (AUDIENCE_FLEET, "fleet-admin"),
        ] {
            assert!(
                token_members_problem(audience, scope, &east)
                    .is_err_and(|e| e.contains("--token-audience fleet")),
                "{audience} {scope} is refused"
            );
        }
        assert!(
            token_members_problem(AUDIENCE_FLEET, "full", &["edge/a".to_string()])
                .is_err_and(|e| e.contains("--token-members: member pattern")),
            "a pattern no member id matches"
        );
    }

    /// The audience of a minted token: `fleet` for a member's and a
    /// fleet-admin's token whatever is asked, `fleet` for a center reader
    /// when asked, the key's otherwise; the mixes that name nothing are
    /// refused.
    #[cfg(any(feature = "api", feature = "mcp"))]
    #[test]
    fn success_a_fleet_centers_tokens_are_of_the_audience_fleet() {
        use crate::auth::{AUDIENCE_API, AUDIENCE_FLEET, AUDIENCE_MCP};
        /// The key's surface, `--token-audience`, the scope, and the audience or a
        /// part of the refusal.
        type Case<'a> = (&'a str, Option<&'a str>, &'a str, Result<&'a str, &'a str>);
        let cases: [Case<'_>; 14] = [
            (AUDIENCE_API, None, "fleet-report", Ok(AUDIENCE_FLEET)),
            (AUDIENCE_API, None, "fleet-admin", Ok(AUDIENCE_FLEET)),
            (AUDIENCE_API, Some("fleet"), "inventory", Ok(AUDIENCE_FLEET)),
            // The center's audit record takes an admin.
            (AUDIENCE_API, Some("fleet"), "admin", Ok(AUDIENCE_FLEET)),
            // A member's own API takes the center's drill token.
            (AUDIENCE_API, None, "fleet-drill", Ok(AUDIENCE_API)),
            (
                AUDIENCE_API,
                Some("fleet"),
                "fleet-drill",
                Err("serves no route for fleet-drill"),
            ),
            (AUDIENCE_API, None, "inventory", Ok(AUDIENCE_API)),
            (AUDIENCE_API, Some("api"), "full", Ok(AUDIENCE_API)),
            (
                AUDIENCE_API,
                Some("api"),
                "fleet-report",
                Err("its audience is fleet"),
            ),
            (
                AUDIENCE_API,
                Some("fleet"),
                "audio",
                Err("serves no route for audio"),
            ),
            // The center's own scrape.
            (AUDIENCE_API, Some("fleet"), "metrics", Ok(AUDIENCE_FLEET)),
            // Each refusal is about the flag that was given.
            (
                AUDIENCE_MCP,
                None,
                "fleet-report",
                Err("--token-scope fleet-report applies to the REST API only"),
            ),
            (
                AUDIENCE_MCP,
                Some("fleet"),
                "inventory",
                Err("not an MCP key"),
            ),
            (
                AUDIENCE_MCP,
                Some("api"),
                "full",
                Err("does not match the key"),
            ),
        ];
        for (surface, asked, scope, want) in cases {
            let got = token_audience(surface, asked, scope);
            match want {
                Ok(audience) => assert_eq!(
                    got.as_deref(),
                    Ok(audience),
                    "{surface} key, {asked:?}, {scope}"
                ),
                Err(part) => assert!(
                    got.as_ref().is_err_and(|e| e.contains(part)),
                    "{surface} key, {asked:?}, {scope}: {got:?}"
                ),
            }
        }
    }

    // ── The two-clocks notice ─────────────────────────────────────────

    /// A HEP listener as a composite member.
    fn hep_member(bind: &str) -> CaptureSource {
        CaptureSource::Hep {
            bind_addr: bind.to_string(),
            #[cfg(feature = "hep")]
            allowlist: Vec::new(),
            rate_limit: 0,
            per_peer_rate_limit: 0,
            max_tracked_peers: crate::cli::Cli::DEFAULT_MAX_TRACKED_PEERS,
            auth_key: None,
            #[cfg(feature = "hep")]
            auth_mode: crate::cli::HepAuthMode::default(),
            #[cfg(feature = "hep")]
            hmac_window_secs: crate::capture::hep::DEFAULT_HMAC_WINDOW_SECS,
            #[cfg(feature = "hep")]
            listen_transport: crate::cli::HepTransport::default(),
            #[cfg(feature = "hep")]
            tls_cert: None,
            #[cfg(feature = "hep")]
            tls_key: None,
            #[cfg(feature = "hep")]
            silence_warn_after: crate::capture::hep_roster::HEP_IDLE_WARN_AFTER,
        }
    }

    /// Two HEP members take every timestamp from remote senders: one kind of
    /// clock, so there is no mixing to warn about.
    #[test]
    fn a_composite_of_hep_listeners_alone_mixes_no_clocks() -> Result<(), TestError> {
        let both = CaptureSource::Composite(vec![
            hep_member("127.0.0.1:19060"),
            hep_member("127.0.0.1:19061"),
        ]);
        assert_eq!(two_clocks_warning(Some(&both)), None);
        Ok(())
    }

    /// Two local interfaces share this host's kernel clock, so they mix
    /// nothing either.
    #[test]
    fn a_composite_of_local_interfaces_alone_mixes_no_clocks() -> Result<(), TestError> {
        let both = CaptureSource::Composite(vec![
            CaptureSource::Live {
                device: "eth0".into(),
            },
            CaptureSource::Live {
                device: "eth1".into(),
            },
        ]);
        assert_eq!(two_clocks_warning(Some(&both)), None);
        Ok(())
    }
}

/// The decisions `plan`, `launch` and the startup commands were split into,
/// each driven on its own.
#[cfg(test)]
mod decision_tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A CLI parsed from `args`, `sipnab` included as argv[0], headless.
    fn cli_from(args: &[&str]) -> Cli {
        let mut argv = vec!["sipnab", "-N"];
        argv.extend_from_slice(args);
        Cli::parse_from_args(argv)
    }

    /// A real capture, for the `-I` paths that resolve their input.
    const FIXTURE_FILE: &str = "tests/pcap-samples/sip-rtp-g711.pcap";
    /// A second real capture.
    const OTHER_FIXTURE: &str = "tests/fixtures/sip_call.pcap";

    /// The plan's error, failing the test when the plan was accepted.
    fn plan_error(cli: &Cli, config: &Config) -> Result<PlanError, TestError> {
        Ok(plan(cli, config)
            .err()
            .ok_or("the plan was expected to be refused")?)
    }

    // ── plan ───────────────────────────────────────────────────────────

    /// `--vcon-out` naming the capture it summarizes is refused before
    /// anything is written.
    #[test]
    fn a_vcon_out_naming_the_input_is_refused() -> Result<(), TestError> {
        let mut cli = cli_from(&["-I", FIXTURE_FILE]);
        cli.output_args.vcon_out = Some(FIXTURE_FILE.into());
        let e = plan_error(&cli, &Config::default())?;
        assert_eq!(e.exit_code, 2);
        assert!(e.message.contains("--vcon-out"), "{}", e.message);
        Ok(())
    }

    // ── The web console without the REST API (CONSOLE-FLAG-WITHOUT-API) ──

    /// The whole refusal, as `docs/errors.md` lists it.
    const CONSOLE_WITHOUT_API: &str = "--api-console needs the REST API, and this run does \
         not start one. Add --api ADDR (for example --api 127.0.0.1:8080), or remove --api-console";

    /// A config whose `[api] console` is `value`.
    fn console_key(value: bool) -> Config {
        let mut config = Config::default();
        config.api.console = Some(value);
        config
    }

    /// `--api-console` with no `--api` is refused with exit 2 and the one
    /// message, which names both flags and what to add.
    #[cfg(feature = "api")]
    #[test]
    fn the_console_flag_without_the_api_is_refused_with_exit_2() -> Result<(), TestError> {
        for flag in ["--api-console", "--api-console=true"] {
            let e = plan_error(&cli_from(&["-I", FIXTURE_FILE, flag]), &Config::default())?;
            assert_eq!(e.exit_code, 2, "{flag}");
            assert_eq!(e.message, CONSOLE_WITHOUT_API, "{flag}");
        }
        for part in ["--api-console", "Add --api ADDR", "remove --api-console"] {
            assert!(CONSOLE_WITHOUT_API.contains(part), "{part}");
        }
        Ok(())
    }

    /// `[api] console = true` alone is planned, on a file and on a live
    /// source: the key says to serve the console whenever the API is on, and
    /// with the API off it is unused, as `[api] allowed_hosts` is.
    #[test]
    fn the_console_key_without_the_api_is_planned() -> Result<(), TestError> {
        for source in [&["-I", FIXTURE_FILE][..], &["-d", "eth0"]] {
            plan(&cli_from(source), &console_key(true))
                .map_err(|e| format!("{source:?}: {e:?}"))?;
        }
        Ok(())
    }

    /// The flag beside the key: the command line asked for it, exit 2, also
    /// over a key that says off.
    #[cfg(feature = "api")]
    #[test]
    fn the_console_flag_over_either_key_value_is_refused_with_exit_2() -> Result<(), TestError> {
        for key in [true, false] {
            let cli = cli_from(&["-I", FIXTURE_FILE, "--api-console"]);
            let e = plan_error(&cli, &console_key(key))?;
            assert_eq!(e.exit_code, 2, "[api] console = {key}");
            assert_eq!(
                e.message, CONSOLE_WITHOUT_API,
                "the refusal names both settings and what to add"
            );
        }
        Ok(())
    }

    /// A live source is refused as a file is: the check does not depend on
    /// where the packets come from.
    #[cfg(feature = "api")]
    #[test]
    fn the_console_without_the_api_is_refused_on_a_live_source() -> Result<(), TestError> {
        let e = plan_error(
            &cli_from(&["-d", "eth0", "--api-console"]),
            &Config::default(),
        )?;
        assert_eq!(
            (e.exit_code, e.message.as_str()),
            (2, CONSOLE_WITHOUT_API),
            "exit code 2 and the whole refusal"
        );
        Ok(())
    }

    /// With the terminal UI (no `-N`) the refusal is the same.
    #[cfg(feature = "api")]
    #[test]
    fn the_console_without_the_api_is_refused_with_the_terminal_ui() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-I", FIXTURE_FILE, "--api-console"]);
        let e = plan_error(&cli, &Config::default())?;
        assert_eq!(
            (e.exit_code, e.message.as_str()),
            (2, CONSOLE_WITHOUT_API),
            "exit code 2 and the whole refusal"
        );
        Ok(())
    }

    /// Nothing is refused when the console is off, or when `--api` is given.
    #[test]
    fn a_console_that_is_off_or_has_its_api_is_planned() -> Result<(), TestError> {
        // (arguments after `-I <file>`, [api] console)
        let cases: [(&[&str], Option<bool>); 8] = [
            (&[], None),
            (&[], Some(false)),
            (&["--api-console=false"], None),
            (&[], Some(true)),
            (&["--api-console=false"], Some(true)),
            (&["--api", "127.0.0.1:0"], Some(true)),
            (&["--api", "127.0.0.1:0", "--api-console"], None),
            (&["--api", "127.0.0.1:0", "--api-console"], Some(false)),
        ];
        for (args, key) in cases {
            let mut argv = vec!["-I", FIXTURE_FILE];
            argv.extend_from_slice(args);
            let mut config = Config::default();
            config.api.console = key;
            plan(&cli_from(&argv), &config)
                .map_err(|e| format!("{args:?} with [api] console = {key:?}: {e:?}"))?;
        }
        Ok(())
    }

    /// In a build without the `api` feature the plan does not refuse
    /// `--api-console`, and the launch check refuses it as a flag of a
    /// missing feature, as it refuses `--api`. The four tests above that
    /// expect the plan's refusal are for builds with the feature.
    #[cfg(not(feature = "api"))]
    #[test]
    fn this_build_without_the_api_refuses_the_flag_as_a_missing_feature() -> Result<(), TestError> {
        let cli = cli_from(&["-I", FIXTURE_FILE, "--api-console"]);
        plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert_eq!(
            uncompiled_flag(&cli, &Config::default(), Compiled::THIS_BUILD),
            Some("--api-console requires the 'api' feature (not compiled in)"),
            "the launch check names the missing feature"
        );
        Ok(())
    }

    /// A build without the `api` feature has no API to add, so this refusal
    /// is not the one it gives: `--api-console` is refused there as a flag of
    /// a missing feature.
    #[test]
    fn a_build_without_the_api_gives_the_feature_refusal_not_this_one() -> Result<(), TestError> {
        let cli = cli_from(&["-I", FIXTURE_FILE, "--api-console"]);
        assert!(
            console_without_api(&cli, false).is_ok(),
            "a build with no api feature leaves the flag to the feature refusal"
        );
        let e = console_without_api(&cli, true)
            .err()
            .ok_or("a build with the api feature refuses it")?;
        assert_eq!(
            (e.exit_code, e.message.as_str()),
            (2, CONSOLE_WITHOUT_API),
            "exit code 2 and the whole refusal"
        );
        Ok(())
    }

    /// The generated filter records that it was generated; an operator's
    /// expression does not.
    #[test]
    fn only_the_generated_filter_is_marked_generated() -> Result<(), TestError> {
        let generated = plan(&cli_from(&["-d", "eth0"]), &Config::default())
            .map_err(|e| format!("plan: {e:?}"))?;
        assert!(generated.capture_config.bpf_filter_generated);
        let explicit = plan(
            &cli_from(&["-d", "eth0", "udp port 5060"]),
            &Config::default(),
        )
        .map_err(|e| format!("plan: {e:?}"))?;
        assert!(!explicit.capture_config.bpf_filter_generated);
        Ok(())
    }

    /// `[filter] from` arms the matcher when `--from` is not given.
    #[test]
    fn the_config_from_pattern_reaches_the_matcher() -> Result<(), TestError> {
        let cli = cli_from(&["-I", FIXTURE_FILE]);
        let plain = plan(&cli, &Config::default()).map_err(|e| format!("plan: {e:?}"))?;
        assert!(!plain.matcher.is_active(), "nothing asked for a match");
        let mut config = Config::default();
        config.filter.from = Some("alice".to_string());
        let p = plan(&cli, &config).map_err(|e| format!("plan: {e:?}"))?;
        assert!(
            p.matcher.is_active(),
            "the config's from pattern must apply"
        );
        Ok(())
    }

    /// The offline kill refusal names the flags the operator actually typed.
    #[test]
    fn the_kill_refusal_names_the_flags_given() -> Result<(), TestError> {
        assert_eq!(
            kill_flags_named(&cli_from(&["--kill-scanner"])),
            "--kill-scanner"
        );
        assert_eq!(
            kill_flags_named(&cli_from(&["-K", "10.0.0.1"])),
            "-K/--kill-target"
        );
        assert_eq!(
            kill_flags_named(&cli_from(&["--kill-scanner", "-K", "10.0.0.1"])),
            "--kill-scanner / -K"
        );
        Ok(())
    }

    /// `--capture-tunnels` beside an explicit filter is reported as ignored;
    /// without tunnel ports there is nothing to report.
    #[test]
    fn tunnel_ports_beside_an_explicit_filter_are_reported_ignored() -> Result<(), TestError> {
        assert_eq!(tunnel_ports_ignored_notice(&[]), None);
        let msg = tunnel_ports_ignored_notice(&[4789]).ok_or("reported")?;
        assert!(msg.contains("--capture-tunnels is ignored"), "{msg}");
        Ok(())
    }

    /// Every degraded-run warning that applies reaches the list `plan` logs.
    #[test]
    fn the_degraded_run_warnings_include_each_that_applies() -> Result<(), TestError> {
        let config = Config::default();
        let mut cli = cli_from(&["-d", "eth0", "--snaplen", "262", "-O", "out.pcap"]);
        cli.mcp_args.mcp = true;
        cli.mcp_args.retain_audio = true;
        let warnings = degraded_run_warnings(&cli, &config);
        let truncation = snaplen_truncation_warning(&cli, &config).ok_or("applies")?;
        let retention = snaplen_audio_retention_warning(&cli, &config).ok_or("applies")?;
        assert!(warnings.contains(&truncation), "{warnings:?}");
        assert!(warnings.contains(&retention), "{warnings:?}");
        assert!(degraded_run_warnings(&cli_from(&["-d", "eth0"]), &config).is_empty());
        Ok(())
    }

    /// The `--cores` refusal lists every per-message output asked for.
    /// A run that opens its whole set before it confines itself holds one
    /// descriptor per file beside its own, and a set that fits under the soft
    /// limit with that room, exactly or with some to spare, changes nothing.
    #[test]
    fn a_set_that_fits_under_the_soft_limit_changes_nothing() {
        assert_eq!(
            set_fd_budget(10, 1024, 4096),
            SetFdBudget::Fits,
            "a small set fits"
        );
        assert_eq!(
            set_fd_budget(1024 - SET_FD_RESERVE, 1024, 4096),
            SetFdBudget::Fits,
            "exactly the soft limit fits"
        );
    }

    /// One file more than the soft limit holds raises it to what the set
    /// needs, and no further.
    #[test]
    fn a_set_one_over_the_soft_limit_raises_it_to_what_it_needs() {
        assert_eq!(
            set_fd_budget(1024 - SET_FD_RESERVE + 1, 1024, 4096),
            SetFdBudget::RaiseSoftTo(1025),
            "the soft limit rises by the one descriptor missing"
        );
    }

    /// A set that needs the whole hard limit raises the soft limit to it.
    #[test]
    fn a_set_that_needs_the_whole_hard_limit_raises_the_soft_one_to_it() {
        assert_eq!(
            set_fd_budget(4096 - SET_FD_RESERVE, 1024, 4096),
            SetFdBudget::RaiseSoftTo(4096),
            "exactly the hard limit fits"
        );
    }

    /// One file more than the hard limit holds is refused, naming the set
    /// and the limit, and how to change either.
    #[test]
    fn a_set_one_over_the_hard_limit_is_refused_naming_the_set_and_the_limit()
    -> Result<(), TestError> {
        let SetFdBudget::Refuse(msg) = set_fd_budget(4096 - SET_FD_RESERVE + 1, 1024, 4096) else {
            return Err("one file over the hard limit must be refused".into());
        };
        assert!(
            msg.contains("4033 input file(s)")
                && msg.contains("4096 open files")
                && msg.contains("ulimit -n"),
            "{msg}"
        );
        Ok(())
    }

    /// A set so large that its count plus the reserve does not fit in a
    /// `usize` is refused, not wrapped round to a small number that fits.
    #[test]
    fn a_set_whose_count_overflows_is_refused_not_wrapped() -> Result<(), TestError> {
        let budget = set_fd_budget(usize::MAX, u64::MAX - 1, u64::MAX - 1);
        let SetFdBudget::Refuse(msg) = budget else {
            return Err("a set of usize::MAX files must be refused".into());
        };
        assert!(
            msg.contains(&format!("{} input file(s)", usize::MAX)),
            "{msg}"
        );
        Ok(())
    }

    /// A hard limit below the descriptors sipnab keeps for itself refuses
    /// even a set of one file.
    #[test]
    fn a_hard_limit_below_the_reserve_refuses_a_set_of_one() -> Result<(), TestError> {
        let hard = u64::try_from(SET_FD_RESERVE)? - 1;
        let SetFdBudget::Refuse(msg) = set_fd_budget(1, hard, hard) else {
            return Err("one file cannot fit under a hard limit below the reserve".into());
        };
        assert!(
            msg.contains("1 input file(s)") && msg.contains(&format!("{hard} open files")),
            "{msg}"
        );
        Ok(())
    }

    /// The input's pcapng metadata is read before the confinement only by a
    /// batch run that opened its set up front.
    #[test]
    fn input_metadata_is_read_in_advance_only_by_a_confined_batch_run() {
        assert_eq!(
            reads_input_metadata_before_confinement(true, &RunMode::Batch),
            cfg!(feature = "tls"),
            "a batch run that confines itself reads the embedded secrets first, \
             in a build that decrypts TLS; a build without `tls` has no use for them"
        );
        assert!(
            !reads_input_metadata_before_confinement(false, &RunMode::Batch),
            "a run that keeps its credentials reads them by path"
        );
        #[cfg(feature = "tui")]
        assert!(
            !reads_input_metadata_before_confinement(true, &RunMode::Tui),
            "the TUI does not read them"
        );
        assert!(
            !reads_input_metadata_before_confinement(true, &RunMode::CoresFile),
            "nor does --cores, which decrypts no TLS"
        );
    }

    /// A set is opened up front exactly when the run will drop privileges or
    /// chroot once its source is open.
    #[test]
    fn a_set_is_opened_up_front_only_when_the_run_drops_or_chroots() {
        assert!(opens_set_up_front(true, false), "a drop");
        assert!(opens_set_up_front(false, true), "a chroot");
        assert!(opens_set_up_front(true, true), "both");
        assert!(!opens_set_up_front(false, false), "neither");
    }

    #[test]
    fn cores_lists_each_output_it_cannot_produce() -> Result<(), TestError> {
        let cli = cli_from(&[
            "--cores",
            "4",
            "-I",
            FIXTURE_FILE,
            "--json",
            "--text-dump",
            "-O",
            "o.pcap",
        ]);
        let config = Config::default();
        assert_eq!(
            cores_unsupported_flags(&cli, &config),
            vec!["--json", "--text-dump", "-O/--output"]
        );
        let single = cli_from(&["--cores", "1", "-I", FIXTURE_FILE, "--json"]);
        assert!(cores_unsupported_flags(&single, &config).is_empty());
        Ok(())
    }

    /// `--json` formats a query flag's answer, which the parallel reader
    /// prints, so beside an active query it is carried out and not refused;
    /// without one it still names the per-message stream it would ask for.
    #[test]
    fn cores_carries_out_json_for_a_query_answer() {
        let config = Config::default();
        let query = cli_from(&["--cores", "2", "-I", FIXTURE_FILE, "--timeline", "--json"]);
        assert!(cores_unsupported_flags(&query, &config).is_empty());
        let pretty = cli_from(&[
            "--cores",
            "2",
            "-I",
            FIXTURE_FILE,
            "--timeline",
            "--json-pretty",
        ]);
        assert!(cores_unsupported_flags(&pretty, &config).is_empty());
        let report = cli_from(&["--cores", "2", "-I", FIXTURE_FILE, "--report", "--json"]);
        assert_eq!(cores_unsupported_flags(&report, &config), vec!["--json"]);
    }

    /// Every whole-capture view counts as asking for one; a run naming none,
    /// with no export rule and no active query flag, is refused.
    #[test]
    fn a_cores_run_must_ask_for_a_view() {
        let base = ["--cores", "2", "-I", FIXTURE_FILE];
        let with = |extra: &[&str]| {
            let mut argv = base.to_vec();
            argv.extend_from_slice(extra);
            cli_from(&argv)
        };
        assert!(!cores_asks_for_a_view(&with(&[]), false), "no view");
        for view in [
            &["--report"][..],
            &["--json-dialogs"],
            &["--stun"],
            &["--json-stun"],
            &["--analyze"],
            &["--json-analyze"],
            &["--yang-analyze"],
            &["--call-report", "x"],
            &["--export-vcon", "x"],
            &[
                "--export-vcon-when",
                "method == INVITE",
                "--export-vcon-dir",
                "v",
            ],
            &["--lint"],
        ] {
            assert!(cores_asks_for_a_view(&with(view), false), "{view:?}");
        }
        assert!(cores_asks_for_a_view(&with(&[]), true), "export rule");
        let mut query = with(&[]);
        query.test_one_shots.push(crate::cli::OneShot {
            name: "--test-query",
            active: true,
            implies_no_tui: true,
            owns_stdout: true,
        });
        assert!(cores_asks_for_a_view(&query, false), "active query flag");
        let single = cli_from(&["--cores", "1", "-I", FIXTURE_FILE]);
        assert!(cores_asks_for_a_view(&single, false), "--cores 1");
    }

    /// The capacity check accepts exactly enough slots and names HEP senders
    /// only when there are any.
    #[test]
    fn capture_source_capacity_is_checked_at_the_boundary() -> Result<(), TestError> {
        assert_eq!(capture_source_capacity_refusal(3, 1, 2), None);
        let msg = capture_source_capacity_refusal(2, 1, 2).ok_or("one short")?;
        assert!(msg.contains("can have 3"), "{msg}");
        assert!(msg.contains("HEP senders"), "{msg}");
        let msg = capture_source_capacity_refusal(1, 2, 0).ok_or("one short")?;
        assert!(!msg.contains("HEP senders"), "{msg}");
        Ok(())
    }

    // ── launch ─────────────────────────────────────────────────────────

    /// Each source of key material counts, `--keylog-fd` included.
    #[test]
    fn every_key_source_counts_as_decryption_keys() -> Result<(), TestError> {
        assert!(!has_decrypt_keys(&cli_from(&[])));
        let mut cli = cli_from(&[]);
        cli.tls_args.keylog_fd = Some(3);
        assert!(has_decrypt_keys(&cli), "--keylog-fd carries secrets too");
        assert!(has_decrypt_keys(&cli_from(&["--keylog", "k.log"])));
        Ok(())
    }

    /// `--allow-coredump` leaves the process dumpable; without it the process
    /// is made undumpable.
    ///
    /// Drives the core-dump step alone. `protect_key_material` also calls
    /// `mlockall(MCL_CURRENT | MCL_FUTURE)`, which in a test would pin every
    /// page of the whole test process for the rest of the run and leave
    /// `privilege::tests::locking_key_memory_pins_pages_the_kernel_reports`
    /// measuring a process that was already locked.
    #[cfg(target_os = "linux")]
    #[test]
    fn core_dumps_are_disabled_unless_allowed() -> Result<(), TestError> {
        use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::Dumpable)?;
        apply_core_dump_policy(true).map_err(|e| format!("allowed: {e:?}"))?;
        assert_eq!(
            dumpable_behavior()?,
            DumpableBehavior::Dumpable,
            "--allow-coredump must leave core dumps on"
        );
        apply_core_dump_policy(false).map_err(|e| format!("disabled: {e:?}"))?;
        assert_eq!(
            dumpable_behavior()?,
            DumpableBehavior::NotDumpable,
            "key material must make the process undumpable"
        );
        set_dumpable_behavior(DumpableBehavior::Dumpable)?;
        Ok(())
    }

    /// `--kill-spoof raw` refuses the run when the raw socket cannot be
    /// opened, and returns the socket when it can; it never falls back.
    #[test]
    fn kill_spoof_raw_never_falls_back_to_no_socket() -> Result<(), TestError> {
        let cli = cli_from(&["--kill-spoof", "raw"]);
        let permit = TransmitPermit::for_source(&CaptureSource::Live {
            device: "lo".into(),
        })
        .ok_or("a live source holds a permit")?;
        match open_raw_kill_socket(&cli, &permit) {
            Ok(sock) => assert!(sock.is_some(), "raw mode must not run without its socket"),
            Err(e) => {
                assert_eq!(e.exit_code, 1);
                assert!(e.message.contains("--kill-spoof raw"), "{}", e.message);
            }
        }
        let ephemeral = cli_from(&["--kill-spoof", "ephemeral"]);
        assert!(matches!(
            open_raw_kill_socket(&ephemeral, &permit),
            Ok(None)
        ));
        Ok(())
    }

    /// A `/proc/self/status` with the given `NoNewPrivs` and `CapBnd` lines.
    fn status(no_new_privs: &str, cap_bnd: &str) -> String {
        format!(
            "Name:\tsipnab\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
             CapEff:\t0000000000000000\nCapBnd:\t{cap_bnd}\nCapAmb:\t0000000000000000\n\
             NoNewPrivs:\t{no_new_privs}\nSeccomp:\t0\n"
        )
    }

    /// The bounding set of an unconfined process: every capability.
    const FULL_BOUNDING: &str = "000001ffffffffff";

    /// Docker's default bounding set with `NET_RAW` (bit 13) dropped, as
    /// `--cap-drop=NET_RAW` leaves it. Docker never grants `NET_ADMIN`
    /// (bit 12) by default, so neither capture capability is in it.
    const NO_NET_RAW: &str = "00000000a80405fb";

    fn eth0() -> CaptureSource {
        CaptureSource::Live {
            device: "eth0".into(),
        }
    }

    /// The reported case: under systemd `NoNewPrivileges=yes` the hint names
    /// NoNewPrivs and the unit's `AmbientCapabilities=`, and no longer
    /// suggests `--setup-caps`, `sudo` or `setcap`, which cannot take effect.
    #[test]
    fn a_permission_hint_under_no_new_privs_names_it() {
        let env = CaptureEnvironment::from_status(Some(&status("1", FULL_BOUNDING)), None);
        assert!(env.no_new_privs, "NoNewPrivs: 1 is read as set: {env:?}");
        let msg = capture_open_failure_in("Operation not permitted", &eth0(), &env);
        assert!(msg.starts_with("Permission denied on 'eth0'"), "{msg}");
        assert!(msg.contains("NoNewPrivs"), "{msg}");
        assert!(
            msg.contains("AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN"),
            "{msg}"
        );
        for absent in ["\n  sipnab --setup-caps", "sudo sipnab", "sudo setcap"] {
            assert!(!msg.contains(absent), "{absent} cannot help here: {msg}");
        }
    }

    fn tls_probes() -> CaptureSource {
        CaptureSource::Uprobe {
            targets: Vec::new(),
            backend: capture::UprobeBackend::Tracefs,
        }
    }

    /// Attaching a probe needs root. `--setup-caps` and `setcap` grant
    /// `cap_net_raw` and `cap_net_admin`, the rights for an interface capture,
    /// so the hint for a `--uprobe-tls` run names root and offers neither.
    #[test]
    fn a_permission_hint_for_tls_probes_names_root_and_not_setup_caps() {
        let msg = capture_open_failure_in(
            "Permission denied (os error 13)",
            &tls_probes(),
            &CaptureEnvironment::default(),
        );
        assert!(
            msg.starts_with("Permission denied attaching TLS probes (--uprobe-tls)."),
            "{msg}"
        );
        assert!(msg.contains("needs root"), "{msg}");
        assert!(msg.contains("\n  sudo sipnab"), "{msg}");
        for absent in [
            "\n  sipnab --setup-caps",
            "sudo setcap",
            "re-run without sudo",
        ] {
            assert!(!msg.contains(absent), "{absent} cannot help here: {msg}");
        }
        assert!(
            msg.contains("--setup-caps") && msg.contains("do not cover"),
            "say why the capture capabilities are not the remedy: {msg}"
        );
    }

    /// Under NoNewPrivs `sudo` cannot take effect, so the hint for TLS probes
    /// says to start the process as root and does not offer `sudo`.
    #[test]
    fn a_permission_hint_for_tls_probes_under_no_new_privs_drops_sudo() {
        let env = CaptureEnvironment::from_status(Some(&status("1", FULL_BOUNDING)), None);
        let msg = capture_open_failure_in("Operation not permitted", &tls_probes(), &env);
        assert!(
            msg.starts_with("Permission denied attaching TLS probes (--uprobe-tls)."),
            "{msg}"
        );
        assert!(msg.contains("NoNewPrivs"), "{msg}");
        assert!(msg.contains("Start the process as root"), "{msg}");
        for absent in ["sudo sipnab", "AmbientCapabilities=CAP_NET_RAW"] {
            assert!(!msg.contains(absent), "{absent} cannot help here: {msg}");
        }
    }

    /// A failure of a `--uprobe-tls` run that is not a permission error is
    /// reported as it came, as for every other source.
    #[test]
    fn a_tls_probe_failure_that_is_not_permission_is_reported_as_it_came() {
        assert_eq!(
            capture_open_failure_in(
                "no TLS library is mapped",
                &tls_probes(),
                &CaptureEnvironment::default()
            ),
            "Capture source failed to open: no TLS library is mapped",
            "only a permission error gets the root hint"
        );
    }

    /// The hint for an interface is the one before: TLS probes changed only
    /// their own message.
    #[test]
    fn a_permission_hint_for_an_interface_still_offers_setup_caps() {
        let msg = capture_open_failure_in(
            "Operation not permitted",
            &eth0(),
            &CaptureEnvironment::default(),
        );
        assert!(msg.starts_with("Permission denied on 'eth0'"), "{msg}");
        assert!(msg.contains("\n  sipnab --setup-caps"), "{msg}");
        assert!(!msg.contains("TLS probes"), "{msg}");
    }

    /// `NoNewPrivs: 0` is not the cause: the hint stays the one that works.
    #[test]
    fn a_permission_hint_with_no_new_privs_clear_keeps_setup_caps() {
        let env = CaptureEnvironment::from_status(Some(&status("0", FULL_BOUNDING)), None);
        assert_eq!(
            env,
            CaptureEnvironment::default(),
            "NoNewPrivs: 0 and a full bounding set name no cause"
        );
        let msg = capture_open_failure_in("Operation not permitted", &eth0(), &env);
        assert!(msg.contains("sipnab --setup-caps"), "{msg}");
        assert!(
            msg.contains("sudo setcap cap_net_raw,cap_net_admin+ep"),
            "{msg}"
        );
        assert!(!msg.contains("NoNewPrivs"), "{msg}");
    }

    /// A bounding set without `CAP_NET_RAW` names it and says where to add
    /// it; nothing inside the process can gain it, so no `setcap` or `sudo`.
    #[test]
    fn a_permission_hint_names_a_bounding_set_without_net_raw() {
        let env = CaptureEnvironment::from_status(Some(&status("0", NO_NET_RAW)), None);
        assert!(
            env.net_raw_outside_bounding,
            "bit 13 is missing from CapBnd: {env:?}"
        );
        let msg = capture_open_failure_in("Operation not permitted", &eth0(), &env);
        assert!(
            msg.contains("CAP_NET_RAW is not in this process's capability bounding set"),
            "{msg}"
        );
        assert!(msg.contains("--cap-add=NET_RAW"), "{msg}");
        assert!(msg.contains("CapabilityBoundingSet="), "{msg}");
        for absent in ["\n  sipnab --setup-caps", "sudo sipnab", "sudo setcap"] {
            assert!(!msg.contains(absent), "{absent} cannot help here: {msg}");
        }
    }

    /// Docker's default bounding set: `CAP_NET_RAW` in, `CAP_NET_ADMIN` out.
    const DOCKER_DEFAULT: &str = "00000000a80425fb";

    /// Boundary, measured: in a default Docker container root captures on
    /// `lo` without `CAP_NET_ADMIN`, so a non-root user's refusal there is
    /// the container hint (`--user root`), not a bounding-set one.
    #[test]
    fn a_bounding_set_without_net_admin_alone_is_no_cause() {
        let env = CaptureEnvironment::from_status(
            Some(&status("0", DOCKER_DEFAULT)),
            Some("/.dockerenv".into()),
        );
        assert!(!env.net_raw_outside_bounding, "{env:?}");
        let msg = capture_open_failure_in("Operation not permitted", &eth0(), &env);
        assert!(!msg.contains("bounding set"), "{msg}");
        assert!(msg.contains("docker run --user root"), "{msg}");
    }

    /// Both causes at once are both named, the bounding set first.
    #[test]
    fn a_permission_hint_names_both_causes() {
        let env = CaptureEnvironment::from_status(
            Some(&status("1", NO_NET_RAW)),
            Some("/.dockerenv".into()),
        );
        let msg = capture_open_failure_in("Operation not permitted", &eth0(), &env);
        let bounding = msg.find("bounding set").unwrap_or(usize::MAX);
        let nnp = msg.find("NoNewPrivs").unwrap_or(usize::MAX);
        assert!(bounding < nnp && nnp != usize::MAX, "{msg}");
        assert!(msg.contains("/.dockerenv"), "names the container: {msg}");
    }

    /// In a container whose bounding set holds `CAP_NET_RAW`, the hint
    /// says so and names the container-side grant: root, with the capabilities.
    #[test]
    fn a_permission_hint_in_a_container_names_the_container() {
        let env = CaptureEnvironment::from_status(
            Some(&status("0", FULL_BOUNDING)),
            Some("container=podman".into()),
        );
        let msg = capture_open_failure_in("Operation not permitted", &eth0(), &env);
        assert!(msg.contains("container (container=podman)"), "{msg}");
        assert!(
            msg.contains("--cap-add=NET_RAW --cap-add=NET_ADMIN"),
            "{msg}"
        );
        assert!(!msg.contains("sudo sipnab"), "{msg}");
    }

    /// The container hint says why `--cap-add` did not reach the user (the
    /// binary carries no file capabilities) and no longer says a non-root
    /// user never gets capabilities: the sipnab image's user does (OPS-4).
    #[test]
    fn the_container_hint_names_file_capabilities_not_an_impossibility() {
        let env = CaptureEnvironment::from_status(
            Some(&status("0", DOCKER_DEFAULT)),
            Some("/.dockerenv".into()),
        );
        let msg = capture_open_failure_in("Operation not permitted", &eth0(), &env);
        assert!(msg.contains("file capabilities"), "says why: {msg}");
        assert!(
            msg.contains(crate::privilege::CAPTURE_CAP_NAMES),
            "names the capabilities the binary needs: {msg}"
        );
        assert!(
            !msg.contains("gets no capabilities even with"),
            "the image's non-root user captures with --cap-add: {msg}"
        );
        assert!(
            msg.contains("docker run --user root --cap-add=NET_RAW --cap-add=NET_ADMIN"),
            "root with the capabilities still works: {msg}"
        );
    }

    /// An unreadable status (no `/proc`) or a malformed `CapBnd` claims no
    /// cause: the hint is the general one rather than a guess.
    #[test]
    fn an_unreadable_status_claims_no_cause() {
        assert_eq!(
            CaptureEnvironment::from_status(None, None),
            CaptureEnvironment::default(),
            "no status claims no cause"
        );
        let garbled = CaptureEnvironment::from_status(Some(&status("x", "zz")), None);
        assert_eq!(
            garbled,
            CaptureEnvironment::default(),
            "a status that does not parse claims no cause"
        );
        let msg = capture_open_failure_in("Operation not permitted", &eth0(), &garbled);
        assert!(msg.contains("sipnab --setup-caps"), "{msg}");
    }

    /// Each container marker is recognized; an empty `container` variable
    /// and no marker at all are not a container.
    #[test]
    fn container_markers_are_recognized() {
        use std::ffi::OsStr;
        assert_eq!(
            container_marker(true, false, None).as_deref(),
            Some("/.dockerenv"),
            "/.dockerenv marks Docker"
        );
        assert_eq!(
            container_marker(false, true, None).as_deref(),
            Some("/run/.containerenv"),
            "/run/.containerenv marks Podman"
        );
        assert_eq!(
            container_marker(false, false, Some(OsStr::new("lxc"))).as_deref(),
            Some("container=lxc"),
            "the container variable is named with its value"
        );
        assert_eq!(
            container_marker(false, false, Some(OsStr::new(""))),
            None,
            "an empty container variable is no marker"
        );
        assert_eq!(
            container_marker(false, false, None),
            None,
            "no marker, no container"
        );
    }

    /// A permission error names the interfaces to grant rights on, never a
    /// HEP listener; any other failure is reported as it came.
    #[test]
    fn a_capture_open_failure_names_what_to_grant() -> Result<(), TestError> {
        let composite = CaptureSource::Composite(vec![
            CaptureSource::Live {
                device: "eth0".into(),
            },
            super::tests::hep_src("0.0.0.0:9060"),
        ]);
        assert_eq!(permission_denied_target(&composite), "eth0");
        let msg = capture_open_failure("Operation not permitted", &composite);
        assert!(msg.starts_with("Permission denied on 'eth0'"), "{msg}");
        assert_eq!(
            capture_open_failure("No such device", &composite),
            "Capture source failed to open: No such device"
        );
        Ok(())
    }

    /// Runtime filter re-apply is wired for a single live device only.
    #[test]
    fn runtime_reconfigure_is_wired_for_a_single_live_device_only() -> Result<(), TestError> {
        let live = CaptureSource::Live {
            device: "eth0".into(),
        };
        assert!(RuntimeReconfigure::for_source(&cli_from(&["-d", "eth0"]), &live).is_some());
        let multi = cli_from(&["-d", "eth0,eth1", "--multi-device"]);
        assert!(RuntimeReconfigure::for_source(&multi, &live).is_none());
        let file = CaptureSource::File {
            paths: vec![FIXTURE_FILE.into()],
        };
        assert!(RuntimeReconfigure::for_source(&cli_from(&[]), &file).is_none());
        Ok(())
    }

    // ── startup commands ───────────────────────────────────────────────

    fn resolved_input(path: &str) -> crate::capture::input_set::ResolvedInput {
        crate::capture::input_set::ResolvedInput {
            path: path.into(),
            first_packet: None,
            label: None,
        }
    }

    const ONE_COPY: OneCopyCommand<'static> = OneCopyCommand {
        flag: "--strip-secrets",
        writes: "one sanitized copy",
        advice: "Run it once per file.",
    };

    #[test]
    fn the_one_capture_of_a_set_of_one_is_that_capture() -> Result<(), TestError> {
        let one =
            the_one_capture(vec![resolved_input("a.pcap")], &ONE_COPY).map_err(|e| e.message)?;
        assert_eq!(
            one.path,
            std::path::Path::new("a.pcap"),
            "the set's one capture"
        );
        Ok(())
    }

    #[test]
    fn a_set_of_two_is_refused_and_both_are_named() -> Result<(), TestError> {
        let refused = the_one_capture(
            vec![resolved_input("a.pcap"), resolved_input("b.pcap")],
            &ONE_COPY,
        )
        .err()
        .ok_or("two captures")?;
        assert_eq!(refused.exit_code, 1, "a set of two is a failure, not usage");
        for part in [
            "resolved to 2 files",
            "'a.pcap'",
            "'b.pcap'",
            "once per file",
        ] {
            assert!(
                refused.message.contains(part),
                "lacks {part:?}: {}",
                refused.message
            );
        }
        Ok(())
    }

    #[test]
    fn a_set_of_none_is_refused() -> Result<(), TestError> {
        let refused = the_one_capture(Vec::new(), &ONE_COPY)
            .err()
            .ok_or("no capture")?;
        assert_eq!(refused.exit_code, 1, "an empty set is a failure");
        assert!(
            refused.message.contains("resolved to 0 files"),
            "{}",
            refused.message
        );
        Ok(())
    }

    #[test]
    fn the_need_of_an_output_is_its_directory() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let need = output_need(&dir.path().join("out.pcapng"), "--strip-secrets");
        assert_eq!(need.path, dir.path(), "the copy is made in this directory");
        assert_eq!(
            need.access,
            crate::early_exit::Access::WriteDir,
            "the run creates and renames a file there"
        );
        assert_eq!(need.what, "--strip-secrets", "the refusal names the flag");
        Ok(())
    }

    #[test]
    fn the_need_of_an_output_that_exists_is_still_its_directory() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let out = dir.path().join("out.pcapng");
        std::fs::write(&out, b"an earlier copy").map_err(|e| format!("write: {e:?}"))?;
        assert_eq!(
            output_need(&out, "--strip-secrets").path,
            dir.path(),
            "the copy replaces the file by a rename in its directory"
        );
        Ok(())
    }

    #[test]
    fn the_need_of_a_bare_output_name_is_the_current_directory() {
        let need = output_need(std::path::Path::new("out.pcapng"), "--write-annotated");
        assert_eq!(
            need.path,
            std::path::Path::new("."),
            "a name with no directory is written where the run stands"
        );
    }

    #[test]
    fn the_need_of_an_output_below_a_missing_directory_is_the_nearest_one() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let need = output_need(
            &dir.path().join("absent/deeper/out.json"),
            "--vcon-resign-out",
        );
        assert_eq!(
            need.path,
            dir.path(),
            "the nearest directory that exists decides"
        );
        Ok(())
    }

    /// A config file holding `text`, and the command line that names it.
    fn config_naming(text: &str) -> Result<(tempfile::TempDir, Cli), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, text).map_err(|e| format!("write: {e:?}"))?;
        let cli = cli_from(&["--config", path.to_str().ok_or("utf-8")?]);
        Ok((dir, cli))
    }

    #[test]
    fn a_root_file_command_takes_its_user_from_the_config_file() -> Result<(), TestError> {
        let (_dir, cli) = config_naming("[privilege]\nuser = \"capture\"\n")?;
        assert_eq!(
            privilege_only_config(&cli, true).privilege.user.as_deref(),
            Some("capture"),
            "[privilege] user is read for a command that reads no other setting"
        );
        Ok(())
    }

    #[test]
    fn an_ordinary_user_reads_no_config_for_the_drop() -> Result<(), TestError> {
        let (_dir, cli) = config_naming("[privilege]\nuser = \"capture\"\n")?;
        assert_eq!(
            privilege_only_config(&cli, false).privilege.user,
            None,
            "a process that is not root drops nowhere, so the file is not read"
        );
        Ok(())
    }

    #[test]
    fn a_config_that_does_not_load_names_no_user() -> Result<(), TestError> {
        let (_dir, cli) = config_naming("[privilege\nuser = ")?;
        assert_eq!(
            privilege_only_config(&cli, true).privilege.user,
            None,
            "a file that does not parse leaves the drop to --user or nobody"
        );
        Ok(())
    }

    #[test]
    fn a_file_command_drops_only_when_the_process_is_root() {
        let cli = cli_from(&["--user", "capture"]);
        let drop = FileCommand::new(&cli, None, "--show-frame");
        assert_eq!(
            drop.drops(),
            privilege::is_root(),
            "with a user named, the run drops exactly when it is root"
        );
    }

    #[test]
    fn a_run_that_does_not_drop_resolves_its_one_capture_by_path() -> Result<(), TestError> {
        let cli = cli_from(&["--no-priv-drop", "-I", FIXTURE_FILE]);
        let drop = FileCommand::new(&cli, None, "--strip-secrets");
        assert!(!drop.drops(), "--no-priv-drop never drops");
        let mut ran = false;
        let (capture, file) =
            one_capture_confined(&cli, &drop, &ONE_COPY, "out.pcapng", &mut || {
                ran = true;
                Ok(())
            })
            .map_err(|e| e.message)?;
        assert_eq!(
            capture.path,
            std::path::Path::new(FIXTURE_FILE),
            "the capture -I names"
        );
        assert!(file.is_none(), "a run that keeps its user reads by path");
        assert!(!ran, "the step before a drop does not run without one");
        Ok(())
    }

    /// A single-output command refuses a set of inputs, and an output that
    /// names its input.
    #[test]
    fn a_single_output_command_takes_exactly_one_capture() -> Result<(), TestError> {
        let command = OneCopyCommand {
            flag: "--write-annotated",
            writes: "one copy",
            advice: "Run it once per capture.",
        };
        let two = cli_from(&["-I", FIXTURE_FILE, "-I", OTHER_FIXTURE]);
        let e = resolve_one_capture(&two, &command, "out.pcapng")
            .err()
            .ok_or("two inputs")?;
        assert_eq!(e.exit_code, 1);
        assert!(e.message.contains("resolved to 2 files"), "{}", e.message);
        let one = cli_from(&["-I", FIXTURE_FILE]);
        let e = resolve_one_capture(&one, &command, FIXTURE_FILE)
            .err()
            .ok_or("over its input")?;
        assert_eq!(e.exit_code, 2);
        assert!(resolve_one_capture(&one, &command, "out.pcapng").is_ok());
        Ok(())
    }

    /// Two spellings of one file name the same file; two files do not.
    #[test]
    fn names_the_same_file_follows_the_file_not_the_spelling() -> Result<(), TestError> {
        let a = std::path::Path::new(FIXTURE_FILE);
        let dotted = format!("./{FIXTURE_FILE}");
        assert!(names_the_same_file(a, a));
        assert!(names_the_same_file(a, std::path::Path::new(&dotted)));
        assert!(!names_the_same_file(a, std::path::Path::new(OTHER_FIXTURE)));
        Ok(())
    }

    /// `--write-annotated` refuses to write over the notes file it reads.
    #[test]
    fn write_annotated_refuses_to_overwrite_its_notes() -> Result<(), TestError> {
        let notes = "target/decision-tests-notes-that-do-not-exist.txt";
        let cli = cli_from(&[
            "-I",
            FIXTURE_FILE,
            "--notes",
            notes,
            "--write-annotated",
            notes,
        ]);
        let e = annotated_copy(&cli, notes).err().ok_or("refused")?;
        assert_eq!(e.exit_code, 2);
        assert!(
            e.message.contains("would overwrite the notes file"),
            "{}",
            e.message
        );
        Ok(())
    }

    /// A malformed pointer is an argument error (2); every other refusal is
    /// one the pointer could not be honored for (1).
    #[test]
    fn frame_refusals_carry_their_exit_codes() -> Result<(), TestError> {
        use crate::capture::resolve::ResolveError;
        assert_eq!(
            frame_refusal(ResolveError::Malformed("x".into())).exit_code,
            2
        );
        let e = frame_refusal(ResolveError::Unreadable {
            source: "a.pcap".into(),
            cause: "gone".into(),
        });
        assert_eq!(e.exit_code, 1);
        assert_eq!(e.message, "refusing: cannot read a.pcap: gone");
        Ok(())
    }
}

/// OPS-11: the files a root run needs are read before it confines itself.
#[cfg(test)]
mod secret_read_tests {
    use super::*;
    use clap::Parser as _;
    type TestError = Box<dyn std::error::Error>;

    /// The files are read BEFORE the confinement runs. The confinement here
    /// does to the file what the drop does to a root-only one, as far as this
    /// process can tell: it makes it unreadable, by removing it. A read placed
    /// after the confinement finds nothing.
    #[test]
    fn secret_files_are_read_before_the_confinement_runs() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let key = dir.path().join("signing.key");
        std::fs::write(&key, b"signing-secret\n")?;
        let (secrets, confined) =
            read_secrets_then_confine::<_, std::io::Error>(vec![key.clone()], || {
                std::fs::remove_file(&key)?;
                Ok("confined")
            })?;
        assert_eq!(confined, "confined", "the confinement's result is returned");
        assert!(!key.exists(), "the confinement ran");
        let read = secrets
            .read(&key)
            .ok_or("the file was not read before the confinement")??;
        assert_eq!(read, b"signing-secret\n", "the bytes read before it");
        Ok(())
    }

    /// A confinement that fails stops the run with its own error.
    #[test]
    fn a_failed_confinement_is_returned() {
        let got = read_secrets_then_confine::<(), _>(Vec::new(), || {
            Err(PlanError::new(
                1,
                "Failed to drop privileges: no".to_string(),
            ))
        });
        assert!(
            matches!(&got, Err(e) if e.exit_code == 1 && e.message.contains("drop")),
            "{:?}",
            got.err().map(|e| e.message)
        );
    }

    /// Parse `args` after `sipnab -N`.
    fn parse_cli(args: &[&str]) -> Result<Cli, TestError> {
        Ok(Cli::try_parse_from(
            ["sipnab", "-N"].iter().chain(args.iter()),
        )?)
    }

    /// Every flag that names a secret or credential file read after the drop
    /// puts its path in the list, each on its own, so a flag dropped from the
    /// list fails here by name.
    #[test]
    fn every_secret_file_flag_is_read_before_the_drop() -> Result<(), TestError> {
        let cases: &[(&str, &[&str])] = &[
            ("/s/vcon.key", &["--vcon-key", "/s/vcon.key"]),
            ("/s/signer.pem", &["--vcon-signer-ca", "/s/signer.pem"]),
            ("/s/x5u.pem", &["--vcon-x5u-ca", "/s/x5u.pem"]),
            (
                "/s/api.signing",
                &[
                    "--api",
                    "127.0.0.1:0",
                    "--api-signing-key-file",
                    "/s/api.signing",
                ],
            ),
            (
                "/s/mcp.signing",
                &[
                    "--mcp",
                    "--mcp-transport",
                    "http",
                    "--mcp-signing-key-file",
                    "/s/mcp.signing",
                ],
            ),
            (
                "/s/mcp.token",
                &[
                    "--mcp",
                    "--mcp-transport",
                    "http",
                    "--mcp-token-file",
                    "/s/mcp.token",
                ],
            ),
            (
                "/s/metrics.auth",
                &[
                    "--metrics",
                    "127.0.0.1:0",
                    "--metrics-auth-file",
                    "/s/metrics.auth",
                ],
            ),
            (
                "/s/api.crt",
                &[
                    "--api",
                    "127.0.0.1:0",
                    "--api-tls-cert",
                    "/s/api.crt",
                    "--api-tls-key",
                    "/s/x",
                ],
            ),
            (
                "/s/api.key",
                &[
                    "--api",
                    "127.0.0.1:0",
                    "--api-tls-cert",
                    "/s/x",
                    "--api-tls-key",
                    "/s/api.key",
                ],
            ),
            (
                "/s/mcp.crt",
                &[
                    "--mcp",
                    "--mcp-transport",
                    "http",
                    "--mcp-tls-cert",
                    "/s/mcp.crt",
                    "--mcp-tls-key",
                    "/s/x",
                ],
            ),
            (
                "/s/mcp.key",
                &[
                    "--mcp",
                    "--mcp-transport",
                    "http",
                    "--mcp-tls-cert",
                    "/s/x",
                    "--mcp-tls-key",
                    "/s/mcp.key",
                ],
            ),
            (
                "/s/m.crt",
                &[
                    "--metrics",
                    "127.0.0.1:0",
                    "--metrics-tls-cert",
                    "/s/m.crt",
                    "--metrics-tls-key",
                    "/s/x",
                ],
            ),
            (
                "/s/m.key",
                &[
                    "--metrics",
                    "127.0.0.1:0",
                    "--metrics-tls-cert",
                    "/s/x",
                    "--metrics-tls-key",
                    "/s/m.key",
                ],
            ),
            (
                "/s/hep.auth",
                &[
                    "--hep-send",
                    "127.0.0.1:9",
                    "--hep-auth-file",
                    "/s/hep.auth",
                ],
            ),
            (
                "/s/hep.ca",
                &[
                    "--hep-send",
                    "127.0.0.1:9",
                    "--hep-send-transport",
                    "tls",
                    "--hep-tls-ca",
                    "/s/hep.ca",
                ],
            ),
            (
                "/s/hep.extra",
                &[
                    "--hep-send",
                    "127.0.0.1:9",
                    "--hep-send-transport",
                    "tls",
                    "--hep-tls-extra-ca",
                    "/s/hep.extra",
                ],
            ),
            (
                "/s/hep.crt",
                &[
                    "-L",
                    "127.0.0.1:0",
                    "--hep-listen-transport",
                    "tls",
                    "--hep-tls-cert",
                    "/s/hep.crt",
                    "--hep-tls-key",
                    "/s/x",
                ],
            ),
            (
                "/s/hep.key",
                &[
                    "-L",
                    "127.0.0.1:0",
                    "--hep-listen-transport",
                    "tls",
                    "--hep-tls-cert",
                    "/s/x",
                    "--hep-tls-key",
                    "/s/hep.key",
                ],
            ),
            ("/s/rsa.pem", &["--tls-key", "/s/rsa.pem"]),
            ("/s/srtp.keys", &["--srtp-keys", "/s/srtp.keys"]),
            ("/s/dtls.keylog", &["--dtls-keylog", "/s/dtls.keylog"]),
            (
                "/s/redact.key",
                &["--redact", "--redact-key-file", "/s/redact.key"],
            ),
        ];
        let config = Config::default();
        for (want, args) in cases {
            let paths = secret_file_paths(&parse_cli(args)?, &config);
            assert!(
                paths.iter().any(|p| p == std::path::Path::new(want)),
                "`{}` names {want}, which is read after the drop unless it is \
                 read here; the list was {paths:?}",
                args.join(" ")
            );
        }
        assert!(
            secret_file_paths(&parse_cli(&[])?, &config).is_empty(),
            "a run that names no secret file reads none"
        );
        Ok(())
    }

    /// Every secret file a run names is listed under the setting that named
    /// it, so the fleet inventory can report each one's inode and mtime by a
    /// name that is not a configuration value. The files read before the
    /// drop are the ones `secret_file_paths` returns, and no other.
    #[test]
    fn every_secret_file_is_named_by_its_setting() -> Result<(), TestError> {
        let flags: &[(&str, &[&str])] = &[
            (
                "--api-signing-key-file",
                &["--api", "127.0.0.1:0", "--api-signing-key-file", "/s/a"],
            ),
            (
                "--hep-auth-file",
                &["--hep-send", "127.0.0.1:9", "--hep-auth-file", "/s/a"],
            ),
            (
                "--redact-key-file",
                &["--redact", "--redact-key-file", "/s/a"],
            ),
            (
                "--metrics-auth-file",
                &["--metrics", "127.0.0.1:0", "--metrics-auth-file", "/s/a"],
            ),
            ("--srtp-keys", &["--srtp-keys", "/s/a"]),
            (
                "--vcon-forward-auth-file",
                &[
                    "--vcon-forward",
                    "/s/spool",
                    "--vcon-forward-auth-file",
                    "/s/a",
                ],
            ),
            (
                "--archive-password-file",
                &["--archive-password-file", "/s/a"],
            ),
        ];
        let config = Config::default();
        for (setting, args) in flags {
            let cli = parse_cli(args)?;
            let files = secret_files(&cli, &config);
            assert!(
                files
                    .iter()
                    .any(|f| f.setting == *setting && f.path == std::path::Path::new("/s/a")),
                "`{}` is not listed as {setting}: {files:?}",
                args.join(" ")
            );
            let advance: Vec<std::path::PathBuf> = files
                .iter()
                .filter(|f| f.read_before_drop)
                .map(|f| f.path.clone())
                .collect();
            assert_eq!(
                advance,
                secret_file_paths(&cli, &config),
                "`{}`: the advance read is the read_before_drop rows",
                args.join(" ")
            );
        }

        let mut config = Config::default();
        config.sip.th_callid_secret_file = Some("/c/th".into());
        config.vcon_forward.auth_file = Some("/c/fwd".into());
        config.vcon.sign_key = Some("/c/vsign".into());
        config.vcon_input.key = Some("/c/vin".into());
        config.vcon_fetch.decrypt_key = Some("/c/fetch".into());
        config.api.tls_key = Some("/c/api.key".to_string());
        let files = secret_files(&parse_cli(&[])?, &config);
        for (setting, path) in [
            ("[sip] th_callid_secret_file", "/c/th"),
            ("--vcon-forward-auth-file", "/c/fwd"),
            ("[vcon] sign_key", "/c/vsign"),
            ("--vcon-key", "/c/vin"),
            ("--vcon-fetch-decrypt-key", "/c/fetch"),
            ("--api-tls-key", "/c/api.key"),
        ] {
            assert!(
                files
                    .iter()
                    .any(|f| f.setting == setting && f.path == std::path::Path::new(path)),
                "{setting} = {path} is missing from {files:?}"
            );
        }

        // A flag overrides its key, as the run that reads the file does.
        let cli = parse_cli(&[
            "--vcon-forward",
            "/s/spool",
            "--vcon-forward-auth-file",
            "/s/flag",
        ])?;
        let files = secret_files(&cli, &config);
        let fwd: Vec<_> = files
            .iter()
            .filter(|f| f.setting == "--vcon-forward-auth-file")
            .collect();
        assert_eq!(fwd.len(), 1, "{files:?}");
        assert_eq!(fwd[0].path, std::path::Path::new("/s/flag"), "{files:?}");

        assert!(
            secret_files(&parse_cli(&[])?, &Config::default()).is_empty(),
            "a run that names no secret file lists none"
        );
        Ok(())
    }

    /// A listener certificate and key given only in the config file are read
    /// before the drop too: the run reads the resolved setting, not the flag.
    #[test]
    fn config_file_tls_files_are_read_before_the_drop() -> Result<(), TestError> {
        let mut config = Config::default();
        config.api.tls_cert = Some("/c/api.crt".to_string());
        config.mcp.tls_key = Some("/c/mcp.key".to_string());
        config.metrics.tls_cert = Some("/c/metrics.crt".to_string());
        config.hep.tls_key = Some(std::path::PathBuf::from("/c/hep.key"));
        let paths = secret_file_paths(&parse_cli(&[])?, &config);
        for want in ["/c/api.crt", "/c/mcp.key", "/c/metrics.crt", "/c/hep.key"] {
            assert!(
                paths.iter().any(|p| p == std::path::Path::new(want)),
                "{want} from the config file is missing from {paths:?}"
            );
        }
        Ok(())
    }

    /// Every `[vcon_fetch]` file a server door reads is read before the drop.
    ///
    /// `--api-allow-vcon-fetch` and `--mcp-allow-vcon-fetch` build their
    /// fetcher when the servers start, after the drop, so a root-only (0600)
    /// credential, decryption key or CA stopped a root run with exit 2. The
    /// permission rule stays the reader's (see
    /// `privilege::read_private_file`).
    #[test]
    fn every_vcon_fetch_file_is_read_before_the_drop() -> Result<(), TestError> {
        let mut config = Config::default();
        config.vcon_fetch.url = Some("https://store.example.com/v/{uuid}".to_string());
        config.vcon_fetch.auth_file = Some("/c/fetch.auth".into());
        config.vcon_fetch.decrypt_key = Some("/c/fetch.key".into());
        config.vcon_fetch.ca = Some("/c/fetch.ca".into());
        config.vcon_fetch.signer_ca = Some("/c/signer.ca".into());
        let cli = parse_cli(&["--api", "127.0.0.1:0", "--api-allow-vcon-fetch"])?;
        let paths = secret_file_paths(&cli, &config);
        for want in [
            "/c/fetch.auth",
            "/c/fetch.key",
            "/c/fetch.ca",
            "/c/signer.ca",
        ] {
            assert!(
                paths.iter().any(|p| p == std::path::Path::new(want)),
                "[vcon_fetch] {want} is read after the drop unless it is read \
                 here; the list was {paths:?}"
            );
        }
        let mut config = Config::default();
        config.vcon_fetch.extra_ca = Some("/c/fetch.extra".into());
        let paths = secret_file_paths(&parse_cli(&[])?, &config);
        assert!(
            paths
                .iter()
                .any(|p| p == std::path::Path::new("/c/fetch.extra")),
            "[vcon_fetch] extra_ca is missing from {paths:?}"
        );
        Ok(())
    }

    /// The `--vcon-fetch-*` flags name the same files as the keys, and a flag
    /// wins over its key in the advance read as it does in the fetcher.
    #[test]
    fn a_vcon_fetch_flag_file_is_read_before_the_drop() -> Result<(), TestError> {
        let mut config = Config::default();
        config.vcon_fetch.auth_file = Some("/c/key.auth".into());
        let cli = parse_cli(&[
            "--vcon-fetch",
            "018bcfe5-6800-8a6b-a667-78f1c5213800",
            "--vcon-fetch-url",
            "https://store.example.com/v/{uuid}",
            "--vcon-fetch-auth-file",
            "/s/flag.auth",
            "--vcon-fetch-decrypt-key",
            "/s/flag.key",
            "--vcon-fetch-extra-ca",
            "/s/flag.extra",
            "--vcon-fetch-signer-ca",
            "/s/flag.signer",
        ])?;
        let paths = secret_file_paths(&cli, &config);
        for want in [
            "/s/flag.auth",
            "/s/flag.key",
            "/s/flag.extra",
            "/s/flag.signer",
        ] {
            assert!(
                paths.iter().any(|p| p == std::path::Path::new(want)),
                "{want} is missing from {paths:?}"
            );
        }
        assert!(
            !paths
                .iter()
                .any(|p| p == std::path::Path::new("/c/key.auth")),
            "the flag overrides [vcon_fetch] auth_file: {paths:?}"
        );
        Ok(())
    }

    /// `signer_ca = "system"` names the host's bundle, not a file, so it adds
    /// no path called `system` to the advance read.
    #[test]
    fn a_system_signer_ca_adds_no_file_named_system() -> Result<(), TestError> {
        let mut config = Config::default();
        config.vcon_fetch.signer_ca = Some("system".into());
        let files = secret_files(&parse_cli(&[])?, &config);
        assert!(
            !files
                .iter()
                .any(|f| f.path == std::path::Path::new("system")),
            "{files:?}"
        );
        Ok(())
    }

    /// A run that chroots reads the host's CA bundle before the chroot.
    #[test]
    fn a_chroot_run_reads_the_host_bundle_before_the_chroot() {
        let bundle = std::path::PathBuf::from("/etc/ssl/certs/ca-certificates.crt");
        let paths = advance_read_paths(vec!["/s/key".into()], true, || Some(bundle.clone()));
        assert_eq!(
            paths,
            [std::path::PathBuf::from("/s/key"), bundle],
            "a chroot run reads the secret and then the host CA bundle in advance"
        );
    }

    /// A run that does not chroot finds and reads the bundle when its client
    /// is built, as it always did: nothing is pinned or read in advance.
    #[test]
    fn a_run_without_a_chroot_leaves_the_bundle_to_its_reader() {
        let looked = std::cell::Cell::new(false);
        let paths = advance_read_paths(vec!["/s/key".into()], false, || {
            looked.set(true);
            None
        });
        assert!(!looked.get(), "no chroot: the bundle must not be pinned");
        assert_eq!(
            paths,
            [std::path::PathBuf::from("/s/key")],
            "without a chroot only the secret is read in advance"
        );
    }

    /// A chroot run on a host with no bundle adds nothing to read.
    #[test]
    fn a_chroot_run_on_a_host_with_no_bundle_adds_nothing() {
        let paths = advance_read_paths(Vec::new(), true, || None);
        assert!(
            paths.is_empty(),
            "no secret files and no host bundle: nothing to read"
        );
    }

    /// Both server doors that may fetch read the same `[vcon_fetch]` store, so
    /// each of its files is listed once however many doors opt in.
    #[test]
    fn both_fetch_doors_list_each_vcon_fetch_file_once() -> Result<(), TestError> {
        let mut config = Config::default();
        config.vcon_fetch.auth_file = Some("/c/fetch.auth".into());
        config.vcon_fetch.decrypt_key = Some("/c/fetch.key".into());
        let cli = parse_cli(&[
            "--api",
            "127.0.0.1:0",
            "--api-allow-vcon-fetch",
            "--mcp",
            "--mcp-transport",
            "http",
            "--mcp-allow-vcon-fetch",
        ])?;
        let paths = secret_file_paths(&cli, &config);
        for want in ["/c/fetch.auth", "/c/fetch.key"] {
            let n = paths
                .iter()
                .filter(|p| p == &std::path::Path::new(want))
                .count();
            assert_eq!(n, 1, "{want} is listed {n} times with both doors open");
        }
        Ok(())
    }

    /// Every `[vcon_fetch]` file is listed under the setting that named it, so
    /// the fleet inventory can report its inode and time by that name.
    #[test]
    fn each_vcon_fetch_file_is_named_by_its_setting() -> Result<(), TestError> {
        let mut config = Config::default();
        config.vcon_fetch.auth_file = Some("/c/a".into());
        config.vcon_fetch.decrypt_key = Some("/c/k".into());
        config.vcon_fetch.ca = Some("/c/ca".into());
        config.vcon_fetch.signer_ca = Some("/c/s".into());
        let files = secret_files(&parse_cli(&[])?, &config);
        for (setting, path) in [
            ("--vcon-fetch-auth-file", "/c/a"),
            ("--vcon-fetch-decrypt-key", "/c/k"),
            ("--vcon-fetch-ca", "/c/ca"),
            ("--vcon-fetch-signer-ca", "/c/s"),
        ] {
            let row = files
                .iter()
                .find(|f| f.setting == setting)
                .ok_or_else(|| format!("{setting} is not listed"))?;
            assert_eq!(row.path, std::path::Path::new(path), "{setting}");
            assert!(row.read_before_drop, "{setting} is read before the drop");
        }
        Ok(())
    }

    /// A revocation list the dropped user cannot open stops the run; a
    /// missing one does not, because an operator may create it later.
    #[test]
    fn an_unreadable_revocation_list_is_refused_and_a_missing_one_is_not() {
        let denied = Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let refusal = revocation_refusal("--api-revoked-file", "/etc/r", Some("nobody"), &denied);
        let text = refusal.unwrap_or_default();
        assert!(text.starts_with("--api-revoked-file '/etc/r': "), "{text}");
        assert!(text.contains("user 'nobody'"), "{text}");
        assert!(
            text.contains("sipnab refuses every token until it has read the list once"),
            "the refusal names the rule: {text}"
        );
        assert!(
            !text.contains("revokes nothing"),
            "the refusal does not carry the older wording: {text}"
        );
        let missing = Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(
            revocation_refusal("--mcp-revoked-file", "/r", Some("nobody"), &missing),
            None,
            "a list that does not exist yet passes the check: the verifier refuses every token until it is created"
        );
        assert_eq!(
            revocation_refusal("--mcp-revoked-file", "/r", None, &Ok(())),
            None,
            "a list that opens is accepted"
        );
    }
}

/// The `-I` set `plan` names and the run judges later
///, as an ordinary user.
#[cfg(test)]
mod planned_inputs_tests {
    use super::*;
    use clap::Parser as _;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Parse `args` after `sipnab -N`.
    fn cli_of(args: &[&str]) -> Result<Cli, TestError> {
        Ok(Cli::try_parse_from(
            ["sipnab", "-N"].iter().chain(args.iter()),
        )?)
    }

    /// A sample capture copied into `dir` as `name`.
    fn sample_in(dir: &std::path::Path, name: &str) -> Result<std::path::PathBuf, TestError> {
        let path = dir.join(name);
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/pcap-samples/sip-rtp-g711.pcap"),
            &path,
        )?;
        Ok(path)
    }

    /// The named set of a plan for `args`.
    fn planned(args: &[&str]) -> Result<NamedSet, TestError> {
        let plan = plan(&cli_of(args)?, &Config::default())
            .map_err(|e| format!("plan must succeed: {}", e.message))?;
        plan.inputs.ok_or_else(|| "a file run names a set".into())
    }

    /// One resolved input named `name`.
    fn resolved(name: &str) -> crate::capture::input_set::ResolvedInput {
        crate::capture::input_set::ResolvedInput {
            path: std::path::PathBuf::from(name),
            first_packet: None,
            label: None,
        }
    }

    #[test]
    fn success_plan_names_a_file_set_without_reading_it() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let junk = dir.path().join("not-yet-read.pcap");
        std::fs::write(&junk, b"no capture here")?;
        let named = planned(&["-I", &junk.to_string_lossy()])?;
        assert_eq!(
            named.paths(),
            std::slice::from_ref(&junk),
            "plan names the file and does not judge what it holds"
        );
        Ok(())
    }

    #[test]
    fn success_plan_source_names_the_same_files_as_its_set() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let b = sample_in(dir.path(), "b.pcap")?;
        let plan = plan(
            &cli_of(&["-I", &a.to_string_lossy(), "-I", &b.to_string_lossy()])?,
            &Config::default(),
        )
        .map_err(|e| format!("plan must succeed: {}", e.message))?;
        let Some(CaptureSource::File { paths }) = plan.source else {
            return Err("a file run plans a file source".into());
        };
        let named = plan.inputs.ok_or("a file run names a set")?;
        assert_eq!(paths, named.paths(), "one list of names");
        assert_eq!(paths, [a, b], "in naming order until judged");
        Ok(())
    }

    #[test]
    fn success_an_ordinary_users_plan_opens_nothing_up_front() -> Result<(), TestError> {
        if !crate::test_prereq::not_root(privilege::is_root()) {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let named = planned(&["-I", &a.to_string_lossy()])?;
        assert!(
            !named.is_opened(),
            "a run that keeps its user opens each file when it is read"
        );
        Ok(())
    }

    #[test]
    fn success_a_chroot_plan_opens_its_set_up_front() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let named = planned(&[
            "-I",
            &a.to_string_lossy(),
            "--chroot",
            &dir.path().to_string_lossy(),
        ])?;
        assert!(
            named.is_opened(),
            "a run that will chroot opens its set while the paths still resolve"
        );
        Ok(())
    }

    #[test]
    fn success_the_judged_set_is_in_packet_order() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let cli = cli_of(&["-I", &a.to_string_lossy()])?;
        let named = planned(&["-I", &a.to_string_lossy()])?;
        let set = resolve_planned_inputs(&cli, &Config::default(), named)
            .map_err(|e| format!("judge: {}", e.message))?;
        assert_eq!(set.paths(), [a], "the one capture");
        Ok(())
    }

    #[test]
    fn success_two_files_print_the_count_and_the_first() {
        assert_eq!(
            reading_count_line(&[resolved("/c/a.pcap"), resolved("/c/b.pcap")]).as_deref(),
            Some("Reading 2 capture files in timestamp order (first: '/c/a.pcap')"),
            "the count line, unchanged"
        );
    }

    #[test]
    fn success_cores_reads_a_set_without_a_container() {
        let paths = [std::path::PathBuf::from("/c/a.pcap")];
        assert!(
            refuse_cores_vcon_container(4, &paths, |_, _| false).is_ok(),
            "no container, no refusal"
        );
    }

    #[test]
    fn success_a_run_that_listens_for_hep_leaves_room_for_its_senders() -> Result<(), TestError> {
        let cli = cli_of(&["-L", "127.0.0.1:9060"])?;
        assert!(
            hep_sender_capacity(&cli, &Config::default()) > 0,
            "a HEP listener's senders are counted"
        );
        Ok(())
    }

    #[test]
    fn failure_plan_refuses_an_input_that_names_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let gone = dir.path().join("gone.pcap");
        let refused = plan(
            &cli_of(&["-I", &gone.to_string_lossy()])?,
            &Config::default(),
        );
        let e = refused.err().ok_or("a path that names nothing planned")?;
        assert_eq!(e.exit_code, 1, "exit 1, as before: {}", e.message);
        assert!(
            e.message.starts_with("-I/--input: ") && e.message.contains("does not exist"),
            "the message is unchanged: {}",
            e.message
        );
        Ok(())
    }

    #[test]
    fn failure_a_named_file_that_is_no_capture_fails_when_judged() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let junk = dir.path().join("junk.pcap");
        std::fs::write(&junk, b"no capture here")?;
        let args = ["-I", &*junk.to_string_lossy()].map(str::to_string);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let named = planned(&args)?;
        let refused = resolve_planned_inputs(&cli_of(&args)?, &Config::default(), named);
        let e = refused.err().ok_or("a text file judged as a capture")?;
        assert_eq!(
            e.exit_code, 1,
            "exit 1, as when plan judged it: {}",
            e.message
        );
        assert!(
            e.message.starts_with("-I/--input: cannot read capture")
                && e.message.contains("named with -I"),
            "the message is unchanged: {}",
            e.message
        );
        Ok(())
    }

    #[test]
    fn failure_a_judged_set_above_the_source_limit_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let b = sample_in(dir.path(), "b.pcap")?;
        let args = [
            "-I",
            &*a.to_string_lossy(),
            "-I",
            &*b.to_string_lossy(),
            "--max-capture-sources",
            "1",
        ]
        .map(str::to_string);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let named = planned(&args)?;
        let refused = resolve_planned_inputs(&cli_of(&args)?, &Config::default(), named);
        let e = refused
            .err()
            .ok_or("two files beside a limit of one were read")?;
        assert_eq!(e.exit_code, 2, "an argument refusal: {}", e.message);
        Ok(())
    }

    #[test]
    fn failure_cores_refuses_a_set_holding_a_vcon_container() -> Result<(), TestError> {
        let paths = [
            std::path::PathBuf::from("/c/a.pcap"),
            std::path::PathBuf::from("/c/call.vcon"),
        ];
        let refused = refuse_cores_vcon_container(2, &paths, |_, p| p.ends_with("call.vcon"));
        let e = refused.err().ok_or("a vCon container read under --cores")?;
        assert_eq!(e.exit_code, 2, "exit 2, as before");
        assert!(
            e.message
                .contains("cannot read the stored vCon container '/c/call.vcon'"),
            "the container is named: {}",
            e.message
        );
        Ok(())
    }

    #[test]
    fn failure_an_output_that_names_a_named_input_is_still_refused_at_plan() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let refused = plan(
            &cli_of(&["-I", &a.to_string_lossy(), "-O", &a.to_string_lossy()])?,
            &Config::default(),
        );
        let e = refused.err().ok_or("an output over its input planned")?;
        assert_eq!(e.exit_code, 2, "refused before any writer: {}", e.message);
        Ok(())
    }

    #[test]
    fn edge_one_file_prints_no_count_line() {
        assert_eq!(
            reading_count_line(&[resolved("/c/a.pcap")]),
            None,
            "a run over one file says nothing about a set"
        );
        assert_eq!(reading_count_line(&[]), None, "nor does an empty one");
    }

    #[test]
    fn edge_the_count_line_names_an_archive_member_by_its_label() {
        let member = crate::capture::input_set::ResolvedInput {
            label: Some(std::sync::Arc::from("/c/set.tgz/a.pcap")),
            ..resolved("/tmp/extracted/a.pcap")
        };
        assert_eq!(
            reading_count_line(&[member, resolved("/c/b.pcap")]).as_deref(),
            Some("Reading 2 capture files in timestamp order (first: '/c/set.tgz/a.pcap')"),
            "the member goes by its label"
        );
    }

    /// The set `args` names, opened up front as a run that drops opens it.
    fn opened_set(args: &[&str]) -> Result<NamedSet, TestError> {
        let cli = cli_of(args)?;
        let named = crate::capture::input_set::name_candidates(
            &cli.capture_args.input,
            &cli.input_resolve_options(),
        )
        .map_err(|e| format!("naming: {e:#}"))?;
        Ok(NamedSet::new(named, true))
    }

    // A build without `vcon` refuses the container as unreadable before the
    // `--cores` check, with exit 1: the refusal under test needs the reader.
    #[cfg(feature = "vcon")]
    #[test]
    fn failure_cores_refuses_a_container_known_only_through_its_descriptor() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let container = dir.path().join("call.vcon.json");
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/vcon/sip-rtp-g711-1966.vcon.json"),
            &container,
        )?;
        let args = [
            "--cores",
            "2",
            "--report",
            "-I",
            &*container.to_string_lossy(),
        ]
        .map(str::to_string);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let named = opened_set(&args)?;
        // Gone by path, as a root-only file is for the user the run dropped to.
        std::fs::remove_file(&container)?;
        let refused = judge_cores_inputs(&cli_of(&args)?, &Config::default(), named, &[]);
        let e = refused.err().ok_or("a vCon container read under --cores")?;
        assert_eq!(e.exit_code, 2, "refused as before: {}", e.message);
        assert!(
            e.message.contains("cannot read the stored vCon container"),
            "the container is found through its descriptor: {}",
            e.message
        );
        Ok(())
    }

    #[test]
    fn success_cores_judges_a_set_opened_up_front_and_hands_its_descriptors()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let args = ["--cores", "2", "--report", "-I", &*a.to_string_lossy()].map(str::to_string);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let named = opened_set(&args)?;
        let (paths, files) = judge_cores_inputs(&cli_of(&args)?, &Config::default(), named, &[])
            .map_err(|e| format!("judge: {}", e.message))?;
        assert_eq!(paths, [a], "the one capture");
        assert!(
            files.is_some_and(|f| f.len() == 1 && f[0].is_ok()),
            "the descriptor it was judged with goes to the readers"
        );
        Ok(())
    }

    #[test]
    fn edge_cores_judges_a_set_named_by_path_and_hands_no_descriptors() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let args = ["--cores", "2", "--report", "-I", &*a.to_string_lossy()].map(str::to_string);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let cli = cli_of(&args)?;
        let named = NamedSet::new(
            crate::capture::input_set::name_candidates(
                &cli.capture_args.input,
                &cli.input_resolve_options(),
            )
            .map_err(|e| format!("naming: {e:#}"))?,
            false,
        );
        let (_, files) = judge_cores_inputs(&cli, &Config::default(), named, &[])
            .map_err(|e| format!("judge: {}", e.message))?;
        assert!(files.is_none(), "its readers open each file by path");
        Ok(())
    }

    #[test]
    fn edge_one_core_reads_a_vcon_container() {
        let paths = [std::path::PathBuf::from("/c/call.vcon")];
        assert!(
            refuse_cores_vcon_container(1, &paths, |_, _| true).is_ok(),
            "the single reader reads a container"
        );
    }

    #[test]
    fn edge_a_live_plan_names_no_set() -> Result<(), TestError> {
        let plan = plan(&cli_of(&["-d", "lo"])?, &Config::default())
            .map_err(|e| format!("plan must succeed: {}", e.message))?;
        assert!(plan.inputs.is_none(), "only -I names a set");
        Ok(())
    }

    #[test]
    fn success_both_outputs_of_captured_data_are_named_with_their_flags() -> Result<(), TestError> {
        let cli = cli_of(&[
            "-I",
            "/c/a.zip",
            "-O",
            "/o/out.pcap",
            "--export-vcon",
            "call-1@example.com",
            "--vcon-out",
            "/o/out.vcon",
        ])?;
        assert_eq!(
            decrypted_output_targets(&cli),
            [
                ("-O/--output", std::path::Path::new("/o/out.pcap")),
                ("--vcon-out", std::path::Path::new("/o/out.vcon")),
            ],
            "each output the decrypted-data warning names, with its flag"
        );
        Ok(())
    }

    #[test]
    fn edge_a_run_with_no_output_has_nothing_to_warn_about() -> Result<(), TestError> {
        let cli = cli_of(&["-I", "/c/a.zip"])?;
        assert!(
            decrypted_output_targets(&cli).is_empty(),
            "no output, no warning"
        );
        Ok(())
    }

    #[test]
    fn failure_a_tmpdir_the_drop_user_cannot_write_names_it_the_user_and_the_fix() {
        let refusal = unwrap_tmpdir_refusal(
            Some("nobody"),
            std::path::Path::new("/var/folders/xy/T"),
            false,
            None,
        )
        .map(|r| r.at(std::path::Path::new("/c/a.pcap.gz")));
        assert_eq!(
            refusal.as_ref().map(|e| (e.exit_code, e.message.as_str())),
            Some((
                1,
                "-I/--input: cannot unpack '/c/a.pcap.gz': user 'nobody' cannot create files in \
                 the temporary directory '/var/folders/xy/T', where sipnab unpacks an archive or a \
                 compressed capture after it drops root. Set TMPDIR to a directory that user can \
                 write (TMPDIR=/tmp), or pass --user with a user who can write it"
            )),
            "exit 1, the file, the directory, the user and both ways out"
        );
    }

    #[test]
    fn success_a_tmpdir_the_drop_user_can_write_gives_no_refusal() {
        assert_eq!(
            unwrap_tmpdir_refusal(Some("nobody"), std::path::Path::new("/tmp"), true, None),
            None,
            "nothing to refuse"
        );
    }

    #[test]
    fn edge_a_run_that_did_not_drop_gives_no_tmpdir_refusal() {
        assert_eq!(
            unwrap_tmpdir_refusal(None, std::path::Path::new("/nowhere"), false, None),
            None,
            "a run that keeps its user meets the directory's own error, as before"
        );
    }

    #[test]
    fn success_a_directory_this_user_owns_takes_new_files() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        assert!(
            can_create_files_in(dir.path()),
            "its own temporary directory"
        );
        Ok(())
    }

    #[test]
    fn failure_a_directory_without_write_permission_takes_no_new_files() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        if !crate::test_prereq::not_root(privilege::is_root()) {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500))?;
        let answer = can_create_files_in(dir.path());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        assert!(!answer, "read and search only: no new file");
        Ok(())
    }

    #[test]
    fn edge_a_directory_that_does_not_exist_takes_no_new_files() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        assert!(
            !can_create_files_in(&dir.path().join("gone")),
            "a missing directory"
        );
        Ok(())
    }

    #[test]
    fn success_a_file_run_judges_its_set_after_the_drop() {
        assert!(
            judges_inputs_after_drop(true),
            "a file run confines itself before it reads a byte of its inputs"
        );
    }

    #[test]
    fn edge_a_chroot_file_run_judges_after_the_chroot_and_the_drop() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let a = sample_in(dir.path(), "a.pcap")?;
        let cli = cli_of(&[
            "-I",
            &a.to_string_lossy(),
            "--chroot",
            &dir.path().to_string_lossy(),
        ])?;
        assert!(
            judges_inputs_after_drop(cli.has_input()),
            "a --chroot run unwraps inside the new root, as the drop user"
        );
        Ok(())
    }

    #[test]
    fn failure_a_chroot_run_names_dir_the_tmpdir_inside_it_the_user_and_the_fix() {
        let refusal = unwrap_tmpdir_refusal(
            Some("nobody"),
            std::path::Path::new("/tmp"),
            false,
            Some(std::path::Path::new("/srv/jail")),
        )
        .map(|r| r.at(std::path::Path::new("/c/a.tgz")));
        assert_eq!(
            refusal.as_ref().map(|e| (e.exit_code, e.message.as_str())),
            Some((
                1,
                "-I/--input: cannot unpack '/c/a.tgz': user 'nobody' cannot create files in the \
                 temporary directory '/tmp' inside --chroot '/srv/jail', where sipnab unpacks an \
                 archive or a compressed capture after it drops root. Create '/srv/jail/tmp' \
                 writable by that user (mode 1777), or set TMPDIR to such a directory inside \
                 '/srv/jail'"
            )),
            "exit 1, the file, DIR, the TMPDIR inside it, the user and both ways out"
        );
    }

    #[test]
    fn edge_a_run_with_no_file_keeps_its_order() {
        assert!(
            !judges_inputs_after_drop(false),
            "a live, HEP or socket source opens it before it confines itself"
        );
    }

    #[test]
    fn edge_a_file_run_without_hep_leaves_no_sender_room() -> Result<(), TestError> {
        let cli = cli_of(&["-I", "/c/a.pcap"])?;
        assert_eq!(
            hep_sender_capacity(&cli, &Config::default()),
            0,
            "no listener, no senders"
        );
        Ok(())
    }
}
