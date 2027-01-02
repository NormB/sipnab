// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Interactive TUI mode (WS2c): store setup, the processing thread that
//! drives the shared pipeline, and the terminal main loop. Extracted
//! verbatim from main.rs; deeper decomposition is WS5.

use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::RwLock;

use crate::capture::{self, CaptureConfig, PcapExportMode, PcapWriter};
use crate::cli::Cli;
use crate::config::Config;
use crate::rtp;
use crate::rtp::stream_store::StreamStore;
use crate::signals;
use crate::sip::dialog_store::DialogStore;

use super::batch::{CapturePolicy, LoopEnd};

/// Account for one received packet against the `--count` limit, honoring the
/// pause state.
///
/// A paused capture still writes packets to the output pcap (so the on-disk
/// capture stays complete) and still advances reassembly, but its packets are
/// NOT analyzed. They must therefore NOT count toward `--count`: if they did,
/// `--count N` could stop the capture mid-pause with packets that were
/// received but never processed. Paused packets leave `total_count` untouched
/// and never trip the limit.
///
/// Returns `true` when, after counting a non-paused packet, `total_count` has
/// reached `max_count` (the caller then stops the capture).
fn count_and_check_limit(paused: bool, total_count: &mut u64, max_count: Option<u64>) -> bool {
    if paused {
        return false;
    }
    *total_count += 1;
    matches!(max_count, Some(max) if *total_count >= max)
}

/// The status-line message for an `--autostop` stop in the TUI.
///
/// The TUI does what the headless run does at the limit, stop capturing and
/// close `-O`, and then keeps the session open on what it captured, as it
/// does at `--count` and `--duration`.
///
/// # Arguments
///
/// * `reached` — the limit [`crate::app::batch::autostop_reached`] returned.
/// * `has_output` — whether the run writes `-O`.
fn autostop_status(
    reached: crate::app::batch::AutostopReached,
    has_output: bool,
) -> crate::tui::StatusMessage {
    let stopped = if has_output {
        "Capture stopped and -O closed"
    } else {
        "Capture stopped"
    };
    crate::tui::StatusMessage::info(format!(
        "Autostop: {reached}. {stopped}; the calls captured so far stay on screen."
    ))
}

/// The BPF expression the TUI's status bar reports for this session.
///
/// Reads the RESOLVED capture config — the one `bootstrap::plan` finished —
/// so a live capture that was given no filter reports the encapsulation-aware
/// expression `plan` generated from `--portrange`, which is the one the kernel
/// is enforcing. Taking the operator's typed words instead would report
/// nothing for the default live invocation while packets were being dropped
/// before sipnab saw them, and the status slot is there to explain exactly
/// that class of "where did my calls go".
///
/// # Arguments
///
/// * `capture_config` — the resolved config handed to the capture thread.
///
/// # Returns
///
/// The effective expression, or an empty string when no filter was compiled
/// at all (the normal case for `-I` without one).
fn bpf_status_text(capture_config: &CaptureConfig) -> String {
    capture_config.bpf_filter.clone().unwrap_or_default()
}

/// Build the TUI name-resolution setup from CLI flags and config:
/// construct the resolver (with a reverse-DNS worker when requested), load the
/// system hosts file plus any operator mapping files, and pick the initial mode.
///
/// # Returns
///
/// A `NameSetup` bundling the resolver, the initial name mode, the default
/// persistence path for in-TUI `N`-dialog edits, and (when
/// `[names] persist_to_config` is set) the user's sipnabrc path.
///
/// # Side effects
///
/// Delegates to `crate::app::build_resolver` (reads `/etc/hosts` and mapping
/// files) and additionally preloads the default persistence file when it
/// exists; load failures are ignored.
fn build_name_setup(
    cli: &Cli,
    config: &Config,
    config_save: &Result<std::path::PathBuf, String>,
) -> crate::tui::NameSetup {
    let cfg = &config.names;
    let (resolver, mode) = crate::app::build_resolver(cli, config);

    // Default persistence file for the in-TUI `N` dialog; preload it.
    let save_path = default_names_path();
    if let Some(p) = &save_path {
        let _ = resolver.load_manual_file(p);
    }
    // Opt-in: also persist `N`-dialog edits into the config file this run
    // loaded -- the same target, and the same refusal, as the F10 save.
    let (config_path, persist_refused) = match (cfg.persist_to_config.unwrap_or(false), config_save)
    {
        (false, _) => (None, None),
        (true, Ok(path)) => (Some(path.clone()), None),
        // Kept for the status line: a TUI run logs only errors.
        (true, Err(why)) => (None, Some(why.clone())),
    };

    crate::tui::NameSetup {
        resolver,
        mode,
        save_path,
        config_path,
        persist_refused,
    }
}

/// Default file where in-TUI manual name mappings persist:
/// `$XDG_CONFIG_HOME/sipnab/hosts`, falling back to `~/.config/sipnab/hosts`.
/// Returns `None` when neither `XDG_CONFIG_HOME` nor `HOME` is set.
fn default_names_path() -> Option<std::path::PathBuf> {
    names_path_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

/// The XDG resolution [`default_names_path`] performs, with the environment
/// passed in rather than read.
///
/// Split from the reader because the decision it makes is asymmetric and easy
/// to get wrong in a way nothing would notice: `XDG_CONFIG_HOME` already *is*
/// the config directory and is used verbatim, while `HOME` is not and must
/// have `.config` appended. Get that backwards and every in-TUI `N`-dialog
/// edit is written to, and reloaded from, a path no other sipnab process
/// looks at — a silent loss with no error anywhere. Reading the environment
/// inside the function would make that untestable without mutating
/// process-global state that every other test in this binary shares.
///
/// # Arguments
///
/// * `xdg` — the value of `XDG_CONFIG_HOME`, if set.
/// * `home` — the value of `HOME`, if set.
///
/// # Returns
///
/// `<config dir>/sipnab/hosts`, or `None` when neither variable is set.
fn names_path_from(
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<std::path::PathBuf> {
    let base = xdg
        .map(std::path::PathBuf::from)
        .or_else(|| home.map(|h| std::path::PathBuf::from(h).join(".config")))?;
    Some(base.join("sipnab").join("hosts"))
}

/// Build the two shared stores the TUI and its processing thread both write
/// through, with every CLI flag and config key that shapes them applied.
///
/// Split out of [`run_tui_mode`] because this is the one piece of the mode's
/// wiring that can be exercised without a terminal, and because the wiring is
/// where this mode has actually been wrong: `--dialog-track` was declared,
/// parsed and never handed to the store, so for as long as the flag existed
/// it did nothing at all. The same class of defect took out every `[limits]`
/// key once — parsed, validated, documented, never read. A store built here
/// with a knob dropped looks exactly like one built with it applied, which is
/// why the tests below assert the store's *behavior* rather than its
/// construction.
///
/// # Returns
///
/// `(dialog_store, stream_store)`, each already wrapped in the `Arc<RwLock<_>>`
/// the TUI thread and the processing thread share.
fn build_stores(
    cli: &Cli,
    config: &Config,
    relay_snapshot: &crate::relay::reconcile::RelaySnapshot,
) -> (Arc<RwLock<DialogStore>>, Arc<RwLock<StreamStore>>) {
    let dialog_store = Arc::new(RwLock::new(
        {
            let mut ds = DialogStore::new(cli.dialog_limit(config), cli.rotate_enabled());
            // The wiring whose absence made the old --dialog-track a dead
            // flag: declared, parsed, and never handed to anything.
            ds.set_tracking(cli.dialog_args.dialog_track.unwrap_or_default());
            // `-e` and the header patterns (#483). The plan compiled the same
            // matcher from the same flags and refused the run on an error, so
            // `Err` cannot reach here.
            ds.set_admission(crate::app::bootstrap::build_matcher(cli, config).ok());
            ds
        }
        .with_xcid_headers(config.sip.xcid_headers.clone().unwrap_or_default()),
    ));
    let stream_store = {
        let mut ss = StreamStore::new(cli.max_streams_limit(config));
        ss.set_audio_limits(config.limits.audio_limits());
        // RE4: what the relay said it was holding when sipnab started, so a
        // call already in progress is named by its first packet rather than
        // arriving as an orphan.
        crate::pipeline::apply_relay_snapshot(&mut ss, relay_snapshot);
        Arc::new(RwLock::new(ss))
    };
    (dialog_store, stream_store)
}

/// Whether the TUI opens with mouse capture off: `[display] mouse_capture =
/// false` (#484). Unset keeps capture on, for wheel scrolling.
fn tui_mouse_capture_off(config: &Config) -> bool {
    config.display.mouse_capture == Some(false)
}

/// How status line 3 opens showing the F7 dialog's filter: `[display]
/// view_filter_detail`. Unset keeps the summary. The config loader has already
/// refused any other spelling.
fn tui_view_filter_detail(config: &Config) -> crate::tui::ViewFilterDetail {
    config
        .display
        .view_filter_detail
        .as_deref()
        .and_then(crate::tui::ViewFilterDetail::parse)
        .unwrap_or_default()
}

/// Which columns the TUI's CSV save writes: `[display] csv_columns`. Unset
/// keeps the fixed set. The config loader has already refused any other
/// spelling.
fn tui_csv_columns(config: &Config) -> crate::tui::CsvColumns {
    crate::tui::CsvColumns::from_display(&config.display)
}

/// Run interactive TUI mode: wraps stores in `Arc<RwLock>`, spawns the
/// packet-processing thread that drives the shared pipeline, starts the
/// API/metrics companions when configured, and runs the terminal main loop
/// until quit.
///
/// # Arguments
///
/// * `cli` / `config` — parsed flags and loaded configuration (owned; this
///   function is the mode's terminal consumer).
/// * `capture_config` — capture limits (`--count`, `--duration`) the
///   processing thread enforces.
/// * `handle` — the running capture thread's handle; dropped (not joined)
///   on exit.
/// * `rx` — receiving side of the packet channel the processing thread
///   drains.
/// * `policy` — output split policy applied to the optional `-O` writer.
/// * `metrics_bind_addr` — parsed `--metrics` bind address (`metrics`
///   feature builds only).
///
/// # Side effects
///
/// Build the relay-statistics view's ask state from the run's configuration and
/// permit (ST8).
///
/// The two no-ask reasons are kept apart: no `--rtpengine-control` is
/// `not_configured`; a configured relay on a run that reads a file (so no
/// permit) is `not_permitted`. A configured-but-unparseable address is
/// `not_configured` too -- there is no relay to reach, and the operator's own
/// invocation is where to look. The relay client is a fresh `ControlClient`,
/// the same one REST and MCP build in `start_servers`, so all three surfaces
/// ask the identical way. This is the composition root, which may name the
/// implementation; the view it hands the client to may not.
fn build_tui_relay_query(
    cli: &Cli,
    permit: Option<crate::security::transmit_guard::TransmitPermit>,
    selection: Option<&crate::relay::engines::EngineSelection>,
) -> crate::tui::relay_stats::RelayQueryState {
    use crate::tui::relay_stats::{RelayQueryState, TuiRelayAccess};
    let Some(addr_str) = cli.rtp_args.rtpengine_control.as_deref() else {
        return RelayQueryState::NotConfigured;
    };
    let Some(permit) = permit else {
        return RelayQueryState::NotPermitted;
    };
    let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() else {
        return RelayQueryState::NotConfigured;
    };
    let relay = std::sync::Arc::new(crate::rtpengine::control::ControlClient::new(
        addr,
        crate::rtpengine::control::DEFAULT_CONTROL_TIMEOUT,
    ));
    RelayQueryState::Ready(TuiRelayAccess {
        relay,
        permit,
        addr,
        routing: crate::app::relay_engines::routing(cli, selection),
        holdings_max: cli.gate_args.relay_holdings_max,
    })
}

/// What the action trail's opening `capture_opened` record names as the
/// session's capture.
///
/// Named from the same flags the capture path uses -- `-I` beats `-d`,
/// exactly as bootstrap resolves it -- so the first record of the trail and
/// the capture that actually opened cannot disagree. Every later record is
/// relative to this one: a filter or an export means nothing without the
/// capture it was applied to.
fn capture_opened_target(cli: &Cli) -> String {
    if cli.capture_args.input.is_empty() {
        cli.capture_args
            .device
            .clone()
            .unwrap_or_else(|| "(default interface)".to_string())
    } else {
        cli.capture_args.input.join(", ")
    }
}

/// The capture-mode label the status bar opens with.
///
/// Resolved from the same flags, in the same order, as the capture that
/// actually opens (`bootstrap::plan`): `-I` beats `-d`, `-d` beats the config
/// file's device, and a HEP listener with no interface is named as the
/// listener. The bar used to say `Online (any)` for every session, a file
/// read included. Files are named by file name only, since the status bar is
/// on screen and a full path routinely names a customer or an incident.
///
/// # Returns
///
/// `Offline (<names>)` or `Online (<source>)`, the shape
/// `render_status_line1` turns into words.
fn tui_capture_mode(cli: &Cli, config: &Config) -> String {
    if !cli.capture_args.input.is_empty() {
        let names: Vec<String> = cli
            .capture_args
            .input
            .iter()
            .map(|p| {
                std::path::Path::new(p)
                    .file_name()
                    .map_or_else(|| p.clone(), |n| n.to_string_lossy().into_owned())
            })
            .collect();
        return format!("Offline ({})", names.join(", "));
    }
    let device = cli
        .capture_args
        .device
        .as_ref()
        .or(config.capture.device.as_ref());
    match (device, cli.hep_listen(config)) {
        (Some(device), Some(hep)) => format!("Online ({device} + HEP listener {hep})"),
        (Some(device), None) => format!("Online ({device})"),
        (None, Some(hep)) => format!("Online (HEP listener {hep})"),
        // The capture layer's own default: the `any` pseudo-device on Linux,
        // the routing table's choice elsewhere.
        (None, None) if cfg!(target_os = "linux") => "Online (any)".to_string(),
        (None, None) => "Online (default interface)".to_string(),
    }
}

/// The words that name the session's capture source, for the command line the
/// call list's `Y` copies.
///
/// The rule [`tui_capture_mode`] labels the source by: every `-I` input as
/// given (and `--recursive`), else the interface (`-d`, or `[capture] device`)
/// and the HEP listener (`-L`, or `[hep] listen`). Empty when the run named
/// none, as a live capture on the default interface does.
fn tui_capture_source(cli: &Cli, config: &Config) -> Vec<String> {
    let mut words = Vec::new();
    if !cli.capture_args.input.is_empty() {
        for input in &cli.capture_args.input {
            words.extend(["-I".to_owned(), input.clone()]);
        }
        if cli.capture_args.recursive {
            words.push("--recursive".to_owned());
        }
        return words;
    }
    let device = cli
        .capture_args
        .device
        .as_ref()
        .or(config.capture.device.as_ref());
    if let Some(device) = device {
        words.extend(["-d".to_owned(), device.clone()]);
    }
    if let Some(hep) = cli.hep_listen(config) {
        words.extend(["-L".to_owned(), hep.to_owned()]);
    }
    words
}

/// The From/To column's starting mode: the CLI flag wins, then the
/// `[display] from_to` config value, else the built-in default. A value that
/// names no mode is refused at startup by
/// `crate::config::DisplayConfig::validate`; the warning below covers a
/// `Config` built without loading a file.
#[must_use]
pub fn resolve_from_to_mode(cli: &Cli, config: &Config) -> crate::tui::FromToMode {
    cli.name_args
        .from_to_mode
        .map(|a| crate::tui::FromToMode::parse(a.as_str()).unwrap_or_default())
        .or_else(|| {
            config.display.from_to.as_deref().and_then(|s| {
                let m = crate::tui::FromToMode::parse(s);
                if m.is_none() {
                    tracing::warn!("ignoring invalid [display] from_to = {s:?}");
                }
                m
            })
        })
        .unwrap_or_default()
}

/// The TUI's live security detectors: the same detection the batch path runs,
/// built from the same flags (arm-for-arm with `DetectionEngines::armed_kinds`).
///
/// The TUI is a PASSIVE observer — it fires findings into a shared engine for
/// the security-findings view, but never acts on the kill/jail effects a
/// detection can also carry. A run with no detector armed builds no engine,
/// and the view says nothing was watching rather than reading as "all clear".
struct LiveDetectors {
    /// `-K`/`--kill-target` directives that parsed; the malformed are dropped.
    kill_targets: Vec<crate::security::scanner_kill::KillTarget>,
    /// Armed by `--kill-scanner` or `[security] kill_scanner`.
    scanner: Option<crate::security::ScannerDetector>,
    /// Armed by `--fraud-detect` or `[security] fraud_detect`.
    fraud: Option<crate::security::FraudDetector>,
    /// Armed by `--digest-leak`.
    digest: Option<crate::security::DigestLeakDetector>,
    /// Armed by `--reg-flood`.
    reg_flood: Option<crate::security::RegFloodDetector>,
    /// `--hep-allow-kill`, carried into every detection's policy.
    hep_allow_kill: bool,
}

impl LiveDetectors {
    /// Build every detector this run's flags and config arm.
    fn from_cli(cli: &Cli, config: &Config) -> Self {
        let kill_targets: Vec<crate::security::scanner_kill::KillTarget> = cli
            .security_args
            .kill_target
            .iter()
            .filter_map(|s| crate::security::scanner_kill::KillTarget::parse(s).ok())
            .collect();
        let scanner = if cli.scanner_detection(config) {
            let custom = cli
                .security_args
                .kill_ua
                .as_deref()
                .map(|s| vec![s.to_string()])
                .unwrap_or_default();
            Some(crate::security::ScannerDetector::with_thresholds(
                &custom,
                cli.scanner_thresholds(config),
            ))
        } else {
            None
        };
        let fraud = crate::app::batch::build_fraud_detector(cli, config);
        let digest = cli
            .security_args
            .digest_leak
            .then(crate::security::DigestLeakDetector::new);
        let reg_flood = cli
            .security_args
            .reg_flood
            .then(|| crate::security::RegFloodDetector::with_policy(cli.reg_flood_policy(config)));
        Self {
            kill_targets,
            scanner,
            fraud,
            digest,
            reg_flood,
            hep_allow_kill: cli.security_args.hep_allow_kill,
        }
    }

    /// The detector kinds armed, by the name each files findings under,
    /// sorted. Empty when nothing is watching.
    fn armed(&self) -> Vec<String> {
        let mut armed: Vec<String> = Vec::new();
        if self.scanner.is_some() || !self.kill_targets.is_empty() {
            armed.push("scanner".to_string());
        }
        if self.fraud.is_some() {
            armed.push("fraud".to_string());
        }
        if self.digest.is_some() {
            armed.push("digest".to_string());
        }
        if self.reg_flood.is_some() {
            armed.push("reg_flood".to_string());
        }
        armed.sort_unstable();
        armed
    }

    /// Run the armed detectors over one parsed packet and file every alert
    /// into `engine`.
    ///
    /// Re-parses the SIP the pipeline just stored (a ParsedPacket carries
    /// bytes, not a parsed message). Only the Alert effect is taken — the TUI
    /// is a passive observer and never acts on a detection's kill/jail.
    fn observe(
        &mut self,
        pp: &crate::capture::ParsedPacket,
        ds: &RwLock<DialogStore>,
        engine: &RwLock<crate::security::AlertEngine>,
    ) {
        let Ok(sip_msg) = crate::sip::parser::parse_sip(
            &pp.payload,
            pp.timestamp,
            pp.src_addr,
            pp.dst_addr,
            pp.src_port,
            pp.dst_port,
            pp.transport,
        ) else {
            return;
        };
        let effects = {
            let dialog_guard = ds.read();
            let dialog = dialog_guard.dialog_of(&sip_msg);
            let mut detectors = crate::security::detectors::Detectors {
                scanner: self.scanner.as_mut(),
                fraud: self.fraud.as_mut(),
                digest: self.digest.as_mut(),
                reg_flood: self.reg_flood.as_mut(),
                kill_targets: &self.kill_targets,
            };
            let policy = crate::security::detectors::Policy {
                fail2ban: false,
                hep_allow_kill: self.hep_allow_kill,
                origin: pp.input_origin,
                kill_armed: false,
                kill_response_code: 0,
            };
            crate::security::detectors::run_detectors(&mut detectors, &sip_msg, dialog, policy)
        };
        for effect in effects {
            if let crate::security::detectors::Effect::Alert {
                detector,
                src_ip,
                detail,
            } = effect
            {
                use crate::security::detectors::DetectorKind;
                let kind = match detector {
                    DetectorKind::Scanner => "scanner",
                    DetectorKind::Fraud => "fraud",
                    DetectorKind::Digest => "digest",
                    DetectorKind::RegFlood => "reg_flood",
                };
                engine
                    .write()
                    .fire(kind, src_ip, &detail, sip_msg.timestamp);
            }
        }
    }
}

/// The TUI's operator notes from `--notes`.
///
/// # Arguments
///
/// * `path` — the `--notes` value, if any.
///
/// # Returns
///
/// The file's notes when it exists, or an empty session when it does not yet
/// (its first save creates it), paired with the path the save dialog's Notes
/// format defaults to. No path, no notes and no default.
///
/// # Errors
///
/// [`crate::annotate::NotesFileError`] when the file exists and cannot be
/// read or holds a line sipnab refuses. The caller stops the run on it before
/// the terminal is taken, where the refusal can be read.
pub(crate) fn tui_notes(
    path: Option<&str>,
) -> Result<(crate::annotate::Notes, Option<std::path::PathBuf>), crate::annotate::NotesFileError> {
    let Some(path) = path else {
        return Ok((crate::annotate::Notes::new(), None));
    };
    let p = std::path::PathBuf::from(path);
    let notes = if p.exists() {
        crate::annotate::Notes::load(&p)?
    } else {
        crate::annotate::Notes::new()
    };
    Ok((notes, Some(p)))
}

/// Heavy wiring, in order: optionally starts the standalone Prometheus
/// metrics server; spawns the "tui-processor" thread that drains the packet
/// channel, drives the shared pipeline into the stores, lazily opens and
/// writes the `-O` pcap/pcapng file, decrypts SRTP/DTLS-SRTP media when
/// configured, and sweeps reassembly/idle state every 5 s; starts the REST
/// API, metrics and MCP-over-HTTP companions via `start_servers` (never MCP
/// stdio — the TUI owns stdout); takes over the terminal for the TUI main
/// loop; and on TUI exit
/// requests process-wide shutdown, joins the processing thread, and drops
/// the capture handle. Exits the process on thread-spawn or server-start
/// failure.
pub fn run_tui_mode(
    cli: Cli,
    config: Config,
    origin: crate::config::ConfigOrigin,
    capture_config: CaptureConfig,
    mut launched: crate::app::bootstrap::Launched,
    policy: CapturePolicy,
    #[cfg(feature = "metrics")] _metrics_bind_addr: Option<std::net::SocketAddr>,
) {
    // Taken as the bundle rather than unpacked at the call site, for the same
    // reason `BatchProcessing` is one argument: everything in it was obtained
    // in the privileged window before the capture opened and cannot be
    // obtained again here, so they travel together or a later one gets left
    // behind.
    //
    // Moved field by field rather than destructured, so the fields this mode
    // does not read -- the raw scanner-kill socket among them -- stay owned by
    // `launched` and are dropped when it goes out of scope at the end of the
    // run. A `..` pattern would close that socket here instead, which is a
    // lifetime change nobody asked for.
    let handle = launched.handle;
    let rx = launched.rx;
    // The runtime BPF-filter reconfigure handles (Some only for a single/fanout
    // live capture), handed to the App so `B`'s Enter can re-apply the filter.
    let reconfigure_control = launched.reconfigure_control;
    let reconfigure_outcomes = launched.reconfigure_outcomes;
    let no_rtp = cli.no_rtp(&config);

    let action_trail = open_action_trail(&cli);

    // The operator's notes file (`--notes`), read before the terminal is
    // taken so a file sipnab cannot accept stops the run where the refusal can
    // be read. A path that does not exist yet starts an empty session whose
    // notes save there.
    let (notes, notes_path) = tui_notes(cli.name_args.notes.as_deref()).unwrap_or_else(|e| {
        stderr_line!(
            "--notes {}: {e}. sipnab will not start the TUI on it",
            cli.name_args.notes.as_deref().unwrap_or_default()
        );
        crate::capture::archive::release_run_and_exit(2);
    });

    // Read before the capture config moves into the processing thread below.
    let bpf_filter = bpf_status_text(&capture_config);
    let bpf_filter_generated = capture_config.bpf_filter_generated;

    let (dialog_store, stream_store) = build_stores(&cli, &config, &launched.relay.snapshot);

    let relay = start_relay_reconciler(launched.relay.ready.take(), &stream_store);

    // Shared pause flag between TUI and processing thread
    let paused_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // Taken BEFORE `rx` moves into the thread below. The meter is a cheap
    // shared handle; `PacketRx` is not `Clone`, so reading it afterwards would
    // be a borrow of a moved value.
    //
    // No longer gated on `metrics`: `runtime_stats` and `GET /v1/runtime` read
    // the queue depth too, and with this behind that feature both published a
    // confident `0` for a queue they could not see.
    let capture_meter = Some(rx.meter());
    let end_meter = rx.meter();
    // The same meter, for the HEP senders view: a `-L` listener hangs its
    // roster on it once the capture starts, and the view reads it each frame.
    let tui_capture_meter = capture_meter.clone();

    // Live security detectors: see `LiveDetectors`. The TUI never acts on a
    // detection; it only fills the findings ring the security view reads.
    let live_detectors = LiveDetectors::from_cli(&cli, &config);
    let sec_armed = live_detectors.armed();
    // The TUI never answers a scanner (it has no kill worker), so this is
    // `detect_only` or `not_answering` whenever scanner detection is armed.
    let sec_scanner_response = crate::security::findings::ScannerResponse::for_run(
        sec_armed.iter().any(|k| k == "scanner"),
        cli.kill_scanner_detect_only(&config),
        false,
    );
    // A plain accumulating engine: the TUI does not want the syslog/json/exec
    // alert channels (those are batch OUTPUT), only the findings ring the view
    // reads through `build_report`.
    let security_engine: Option<std::sync::Arc<RwLock<crate::security::AlertEngine>>> =
        (!sec_armed.is_empty()).then(|| {
            std::sync::Arc::new(RwLock::new(crate::security::AlertEngine::new(
                Vec::new(),
                None,
            )))
        });

    // Actions, with their journal, before any server listens: a journal that
    // cannot be used refuses the run here.
    let actions = crate::app::servers::start_actions(&cli, &config).unwrap_or_else(|e| {
        stderr_line!("{e}");
        crate::capture::archive::release_run_and_exit(2);
    });

    // `O` in the TUI changes the capture for the MCP server beside it too.
    let second_read = Arc::new(parking_lot::Mutex::new(launched.second_read));
    // Before the packet thread, which is handed the servers'
    // `source_exhausted` flag to flip when the input is read to the end.
    let servers = start_tui_servers(
        &cli,
        &config,
        (&dialog_store, &stream_store),
        TuiDetections {
            engine: security_engine.as_ref(),
            armed: &sec_armed,
            scanner_response: sec_scanner_response,
        },
        &actions,
        Arc::clone(&second_read),
        capture_meter,
    );
    let source_exhausted = servers.as_ref().and_then(|h| h.source_exhausted.clone());
    let persistence_gate = servers.as_ref().map(|h| Arc::clone(&h.persistence_gate));
    // The packet thread says here why it stopped on `--autostop`; the session
    // shows it on the status line.
    let status_feed = crate::tui::StatusFeed::default();

    let processing_thread = spawn_tui_processor(TuiProcessorInputs {
        cli: cli.clone(),
        split: (policy.split_bytes, policy.split_duration, policy.split_keep),
        // Resolved before the move: the thread owns a Cli clone but not the
        // Config, and the cap needs both.
        reassembly_cap: cli.max_reassembly_limit(&config),
        // The same for the pipeline options: `[capture] hep_parse` lives in the
        // Config. Built once, from the function a capture opened inside the
        // session uses too, so the two classify alike.
        pipeline_opts: tui_pipeline_options(&cli, &config, no_rtp),
        relay_orphans: relay.orphans,
        dialogs: Arc::clone(&dialog_store),
        streams: Arc::clone(&stream_store),
        rx,
        paused: Arc::clone(&paused_flag),
        live_detectors,
        security_engine: security_engine.clone(),
        max_count: capture_config.count,
        duration: capture_config.duration,
        source_exhausted,
        persistence_gate,
        autostop: (policy.autostop_duration, policy.autostop_filesize_bytes),
        status_feed: Some(status_feed.clone()),
    });

    // Build resolved theme and keymap from config
    let mut theme = crate::tui::Theme::from_config(&config.theme);
    let keymap = crate::tui::Keymap::from_config(&config.keybindings);
    // sngrep mode: `--sngrep-mode` / `--no-sngrep-mode`, else `[display] sngrep_mode`.
    if cli.sngrep_mode(&config) {
        crate::tui::enable_sngrep_mode(&mut theme);
    }
    let config_save = crate::config::save_target(
        origin.source.as_deref(),
        crate::config::default_user_config_path().as_deref(),
    );
    let name_setup = build_name_setup(&cli, &config, &config_save);

    // From/To column default: CLI flag wins, then the [display] from_to config
    // value (warned + ignored if invalid), else the built-in Default.
    let from_to_mode = resolve_from_to_mode(&cli, &config);

    // Run TUI on the main thread
    // Held until the end of the run, after the threads are joined and the
    // trail is closed, so a TUI that could not start still shuts down like
    // any other run. Only then does it decide the exit status: a TUI that
    // never drew must not report success (TTY-EXIT-1).
    let tui_failure = crate::tui::run_tui_with_pause(
        Arc::clone(&dialog_store),
        Arc::clone(&stream_store),
        Some(paused_flag),
        crate::tui::TuiOptions {
            theme,
            keymap,
            capture_meter: tui_capture_meter,
            config_save: crate::tui::ConfigSave(config_save),
            startup_notice: startup_notice(
                crate::config::config_notice(origin.source.as_deref(), &origin.shadowed),
                crate::tui::DisplayPrefs::ignored_notice(&config.display, cli.sngrep_mode(&config)),
                servers.as_ref().and_then(|h| h.mcp_http_addr),
                cli.mcp_tls_files(&config).0.is_some(),
            ),
            // The same notice the plan logged: the TUI writes no container
            // for the config's `[[vcon.rule]]`.
            vcon_rules_unrun: crate::app::bootstrap::tui_export_notice(
                &cli,
                &config,
                &crate::app::bootstrap::RunMode::Tui,
            ),
            visible_columns: config.display.visible_columns.clone(),
            name_setup,
            from_to_mode,
            // Resolved here because this is where cli and config are both in
            // scope. `None` propagates as "undeclared", which the MOS resolver
            // distinguishes from "declared the default".
            declared_one_way_delay_ms: cli.declared_one_way_delay_ms(&config),
            // Resolved ONCE, here, and handed to every view through the App.
            // `bootstrap::load_config` has already refused an unreachable
            // middle, so this value is known good by the time a pane paints
            // with it.
            quality_bands: cli.quality_bands(&config),
            alias_thresholds: cli.alias_thresholds(&config),
            // The save dialog writes wherever the analyst types, and the
            // capture on screen is the obvious name to reach for.
            protected_inputs: crate::capture::output_guard::ProtectedInputs::new(
                &cli.capture_args.input,
                &[],
                cli.capture_args.recursive,
            ),
            bpf_filter,
            bpf_filter_generated,
            action_trail: action_trail.clone(),
            // The relay-statistics view's ask state (ST8): a relay + permit when
            // this run can transmit, or which invocation refusal applies.
            relay_query: build_tui_relay_query(
                &cli,
                relay.query_permit,
                // Planning refused an unusable rule, so an error cannot reach here.
                cli.engine_selection(&config).ok().flatten().as_ref(),
            ),
            // The TFPS-observe view's locator: the same `tfps_ctl` resolution the
            // server door uses, so the view asks the peer this run was pointed at.
            tfps_access: cli.tfps_locator(&config),
            // The security-findings view's engine + armed list: the same engine
            // the capture thread fires into, and the detector kinds it armed.
            // None/empty when no detector was armed.
            alert_engine: security_engine,
            armed_detections: sec_armed,
            scanner_response: sec_scanner_response,
            // C5: the view inherits the run's poll interval, showing it in the
            // header and re-asking on it.
            relay_stats_interval: cli.rtp_args.relay_stats_interval,
            // Runtime BPF re-apply (Some only for a single/fanout live device).
            reconfigure_control,
            reconfigure_outcomes,
            // The editor re-scans a single offline input under a new filter;
            // a multi-file input or a live device leaves this None.
            capture_mode: Some(tui_capture_mode(&cli, &config)),
            // A capture opened inside the session is classified as the live
            // capture thread classifies, from the same function.
            capture_options: tui_pipeline_options(&cli, &config, no_rtp),
            second_read,
            rescan_path: (cli.capture_args.input.len() == 1)
                .then(|| std::path::PathBuf::from(&cli.capture_args.input[0])),
            // The source words the call list's `Y` puts in the command line
            // it copies.
            capture_source: tui_capture_source(&cli, &config),
            // The same test `tui_capture_mode` uses for its `Offline (...)`
            // label: any `-I` input means no live capture runs.
            offline: !cli.capture_args.input.is_empty(),
            notes,
            notes_path,
            // -c / --calls-only: the session opens filtered to calls (#474).
            calls_only: cli.mode_args.calls_only,
            // --filter / [filter] expression: pre-filled in F7's Expression
            // field and applied (#841).
            filter_expression: crate::app::bootstrap::typed_filter_text(&cli, &config),
            mouse_capture_off: tui_mouse_capture_off(&config),
            view_filter_detail: tui_view_filter_detail(&config),
            // `[display]` keys over the mode's defaults (CLI > key > mode).
            display: Some(crate::tui::DisplayPrefs::resolve(
                &config.display,
                cli.sngrep_mode(&config),
            )),
            csv_columns: tui_csv_columns(&config),
            status_feed: Some(status_feed),
        },
    )
    .err();
    TuiRunEnd {
        tui_failure,
        actions,
        action_trail,
        processing_thread,
        meter: end_meter,
        relay_thread: relay.thread,
        handle,
    }
    .finish();
}

/// What is left to stop once the TUI returns, in the order it is stopped.
struct TuiRunEnd {
    /// Why the TUI could not start, when it could not.
    tui_failure: Option<anyhow::Error>,
    /// The actions service, stopped first.
    actions: crate::security::actions::Actions,
    /// The action trail, closed after the actions stop.
    action_trail: Option<Arc<crate::tui::action_trail::ActionTrail>>,
    /// The packet processing thread, which returns how the capture ended.
    processing_thread: std::thread::JoinHandle<PacketsEnd>,
    /// The packet channel's meter, for what the capture left behind.
    meter: crate::capture::channel::CaptureMeter,
    /// The rtpengine reconciler thread, when one runs.
    relay_thread: Option<std::thread::JoinHandle<()>>,
    /// The capture handle, dropped last.
    handle: capture::CaptureHandle,
}

impl TuiRunEnd {
    /// Stop everything the TUI run started, then decide the exit status.
    ///
    /// # Side effects
    ///
    /// Requests process-wide shutdown and joins the threads; exits the
    /// process (code 1) when the TUI could not start.
    fn finish(self) {
        if let Some(e) = self.tui_failure.as_ref() {
            tracing::error!("TUI error: {e}");
        }
        // A clean stop, journaled if no action is in flight; one that is stays
        // in doubt for the next start, and is not waited for.
        self.actions.stop(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        );

        // AFTER the TUI returns, so the terminal has left the alternate screen and
        // this line survives on the operator's scrollback. Point 4 of the decision
        // in `crate::tui::action_trail`: a status line inside a full-screen UI that
        // the operator was not looking at is not a notification, and an incomplete
        // trail is exactly the thing they must not learn about from the file weeks
        // later.
        if let Some(trail) = self.action_trail.as_ref() {
            report_trail_close(trail);
        }

        // Signal shutdown and wait for threads
        // The TUI has exited; signal shutdown so processing thread stops
        signals::request_shutdown();
        let packets = join_tui_threads(self.processing_thread, self.relay_thread);
        if let Some(packets) = packets
            && capture_thread_ended(&self.handle)
        {
            crate::app::batch::report_capture_end(&self.meter, packets.0, packets.1);
        }

        // The stores are final: what the fleet member still holds goes to
        // its center, or waits in its spool for the next start.
        #[cfg(feature = "api")]
        crate::app::fleet_member::finish(crate::app::fleet_member::FINAL_FLUSH);

        drop(self.handle);

        // eprintln (not only tracing) so the reason survives logging being off:
        // it decides the exit status, and a status with no reason is the defect
        // this replaces.
        if let Some(e) = self.tui_failure {
            stderr_line!(
                "sipnab: the terminal UI could not start: {e}. It needs a terminal; \
                 add -N for a run without one."
            );
            crate::capture::archive::release_run_and_exit(1);
        }
    }
}

/// How the packet thread ended, and how many packets `-O` did not get.
type PacketsEnd = (LoopEnd, u64);

/// Whether the capture thread has ended, after waiting for it as long as a
/// live source takes to count what it leaves. A file reader blocked on a pipe
/// does not end, and the TUI does not wait for it: then nothing is reported,
/// `no drops` included.
fn capture_thread_ended(handle: &capture::CaptureHandle) -> bool {
    let by = std::time::Instant::now() + std::time::Duration::from_millis(500);
    while !handle.thread.is_finished() {
        if std::time::Instant::now() >= by {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    true
}

/// Join the processing thread, then the reconciler thread, reporting a
/// panic in either. Returns what the processing thread did.
fn join_tui_threads<T>(
    processing_thread: std::thread::JoinHandle<T>,
    relay_thread: Option<std::thread::JoinHandle<()>>,
) -> Option<T> {
    let processed = processing_thread
        .join()
        .inspect_err(|e| {
            tracing::error!(
                "Processing thread panicked: {}",
                crate::crash::panic_message(e.as_ref())
            );
        })
        .ok();

    // ONLY after the processing thread is joined. It owned the only sink, so
    // its exit is what drops the sink, closes the hand-off queue and ends the
    // reconciler's loop. Joining the reconciler first would wait on a queue
    // that nothing had closed yet, and the run would never exit.
    if let Some(join) = relay_thread
        && join.join().is_err()
    {
        tracing::warn!("the rtpengine reconciler thread panicked");
    }
    processed
}

/// The operator's action trail (`--tui-audit-file`), opened with its first
/// record, or `None` when none was asked for.
///
/// Opened before any thread `run_tui_mode` spawns and before the terminal is
/// taken. A path that cannot be opened stops the run HERE, which is the
/// fail-closed half of AUDIT2: refusing costs nothing at this point, and an
/// operator who asked for a trail and silently got a run that recorded
/// nothing would find out when they went looking for it -- the one moment it
/// cannot be recreated. What a write that fails LATER does is the opposite
/// call, and `crate::tui::action_trail` states why.
///
/// # Side effects
///
/// Exits the process (code 2) when the file cannot be opened.
fn open_action_trail(cli: &Cli) -> Option<Arc<crate::tui::action_trail::ActionTrail>> {
    let path = cli.security_args.tui_audit_file.as_deref()?;
    let trail = crate::tui::action_trail::ActionTrail::open(std::path::Path::new(path))
        .unwrap_or_else(|e| {
            stderr_line!(
                "--tui-audit-file {path}: {e}. sipnab refuses to run the TUI \
                 without the action trail it was asked for"
            );
            crate::capture::archive::release_run_and_exit(2);
        });
    // The first action of the session, and the one every later record
    // is relative to: a filter or an export means nothing without the
    // capture it was applied to. Named from the same flags the capture
    // path uses -- see `capture_opened_target`.
    let opened = capture_opened_target(cli);
    trail.record(&crate::tui::action_trail::ActionRecord {
        action: "capture_opened",
        target: &opened,
        format: "",
        outcome: "ok",
        error: "",
    });
    Some(Arc::new(trail))
}

/// Close the action trail and tell the operator, on stderr and in the log,
/// anything they must know about it.
fn report_trail_close(trail: &crate::tui::action_trail::ActionTrail) {
    for problem in trail_close_problems(trail) {
        stderr_line!("{problem}");
        tracing::error!("{problem}");
    }
}

/// Close the action trail and return what the operator must be told: a
/// closing record that could not be written, then whether the trail is
/// incomplete.
fn trail_close_problems(trail: &crate::tui::action_trail::ActionTrail) -> Vec<String> {
    // The closing record FIRST, so `exit_notice` below reports the state
    // after it: a closing write that itself failed is part of what the
    // operator has to be told.
    let closing = trail.close_session();
    [closing, trail.exit_notice()]
        .into_iter()
        .flatten()
        .collect()
}

/// What starting RE4's reconciler produced for the TUI.
#[derive(Default)]
struct TuiRelay {
    /// Where the processing thread hands orphaned streams, when a reconciler
    /// runs.
    orphans: Option<crate::relay::reconcile::OrphanSink>,
    /// The reconciler's thread, joined after the processing thread.
    thread: Option<std::thread::JoinHandle<()>>,
    /// The run's transmit permit, for the relay-statistics view.
    query_permit: Option<crate::security::transmit_guard::TransmitPermit>,
}

/// Start RE4's second trigger, when launch left a reconciler ready.
///
/// The store starts recording the sockets of streams nothing explains only
/// when there is a reconciler to offer them to, and the reconciler runs on its
/// own thread so the capture path never waits on a relay. Both ends of the
/// arrangement are set up here, or neither. The relay-statistics view (ST8)
/// transmits too, and a live source grants exactly one permit for the run.
/// The permit is `Copy` -- it is proof the source is live, not a single-use
/// ticket -- so the view holds a copy of the same one the reconciler took.
/// `None` when the source is a file: the view then reports `not_permitted`
/// rather than asking.
fn start_relay_reconciler(
    ready: Option<crate::app::bootstrap::ReadyReconciler>,
    stream_store: &Arc<RwLock<StreamStore>>,
) -> TuiRelay {
    let Some(ready) = ready else {
        return TuiRelay::default();
    };
    let (sink, orphan_rx) = crate::relay::reconcile::orphan_channel();
    stream_store.write().record_new_orphans(true);
    match crate::app::relay_reconciler::spawn(
        ready.reconciler,
        ready.permit,
        orphan_rx,
        Arc::clone(stream_store),
    ) {
        Ok(join) => TuiRelay {
            orphans: Some(sink),
            thread: Some(join),
            query_permit: Some(ready.permit),
        },
        Err(e) => {
            // A capture is still worth taking when the enrichment
            // cannot start. Stop recording, so the store does not
            // accumulate sockets nothing will ever drain.
            tracing::warn!(
                "could not start the rtpengine reconciler ({e}); streams the \
                 signaling does not explain will stay unattributed"
            );
            stream_store.write().record_new_orphans(false);
            TuiRelay {
                query_permit: Some(ready.permit),
                ..TuiRelay::default()
            }
        }
    }
}

/// The TUI's live detectors, for the MCP `security_findings` tool: the
/// engine the packet thread fires into and the detector kinds it armed.
struct TuiDetections<'a> {
    /// The findings engine; `None` when no detector is armed.
    engine: Option<&'a Arc<RwLock<crate::security::AlertEngine>>>,
    /// The armed detector kinds, by the name each files findings under.
    armed: &'a [String],
    /// Whether scanners are answered; never `Answering` in the TUI.
    scanner_response: crate::security::findings::ScannerResponse,
}

/// The detector kinds `security_findings` reports, as the static names
/// `Selection::armed_detections` carries. A name outside the known four is
/// dropped rather than invented.
fn armed_kinds(armed: &[String]) -> Vec<&'static str> {
    const KINDS: [&str; 4] = ["digest", "fraud", "reg_flood", "scanner"];
    armed
        .iter()
        .filter_map(|a| KINDS.iter().copied().find(|k| k == a))
        .collect()
}

/// The status-line notice the session opens with: the config notice, a
/// `[display]` key the mode ignores ([`crate::tui::DisplayPrefs::ignored_notice`]),
/// and where MCP over HTTP is listening when it runs beside the TUI.
///
/// These are on screen because nothing else in a TUI run says them: the
/// run logs only errors, and with `--mcp-bind 127.0.0.1:0` the port is the
/// kernel's choice.
fn startup_notice(
    config: Option<String>,
    display: Option<String>,
    mcp_http: Option<std::net::SocketAddr>,
    https: bool,
) -> Option<String> {
    let mcp = mcp_http.map(|addr| {
        format!(
            "MCP over HTTP at {}://{addr}/mcp",
            if https { "https" } else { "http" }
        )
    });
    let notices: Vec<String> = config.into_iter().chain(display).chain(mcp).collect();
    (!notices.is_empty()).then(|| notices.join(" | "))
}

/// Start the servers the TUI run asked for: the REST API (`--api`), metrics
/// (`--metrics`) and MCP over HTTP (`--mcp --mcp-transport http`). MCP over
/// stdio is never started here: the TUI owns stdout, and `Cli::normalize`
/// sends a stdio run to the headless mode.
///
/// # Side effects
///
/// Exits the process (code 2) when a server cannot start. Every listener is
/// bound before this returns, so the refusal is printed before the TUI takes
/// the terminal.
fn start_tui_servers(
    cli: &Cli,
    config: &Config,
    (dialog_store, stream_store): (&Arc<RwLock<DialogStore>>, &Arc<RwLock<StreamStore>>),
    detections: TuiDetections<'_>,
    actions: &crate::security::actions::Actions,
    second_read: crate::capture::file::SharedSecondRead,
    capture_meter: Option<crate::capture::channel::CaptureMeter>,
) -> Option<crate::app::servers::ServerHandles> {
    crate::app::servers::start_servers(
        cli,
        dialog_store,
        stream_store,
        detections.engine,
        crate::app::servers::Selection {
            // The TUI does not fill a ring today: its capture loop is a
            // different path, and handing the server an empty ring would make
            // every live pointer answer "nothing retained" where "no ring" is
            // the truth.
            evidence_ring: None,
            second_read,
            mcp_tools: cli.mcp_tool_selection(config).unwrap_or_default(),
            mcp_output_schemas: cli.mcp_output_schemas(config),
            api_allowed_hosts: cli.api_allowed_hosts(config),
            metrics_allowed_hosts: cli.metrics_allowed_hosts(config),
            api_console: cli.api_console(config),
            plain_http: cli.plain_http(config),
            hep_listening: cli.hep_listen(config).is_some(),
            live_source: crate::app::servers::live_source_name(cli, config),
            api_tls: cli.api_tls_files(config),
            mcp_tls: cli.mcp_tls_files(config),
            metrics_tls: cli.metrics_tls_files(config),
            api_client_auth: cli.api_client_auth(config),
            mcp_client_auth: cli.mcp_client_auth(config),
            mcp_row_cap: cli.mcp_row_cap(config),
            mcp_body_cap: cli.mcp_body_cap(config),
            mcp_response_cap: cli.mcp_response_cap(config),
            mcp_wait_seconds: cli.mcp_wait_cap(config),
            mcp_sweep: cli.mcp_sweep_limits(config),
            mcp_sweep_jobs: cli.mcp_sweep_job_limits(config),
            api_row_cap: cli.api_row_cap(config),
            api_rate_limit_per_peer: cli.api_peer_rate_limit(config),
            max_tracked_peers: cli.tracked_peer_capacity(config),
            metrics_max_conn: cli.metrics_conn_cap(config),
            actions: actions.clone(),
            mcp_max_findings: cli.mcp_findings_cap(config),
            tfps: cli.tfps_locator(config),
            api: true,
            // MCP over HTTP serves beside the TUI. `start_servers` starts it
            // only for `--mcp`, and stdio never reaches this mode.
            mcp: true,
            metrics: true,
            // The detectors the TUI's packet thread runs, so
            // `security_findings` reports what the security view shows.
            armed_detections: armed_kinds(detections.armed),
            scanner_response: detections.scanner_response,
            pipeline_options: crate::app::server_pipeline_options(cli, config),
            alias_thresholds: cli.alias_thresholds(config),
            // Planning refused an unusable rule, so an error cannot reach here.
            relay_engines: cli.engine_selection(config).ok().flatten(),
            // The TUI loop runs no vCon exporter: an export flag sends the
            // run headless (`Cli::normalize`), and a `[[vcon.rule]]` writes
            // nothing here (`bootstrap::tui_export_notice` says so). So the
            // gate counts the writers the TUI does run, `-O` among them, and
            // not `persists_content`, which would count the rule and report a
            // writer this run lacks.
            persists_content: cli.writes_content_outside_vcon(),
            vcon_spools: crate::app::vcon_spool::spools(cli, config),
            // Refused already by `bootstrap::plan`, so an error here cannot
            // happen; were it to, the run reports nothing rather than stop.
            #[cfg(feature = "api")]
            fleet_member: crate::app::fleet_member::MemberPlan::resolve(cli, config)
                .ok()
                .flatten(),
            #[cfg(feature = "api")]
            fleet_center: config
                .fleet
                .mcp_center_file()
                .map(std::path::Path::to_path_buf),
            vcon_fetch: config.vcon_fetch.clone(),
            live_audio: crate::app::bootstrap::live_audio_filters(cli, config),
        },
        // No transmit permit: the rtpengine reconciler took this run's, so
        // MCP `query_relay` and the REST relay routes (ST5) both answer
        // `not_permitted` beside the TUI. An operator who wants relay
        // statistics from a server runs it headless (`-N`), where the permit
        // is threaded to the doors.
        #[cfg(any(feature = "api", feature = "mcp"))]
        None,
        capture_meter,
    )
    .unwrap_or_else(|e| {
        // The whole chain: `{e}` alone prints only the outermost context.
        stderr_line!("{e:#}");
        crate::capture::archive::release_run_and_exit(2);
    })
}

/// Everything the "tui-processor" thread takes ownership of.
struct TuiProcessorInputs {
    /// The run's flags (a clone: the TUI keeps its own).
    cli: Cli,
    /// `-O` rotation: bytes, duration, files kept.
    split: (Option<u64>, Option<std::time::Duration>, Option<u32>),
    /// Reassembly session cap.
    reassembly_cap: usize,
    /// How the pipeline classifies.
    pipeline_opts: crate::pipeline::PipelineOptions,
    /// Where orphaned streams go for the relay to explain.
    relay_orphans: Option<crate::relay::reconcile::OrphanSink>,
    /// The dialogs the TUI shows.
    dialogs: Arc<RwLock<DialogStore>>,
    /// The streams the TUI shows.
    streams: Arc<RwLock<StreamStore>>,
    /// The packet channel.
    rx: capture::channel::PacketRx,
    /// The TUI's pause flag.
    paused: Arc<std::sync::atomic::AtomicBool>,
    /// The armed live detectors.
    live_detectors: LiveDetectors,
    /// The engine the detectors fire into; `None` when none is armed.
    security_engine: Option<Arc<RwLock<crate::security::AlertEngine>>>,
    /// `--count`.
    max_count: Option<u64>,
    /// `--duration`.
    duration: Option<std::time::Duration>,
    /// The servers' flag for "the input has been read to the end", which
    /// MCP `capture_status`, `list_dialogs` and `tail_dialogs` report.
    /// `None` when no server runs.
    source_exhausted: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The persistence gate the servers move, which `-O` obeys. `None` when
    /// no server runs.
    persistence_gate: Option<Arc<crate::output::persistence::PersistenceGate>>,
    /// `--autostop`: the duration, and the output size in bytes.
    autostop: (Option<std::time::Duration>, Option<u64>),
    /// Where the thread says why it stopped on `--autostop`, for the status
    /// line. `None` logs only.
    status_feed: Option<crate::tui::StatusFeed>,
}

/// Spawn the packet processing thread.
///
/// # Side effects
///
/// Exits the process (code 1) when the thread cannot be spawned.
fn spawn_tui_processor(inputs: TuiProcessorInputs) -> std::thread::JoinHandle<PacketsEnd> {
    let spawned = std::thread::Builder::new()
        .name("tui-processor".to_string())
        .spawn(move || TuiProcessor::new(inputs).run());
    match spawned {
        Ok(handle) => handle,
        Err(e) => {
            stderr_line!("Failed to spawn processing thread: {e}");
            crate::capture::archive::release_run_and_exit(1);
        }
    }
}

/// The "tui-processor" thread: drains the packet channel into the stores
/// until the channel closes, a limit is reached, or shutdown is requested.
struct TuiProcessor {
    /// Media keys, and `-O` (with the decrypted export when asked for).
    thread: TuiPacketThread,
    /// The packet channel.
    rx: capture::channel::PacketRx,
    /// Wall time for a live device, the capture's own timeline for `-I`: the
    /// TUI reads files too, and there the packet clock and `Utc::now()` are
    /// unrelated. See `batch::SweepClock`.
    sweep_clock: crate::app::batch::SweepClock,
    /// The TUI's pause flag.
    paused: Arc<std::sync::atomic::AtomicBool>,
    /// The armed live detectors.
    live_detectors: LiveDetectors,
    /// The engine the detectors fire into.
    security_engine: Option<Arc<RwLock<crate::security::AlertEngine>>>,
    /// The dialogs, for the idle sweep and the detectors.
    dialogs: Arc<RwLock<DialogStore>>,
    /// `--count`.
    max_count: Option<u64>,
    /// `--duration`.
    duration: Option<std::time::Duration>,
    /// Whether the input is a file (`-I`), which a stop does not wait for.
    reads_file: bool,
    /// Whether the run has been asked to stop: the process-wide flag, read
    /// through a function so a test can drive the loop without it.
    shutdown: fn() -> bool,
    /// The clock `--duration` and `--autostop` read: `Instant::now`, or a
    /// test's clock, so a test can let time pass without waiting for it.
    now: fn() -> std::time::Instant,
    /// Flipped when the loop ends for any reason but a stop; see
    /// `TuiProcessorInputs::source_exhausted`.
    source_exhausted: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// `--autostop`: the duration, and the output size in bytes.
    autostop: (Option<std::time::Duration>, Option<u64>),
    /// Where an `--autostop` stop is reported for the status line.
    status_feed: Option<crate::tui::StatusFeed>,
}

/// When the packet loop started, and until when it reads on once it is asked to
/// end.
struct TuiClock {
    /// The start of the loop, for `--duration` and `--autostop`.
    start: std::time::Instant,
    /// The end of the drain after a stop; `None` until one is asked for.
    drain_until: Option<std::time::Instant>,
    /// The end of the wait for the source after a time limit.
    finish_by: Option<std::time::Instant>,
}

impl TuiProcessor {
    /// Build the thread's state on the thread that runs it.
    fn new(inputs: TuiProcessorInputs) -> Self {
        let cli = &inputs.cli;
        Self {
            thread: TuiPacketThread {
                output: TuiOutput::new(cli, inputs.split)
                    .with_gate(inputs.persistence_gate.clone()),
                processor: capture::PacketProcessor::with_max_sessions(inputs.reassembly_cap)
                    .with_reassembly(!cli.capture_args.no_reassembly)
                    .with_parse_limit(cli.capture_args.limitlen),
                rtp_heuristic: rtp::heuristic::RtpHeuristic::new(),
                media: TuiMedia::from_cli(cli),
                opts: inputs.pipeline_opts,
                relay_orphans: inputs.relay_orphans,
                dialogs: Arc::clone(&inputs.dialogs),
                streams: inputs.streams,
            },
            rx: inputs.rx,
            sweep_clock: crate::app::batch::SweepClock::new(cli.has_input()),
            paused: inputs.paused,
            live_detectors: inputs.live_detectors,
            security_engine: inputs.security_engine,
            dialogs: inputs.dialogs,
            max_count: inputs.max_count,
            duration: inputs.duration,
            reads_file: cli.has_input(),
            shutdown: signals::shutdown_requested,
            now: std::time::Instant::now,
            source_exhausted: inputs.source_exhausted,
            autostop: inputs.autostop,
            status_feed: inputs.status_feed,
        }
    }

    /// Process packets until a stop condition, then close the output.
    fn run(mut self) -> PacketsEnd {
        let mut clock = TuiClock {
            start: (self.now)(),
            drain_until: None,
            finish_by: None,
        };
        let mut total_count: u64 = 0;
        if !self.reads_file
            && let Err(e) = self.thread.output.open_at_start()
        {
            let ended = output_failed(&e);
            self.close();
            return (ended, self.thread.output.packets_lost());
        }
        let ended = loop {
            match self.step(&mut clock, &mut total_count) {
                std::ops::ControlFlow::Continue(()) => {}
                std::ops::ControlFlow::Break(ended) => break ended,
            }
        };
        self.close();
        (ended, self.thread.output.packets_lost())
    }

    /// One pass of the loop: the stop check, the sweep, one receive, the
    /// packet, and the limits. `Break` says why the loop ends.
    fn step(
        &mut self,
        clock: &mut TuiClock,
        total_count: &mut u64,
    ) -> std::ops::ControlFlow<LoopEnd> {
        use std::ops::ControlFlow;
        let has_output = self.thread.output.path.is_some();
        if (self.shutdown)()
            && !crate::app::batch::drains_on(
                &mut clock.drain_until,
                (self.now)(),
                &self.rx,
                (self.reads_file, has_output),
                signals::stop_insisted(),
            )
        {
            return ControlFlow::Break(LoopEnd::stopped(self.reads_file, has_output));
        }

        self.sweep_if_due(std::time::Duration::from_secs(5));

        let Some(packet) = self.receive(clock)? else {
            return ControlFlow::Continue(());
        };

        // Offline, this packet's timestamp is what "now" means to the
        // next sweep. Recorded before parsing so undecoded traffic
        // still advances the clock.
        self.sweep_clock.observe(packet.timestamp);

        // Load the pause state once per packet. A paused capture keeps
        // writing to the pcap and advancing reassembly (to prevent
        // buffer overflow and keep TCP reassembly consistent), but its
        // packets are neither analyzed nor counted toward --count.
        let is_paused = self.paused.load(std::sync::atomic::Ordering::Relaxed);

        if let Err(e) = self.process(&packet, is_paused) {
            return ControlFlow::Break(output_failed(&e));
        }

        if count_and_check_limit(is_paused, total_count, self.max_count) {
            return ControlFlow::Break(LoopEnd::Limit);
        }

        let (now, start) = (self.now, clock.start);
        let elapsed = || now().saturating_duration_since(start);
        if self.duration.is_some_and(|d| elapsed() >= d) {
            // A live device stops itself at the same limit, then sends what it
            // captured and ends its input.
            if self.rx.finishes_on_request() {
                return self.finish(clock);
            }
            return ControlFlow::Break(LoopEnd::stopped(self.reads_file, false));
        }
        self.autostop_step(elapsed, clock)
    }

    /// Wait up to 50 ms for the next packet. As in the batch loop, a queue
    /// that ran empty flushes `-O`, and an idle link rotates it and flushes the
    /// rest. `Continue(None)` when nothing came.
    fn receive(
        &mut self,
        clock: &mut TuiClock,
    ) -> std::ops::ControlFlow<LoopEnd, Option<capture::Packet>> {
        use std::ops::ControlFlow;
        if self.rx.is_empty()
            && let Err(e) = self.thread.output.flush_when_due()
        {
            return ControlFlow::Break(output_failed(&e));
        }
        match self.rx.recv_timeout(std::time::Duration::from_millis(50)) {
            Ok(packet) => ControlFlow::Continue(Some(packet)),
            // No packet within the timeout: `--autostop duration` is
            // checked on this wakeup too, or an idle link ran past it.
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                if let Err(e) = self.thread.output.on_quiet_link() {
                    return ControlFlow::Break(output_failed(&e));
                }
                let (now, start) = (self.now, clock.start);
                self.autostop_step(|| now().saturating_duration_since(start), clock)?;
                ControlFlow::Continue(None)
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                ControlFlow::Break(LoopEnd::Input)
            }
        }
    }

    /// Close the output once the loop has ended.
    fn close(&mut self) {
        // Nothing more is read, so no source needs to go on capturing.
        self.rx.request_finish();
        // A second stop signal gives up what the decrypted export still holds.
        let stopped = (self.shutdown)();
        if let Some(line) = self.thread.output.close(signals::stop_insisted()) {
            tracing::info!("sipnab: {line}");
        }
        // Nothing more arrives, so every call and stream is over.
        self.count_ended(crate::event_counts::Look::End);
        // The input is over and no more dialogs arrive, which the servers
        // report as `source_exhausted` -- the batch run's rule, applied here
        // so MCP and REST beside the TUI answer as they do headless. A stop is
        // not an exhausted source: the process is ending.
        if !stopped && let Some(flag) = self.source_exhausted.as_ref() {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Read on until the source ends its input, for a bounded time.
    fn finish(&self, clock: &mut TuiClock) -> std::ops::ControlFlow<LoopEnd> {
        crate::app::batch::finish_after_duration(&mut clock.finish_by, (self.now)())
            .map_break(|()| LoopEnd::Stopped)
    }

    /// End the loop on an `--autostop` limit reached after `elapsed`, by the
    /// headless run's rule: the file size at once, the duration once a source
    /// that can has sent what it captured before it.
    fn autostop_step(
        &self,
        elapsed: impl FnOnce() -> std::time::Duration,
        clock: &mut TuiClock,
    ) -> std::ops::ControlFlow<LoopEnd> {
        use crate::app::batch::AutostopReached;
        if !self.rx.finish_requested() {
            let Some(reached) = self.autostop_reached(elapsed) else {
                return std::ops::ControlFlow::Continue(());
            };
            if !matches!(reached, AutostopReached::Duration(_)) || !self.rx.finishes_on_request() {
                return std::ops::ControlFlow::Break(LoopEnd::Limit);
            }
            self.rx.request_finish();
        }
        self.finish(clock)
    }

    /// Which `--autostop` limit has been reached after `elapsed` of capture, by
    /// the headless run's rule (FILE-1-TUI-AUTOSTOP); the thread then stops,
    /// which closes `-O`.
    ///
    /// # Side effects
    ///
    /// When a limit is reached, logs it and queues its status-line message.
    fn autostop_reached(
        &self,
        elapsed: impl FnOnce() -> std::time::Duration,
    ) -> Option<crate::app::batch::AutostopReached> {
        let reached = crate::app::batch::autostop_reached(
            self.autostop.0,
            self.autostop.1,
            elapsed,
            self.thread.output.run_bytes_written(),
        );
        if let Some(reached) = reached {
            tracing::info!("Autostop: {reached}");
            if let Some(feed) = self.status_feed.as_ref() {
                feed.push(autostop_status(reached, self.thread.output.path.is_some()));
            }
        }
        reached
    }

    /// Sweep reassembly and compact idle dialogs when the sweep is due.
    #[inline]
    fn sweep_if_due(&mut self, interval: std::time::Duration) {
        let Some(now) = self.sweep_clock.take_due(interval) else {
            return;
        };
        self.thread.processor.sweep();
        // No orphan sweep: orphan status is derived from
        // `associated_dialog` at every read, so there is no flag to
        // set — see [`crate::rtp::stream::RtpStream::orphaned`].
        self.count_ended(crate::event_counts::Look::Sweep);
        let compacted = self.dialogs.write().compact_idle(now.get());
        if compacted.messages_evicted > 0 {
            tracing::debug!(
                "idle-dialog compaction: dropped {} messages from {} dialogs",
                compacted.messages_evicted,
                compacted.dialogs_compacted
            );
        }
    }

    /// Count the calls and streams that are over, for `/metrics`.
    fn count_ended(&self, look: crate::event_counts::Look) {
        crate::event_counts::sweep(&self.dialogs, &self.thread.streams, look);
    }

    /// One packet through the pipeline, with live security detection.
    ///
    /// Findings go into the shared engine the security-findings view reads;
    /// nothing a detection could do is acted on. See `LiveDetectors::observe`.
    #[inline]
    fn process(&mut self, packet: &capture::Packet, is_paused: bool) -> anyhow::Result<()> {
        let Self {
            thread,
            live_detectors,
            security_engine,
            dialogs,
            ..
        } = self;
        thread.process(packet, is_paused, |pp| {
            if let Some(engine) = security_engine {
                live_detectors.observe(pp, dialogs, engine);
            }
        })
    }
}

/// Unit tests for the parts of TUI mode that are reachable without a
/// terminal: the pause/`--count` accounting seam, the store wiring, and the
/// name-persistence path resolution.
/// How the TUI classifies packets: the live capture thread, and a capture
/// opened from inside the session, both use this, so neither can drift.
///
/// No SIP port gate: a live capture's BPF, generated from `--portrange`,
/// already filtered.
/// The TUI's `-O`: the writer, opened on the first packet, and in
/// `--pcap-export-mode decrypted` the export that holds packets and rewrites
/// what was decrypted (PCAPX-DEC). The TUI decrypts SRTP but not TLS, so its
/// TLS is copied as captured and counted.
pub struct TuiOutput {
    /// `-O`, when given.
    path: Option<PathBuf>,
    /// `--pcapng`.
    pcapng: bool,
    /// `--pcap-export-mode`.
    mode: PcapExportMode,
    /// Rotation: bytes, duration, files kept.
    split: (Option<u64>, Option<std::time::Duration>, Option<u32>),
    /// `--packet-buffered`.
    packet_buffered: bool,
    /// The PCAP-NG interface name: the capture device, or the input file.
    capture_source: Option<String>,
    /// `--keylog`, for `encrypted+dsb`.
    keylog: Option<String>,
    /// The writer, once the first packet has named the link type.
    writer: Option<PcapWriter>,
    /// The decrypted export, in `--pcap-export-mode decrypted`.
    #[cfg(feature = "tls")]
    export: Option<crate::capture::decrypted_export::DecryptedExport>,
    /// The persistence gate the run's servers move; `None` when none runs.
    gate: Option<Arc<crate::output::persistence::PersistenceGate>>,
    /// Packets not written because the gate was closed.
    withheld: u64,
}

impl TuiOutput {
    /// The `-O` output `cli` asks for, rotating per `split` (bytes, duration,
    /// files kept).
    pub fn new(cli: &Cli, split: (Option<u64>, Option<std::time::Duration>, Option<u32>)) -> Self {
        let mode = cli.tls_args.pcap_export_mode;
        let path = cli.capture_args.output.as_ref().map(PathBuf::from);
        #[cfg(feature = "tls")]
        let export = (mode == PcapExportMode::Decrypted && path.is_some()).then(|| {
            crate::capture::decrypted_export::DecryptedExport::new(
                crate::capture::decrypted_export::reorder_window(),
                crate::capture::decrypted_export::REORDER_BYTE_CAP,
            )
        });
        Self {
            path,
            pcapng: cli.capture_args.pcapng,
            mode,
            split,
            packet_buffered: cli.capture_args.packet_buffered,
            // Record the capture source as the pcapng interface name
            // (SNB-0001): the capture device for live, input for replay.
            capture_source: cli
                .capture_args
                .device
                .clone()
                .or_else(|| cli.primary_input().map(str::to_owned)),
            keylog: cli.tls_args.keylog.clone(),
            writer: None,
            #[cfg(feature = "tls")]
            export,
            gate: None,
            withheld: 0,
        }
    }

    /// The persistence gate the run's servers move, when one runs.
    #[must_use]
    pub fn with_gate(
        mut self,
        gate: Option<Arc<crate::output::persistence::PersistenceGate>>,
    ) -> Self {
        self.gate = gate;
        self
    }

    /// Open the writer before the first packet of a live run, as the headless
    /// run does.
    fn open_at_start(&mut self) -> anyhow::Result<()> {
        if self
            .path
            .as_deref()
            .is_none_or(|path| !crate::capture::writer::opens_before_the_first_packet(path))
        {
            return Ok(());
        }
        // Ethernet, until the first packet says otherwise.
        self.open(1)?;
        if let Some(writer) = self.writer.take() {
            self.writer = Some(
                writer
                    .before_the_first_packet()
                    .map_err(|e| output_failure(&e))?,
            );
        }
        Ok(())
    }

    /// Open the writer for packets of `link_type`, when a path was given and
    /// it is not open.
    fn open(&mut self, link_type: i32) -> anyhow::Result<()> {
        if self.writer.is_none()
            && let Some(ref path) = self.path
        {
            #[cfg(feature = "tls")]
            let section_note = (self.mode == PcapExportMode::Decrypted)
                .then(|| crate::capture::decrypted_export::SECTION_NOTE.to_string());
            #[cfg(not(feature = "tls"))]
            let section_note: Option<String> = None;
            match PcapWriter::with_provenance(
                path,
                link_type,
                crate::capture::PcapWriterOptions {
                    max_file_bytes: self.split.0,
                    max_file_duration: self.split.1,
                    pcapng: self.pcapng,
                    export_mode: self.mode,
                    interface: self.capture_source.as_deref(),
                    provenance: section_note,
                    create: crate::new_file::CreateMode::Replace,
                },
            )
            .map(|w| {
                w.keep_last_splits(self.split.2)
                    .rotate_on_signal()
                    .packet_buffered(self.packet_buffered)
            }) {
                Ok(mut w) => {
                    // Write DSB with keylog content if mode requires it
                    if let Some(ref keylog_path) = self.keylog
                        && let Err(e) = w.maybe_write_keylog_dsb(std::path::Path::new(keylog_path))
                    {
                        tracing::warn!("Failed to write DSB: {e:#}");
                    }
                    self.writer = Some(w);
                }
                Err(e) => anyhow::bail!(
                    "{}",
                    crate::capture::writer::describe_output_error(
                        &e,
                        crate::privilege::dropped_to()
                    )
                ),
            }
        }
        Ok(())
    }

    /// Open the writer on the first packet when it is not open yet, then hold
    /// `packet` (decrypted export) or write it.
    fn on_packet(&mut self, packet: &capture::Packet) -> anyhow::Result<()> {
        self.open(packet.link_type)?;
        // The persistence gate covers `-O` as it covers the exporter: a
        // closed gate keeps the packet out of the file, the decrypted
        // export's hold included, and `close` says how many.
        if self.writer.is_some() && !crate::output::persistence::permits(self.gate.as_deref()) {
            self.withheld = self.withheld.saturating_add(1);
            return Ok(());
        }
        #[cfg(feature = "tls")]
        if let Some(x) = self.export.as_mut()
            && self.writer.is_some()
        {
            x.captured(packet);
            return Ok(());
        }
        if let Some(ref mut w) = self.writer
            && let Err(e) = w.write(packet)
        {
            return Err(output_failure(&e));
        }
        Ok(())
    }

    /// What the run wrote to all its `-O` files together, every split file
    /// counted; `None` without `-O` or before the first packet opened it.
    fn run_bytes_written(&self) -> Option<u64> {
        self.writer.as_ref().map(PcapWriter::run_bytes_written)
    }

    /// Flush `-O` when a flush is due; see `PcapWriter::flush_when_due`.
    fn flush_when_due(&mut self) -> anyhow::Result<()> {
        self.writer
            .as_mut()
            .map_or(Ok(()), PcapWriter::flush_when_due)
            .map_err(|e| output_failure(&e))
    }

    /// Rotate `-O` when due and flush it; see `PcapWriter::on_quiet_link`.
    fn on_quiet_link(&mut self) -> anyhow::Result<()> {
        self.writer
            .as_mut()
            .map_or(Ok(()), PcapWriter::on_quiet_link)
            .map_err(|e| output_failure(&e))
    }

    /// Packets given to `-O` that are not in it. Final after
    /// [`close`](Self::close).
    fn packets_lost(&mut self) -> u64 {
        self.writer.as_mut().map_or(0, PcapWriter::packets_lost)
    }

    /// Write what the decrypted export has held long enough.
    fn drain(&mut self) -> anyhow::Result<()> {
        #[cfg(feature = "tls")]
        if let (Some(x), Some(w)) = (self.export.as_mut(), self.writer.as_mut()) {
            for frame in x.ready() {
                if let Err(e) = crate::capture::decrypted_export::write_frame(w, &frame) {
                    return Err(output_failure(&e));
                }
            }
        }
        Ok(())
    }

    /// Close at the end of a run. `give_up` (a second stop signal)
    /// discards what the decrypted export still holds; otherwise it is
    /// written. Returns the decrypted export's counts line, when there is one.
    pub fn close(&mut self, give_up: bool) -> Option<String> {
        #[cfg(feature = "tls")]
        let summary = self.export.take().map(|mut x| {
            if give_up {
                x.discard();
            } else if let Some(ref mut w) = self.writer {
                for frame in x.finish() {
                    if let Err(e) = crate::capture::decrypted_export::write_frame(w, &frame) {
                        tracing::error!(
                            "Failed to write packet: {}",
                            crate::capture::writer::describe_output_error(
                                &e,
                                crate::privilege::dropped_to()
                            )
                        );
                        break;
                    }
                }
            }
            x.counts().summary_line()
        });
        #[cfg(not(feature = "tls"))]
        let summary = {
            let _ = give_up;
            None
        };
        // Flush the output writer explicitly: BufWriter's Drop discards flush
        // errors (silent truncation on ENOSPC).
        if let Some(ref mut w) = self.writer
            && let Err(e) = w.finish()
        {
            tracing::error!("Output file may be incomplete: {e:#}");
        }
        if self.withheld > 0 {
            tracing::warn!(
                "-O/--output holds a gap: {} packet(s) were not written while {}",
                self.withheld,
                crate::output::persistence::WITHHELD
            );
        }
        summary
    }
}

/// Log why the packet thread cannot go on: `-O` failed.
fn output_failed(e: &anyhow::Error) -> LoopEnd {
    tracing::error!("{e}");
    LoopEnd::Failed
}

/// The error a failed write of `-O` stops the packet thread with.
fn output_failure(e: &anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "Failed to write packet: {}",
        crate::capture::writer::describe_output_error(e, crate::privilege::dropped_to())
    )
}

/// The TUI's media-decryption state: SRTP (`--srtp-keys` and SDES keys from
/// SDP) and DTLS-SRTP (`--dtls-keylog`).
#[derive(Default)]
pub struct TuiMedia {
    /// SRTP context; SDES keys learned from SDP join it.
    #[cfg(feature = "tls")]
    srtp: Option<crate::rtp::srtp::SrtpContext>,
    /// DTLS-SRTP key extractor.
    #[cfg(feature = "tls")]
    dtls: Option<crate::capture::dtls::DtlsSrtpExtractor>,
}

impl TuiMedia {
    /// The media state `cli` asks for.
    pub fn from_cli(cli: &Cli) -> Self {
        #[cfg(feature = "tls")]
        {
            let srtp = {
                let backend = crate::analysis_crypto::default_backend();
                match cli.tls_args.srtp_keys.as_deref() {
                    Some(keyfile) => crate::rtp::srtp::SrtpContext::from_key_file(
                        std::path::Path::new(keyfile),
                        backend,
                    )
                    .map_err(|e| tracing::error!("Failed to load --srtp-keys {keyfile}: {e:#}"))
                    .ok(),
                    // No key file, but SDES keys may still arrive via SDP.
                    None => Some(crate::rtp::srtp::SrtpContext::new(Vec::new(), backend)),
                }
            };
            let dtls = cli.tls_args.dtls_keylog.as_deref().and_then(|keylog| {
                crate::capture::dtls::DtlsSrtpExtractor::from_keylog_file(
                    std::path::Path::new(keylog),
                    crate::analysis_crypto::default_backend(),
                )
                .map_err(|e| tracing::error!("Failed to load --dtls-keylog {keylog}: {e:#}"))
                .ok()
            });
            Self { srtp, dtls }
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = cli;
            Self::default()
        }
    }
}

/// The TUI processing thread's state: everything one captured packet passes
/// through, owned together so the thread hands over a packet rather than
/// eleven values a call site could mismatch.
pub struct TuiPacketThread {
    /// `-O` output, held in decrypted mode.
    pub output: TuiOutput,
    /// Reassembly and decapsulation.
    pub processor: capture::PacketProcessor,
    /// RTP detection for streams no SDP named.
    pub rtp_heuristic: rtp::heuristic::RtpHeuristic,
    /// SRTP and DTLS key material.
    pub media: TuiMedia,
    /// How the pipeline classifies, from the command line and config.
    pub opts: crate::pipeline::PipelineOptions,
    /// Where orphaned streams go for the relay to explain, when one is asked.
    pub relay_orphans: Option<crate::relay::reconcile::OrphanSink>,
    /// The dialogs the TUI shows.
    pub dialogs: Arc<RwLock<DialogStore>>,
    /// The streams the TUI shows.
    pub streams: Arc<RwLock<StreamStore>>,
}

impl TuiPacketThread {
    /// One captured packet: into `-O` (held in decrypted mode), reassembled,
    /// and, unless `paused`, through the pipeline, with `observe` called for
    /// each parsed packet (the live detectors). Then the decrypted export
    /// writes what has waited long enough.
    ///
    /// # Errors
    ///
    /// The output could not be opened or written; the thread stops on it.
    pub fn process(
        &mut self,
        packet: &capture::Packet,
        paused: bool,
        mut observe: impl FnMut(&capture::ParsedPacket),
    ) -> anyhow::Result<()> {
        let Self {
            output,
            processor,
            rtp_heuristic,
            media,
            opts,
            relay_orphans,
            dialogs: ds,
            streams: ss,
        } = self;
        let relay_orphans = relay_orphans.as_ref();
        output.on_packet(packet)?;
        let parsed_packets = processor.process(packet);
        if !paused {
            for pp in &parsed_packets {
                // `--hep-parse`: the TUI reads a sniffed HEP copy as the headless
                // run does, so the dialogs and the live detectors see the SIP
                // inside rather than the UDP datagram that carried it.
                let Some(pp) = crate::pipeline::apply_hep_parse(pp, opts.hep_parse) else {
                    continue;
                };
                let pp: &capture::ParsedPacket = &pp;
                capture::note_unkeyed_tls(pp);
                #[cfg(feature = "tls")]
                let mut media_decrypt = crate::pipeline::MediaDecrypt {
                    srtp: media.srtp.as_mut(),
                    dtls: media.dtls.as_mut(),
                    export: output.export.as_mut(),
                };
                #[cfg(not(feature = "tls"))]
                let mut media_decrypt = {
                    let _ = &media;
                    crate::pipeline::MediaDecrypt::default()
                };
                crate::pipeline::process_packet(
                    pp,
                    ds,
                    ss,
                    rtp_heuristic,
                    opts,
                    &mut media_decrypt,
                    relay_orphans,
                );
                observe(pp);
            }
        }
        output.drain()
    }
}

/// The pipeline options the TUI classifies with, from its command line and
/// its config file (`[capture] hep_parse`).
pub fn tui_pipeline_options(
    cli: &Cli,
    config: &crate::config::Config,
    no_rtp: bool,
) -> crate::pipeline::PipelineOptions {
    crate::app::pipeline_options(
        cli,
        crate::app::PipelineDecisions {
            no_rtp,
            hep_parse: cli.hep_parse(config),
            // No SIP port gate: the live capture's BPF filter, generated from
            // `--portrange`, already applied it.
            sip_portrange: None,
        },
    )
}

#[cfg(test)]
mod tests {
    /// The TUI logs the OS reason for an unreadable `--srtp-keys` or
    /// `--dtls-keylog`, not only the loader's context line.
    #[cfg(all(feature = "native", feature = "tls"))]
    #[test]
    fn unreadable_media_key_files_are_logged_with_the_os_reason() {
        let cli = crate::cli::Cli::parse_from_args([
            "sipnab",
            "--srtp-keys",
            "/nonexistent/s.keys",
            "--dtls-keylog",
            "/nonexistent/d.log",
        ]);
        let logs = crate::test_utils::capture_logs(tracing::Level::ERROR, || {
            let _ = super::TuiMedia::from_cli(&cli);
        });
        for flag in ["--srtp-keys", "--dtls-keylog"] {
            let line = logs.lines().find(|l| l.contains(flag)).unwrap_or_default();
            assert!(
                line.contains("No such file or directory"),
                "{flag}: {logs:?}"
            );
        }
    }

    /// A processing-thread panic is logged with the panic's own message.
    ///
    /// The payload of a `join` error is a `Box<dyn Any + Send>`, and it was
    /// logged with `{:?}`, which prints `Any { .. }` and nothing an operator
    /// can act on.
    #[cfg(feature = "native")]
    #[test]
    fn a_processing_thread_panic_is_logged_with_its_message() {
        // `resume_unwind` unwinds the thread with exactly the payload a
        // `panic!("...")` literal carries, without calling `panic!`, which the
        // unwrap ratchet counts.
        let handle: std::thread::JoinHandle<()> =
            std::thread::spawn(|| std::panic::resume_unwind(Box::new("ring index 9 out of range")));
        let logs = crate::test_utils::capture_logs(tracing::Level::ERROR, || {
            super::join_tui_threads(handle, None);
        });
        assert!(
            logs.contains("Processing thread panicked: ring index 9 out of range"),
            "{logs:?}"
        );
        assert!(!logs.contains("Any {"), "{logs:?}");
    }

    type TestError = Box<dyn std::error::Error>;

    // ── The TUI's `--notes` file ────────────────────────────────────────

    /// No `--notes`: an empty session with nowhere to save by default.
    #[test]
    fn no_notes_flag_starts_an_empty_session() -> Result<(), TestError> {
        let (notes, path) = super::tui_notes(None)?;
        assert!(notes.is_empty());
        assert_eq!(path, None);
        Ok(())
    }

    /// A `--notes` file that does not exist yet starts an empty session that
    /// saves there, so the first save creates it.
    #[test]
    fn a_new_notes_file_starts_an_empty_session_that_saves_there() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("new.notes.jsonl");
        let (notes, path) = super::tui_notes(Some(file.to_str().ok_or("utf-8")?))?;
        assert!(notes.is_empty());
        assert_eq!(path.as_deref(), Some(file.as_path()));
        Ok(())
    }

    /// An existing file resumes its notes.
    #[test]
    fn an_existing_notes_file_resumes() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("s.notes.jsonl");
        std::fs::write(&file, "{\"frame\":\"a.pcap#0\",\"note\":\"kept\"}\n")?;
        let (notes, path) = super::tui_notes(Some(file.to_str().ok_or("utf-8")?))?;
        assert_eq!(notes.len(), 1);
        assert!(!notes.is_unsaved(), "a resumed session starts saved");
        assert_eq!(path.as_deref(), Some(file.as_path()));
        Ok(())
    }

    /// A file sipnab refuses stops the run before the terminal is taken, and
    /// the error names the line.
    #[test]
    fn a_refused_notes_file_is_an_error() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("bad.notes.jsonl");
        std::fs::write(&file, "not json\n")?;
        let err = super::tui_notes(Some(file.to_str().ok_or("utf-8")?))
            .err()
            .ok_or("a bad file must not start a session")?;
        assert!(err.to_string().contains("line 1"), "{err}");
        Ok(())
    }

    use super::{bpf_status_text, build_stores, count_and_check_limit, names_path_from};
    use crate::capture::{CaptureConfig, ParsedPacket};
    use crate::cli::Cli;
    use crate::config::Config;
    use crate::sip::dialog_store::DialogTracking;
    use clap::Parser as _;
    use std::path::{Path, PathBuf};

    /// The status bar reports the filter the capture is running with, taken
    /// from the resolved config, so the generated live filter reaches the
    /// screen exactly as the kernel got it — not a summary of it, which an
    /// operator would paste into `tcpdump` and get different traffic.
    #[test]
    fn the_status_text_is_the_resolved_filter_verbatim() -> Result<(), TestError> {
        let generated = crate::app::bootstrap::auto_bpf_filter(5060, 5061, &[]);
        let config = CaptureConfig {
            bpf_filter: Some(generated.clone()),
            ..Default::default()
        };
        assert_eq!(bpf_status_text(&config), generated);
        Ok(())
    }

    /// No compiled filter reports an empty string, which is what leaves the
    /// slot blank. Blank has to mean "nothing was filtered" and nothing else,
    /// or the one case the slot exists to explain becomes unreadable.
    #[test]
    fn no_compiled_filter_reports_an_empty_status_text() -> Result<(), TestError> {
        let config = CaptureConfig {
            bpf_filter: None,
            ..Default::default()
        };
        assert!(
            bpf_status_text(&config).is_empty(),
            "a capture with no BPF must not put text in the slot"
        );
        Ok(())
    }

    /// An unpaused packet advances the count and trips the limit on the Nth.
    #[test]
    fn unpaused_packets_count_and_trip_limit() -> Result<(), TestError> {
        let mut total = 0u64;
        // First two are below the limit of 3.
        assert!(!count_and_check_limit(false, &mut total, Some(3)));
        assert_eq!(total, 1);
        assert!(!count_and_check_limit(false, &mut total, Some(3)));
        assert_eq!(total, 2);
        // The third reaches the limit.
        assert!(count_and_check_limit(false, &mut total, Some(3)));
        assert_eq!(total, 3);
        Ok(())
    }

    /// Paused packets must NOT advance the count nor trip the limit, even when
    /// the count already sits one short of the limit — otherwise a `--count N`
    /// capture could stop mid-pause with packets never processed.
    #[test]
    fn paused_packets_do_not_count_or_trip_limit() -> Result<(), TestError> {
        let mut total = 2u64; // one short of the limit of 3
        // A flurry of paused packets changes nothing and never trips.
        for _ in 0..100 {
            assert!(!count_and_check_limit(true, &mut total, Some(3)));
        }
        assert_eq!(total, 2, "paused packets must not advance the count");
        // Resuming, the next processed packet trips the limit as expected.
        assert!(count_and_check_limit(false, &mut total, Some(3)));
        assert_eq!(total, 3);
        Ok(())
    }

    /// With no `--count` set, the limit is never reached regardless of pause.
    #[test]
    fn no_count_limit_never_trips() -> Result<(), TestError> {
        let mut total = 0u64;
        assert!(!count_and_check_limit(false, &mut total, None));
        assert!(!count_and_check_limit(true, &mut total, None));
        assert_eq!(total, 1, "only the unpaused packet advanced the count");
        Ok(())
    }

    // ── Name-persistence path resolution ──────────────────────────────────

    /// `XDG_CONFIG_HOME` already names the config directory, so it is used as
    /// given — no `.config` appended.
    #[test]
    fn xdg_config_home_is_used_verbatim_as_the_config_directory() -> Result<(), TestError> {
        let got = names_path_from(Some("/xdg".into()), Some("/home/u".into()));
        assert_eq!(
            got,
            Some(PathBuf::from("/xdg/sipnab/hosts")),
            "XDG_CONFIG_HOME IS the config dir; appending .config to it would \
             write the N-dialog's edits somewhere nothing else reads"
        );
        Ok(())
    }

    /// `HOME` is not the config directory, so the fallback has to append
    /// `.config` — the asymmetry with `XDG_CONFIG_HOME` above is the whole
    /// point of this pair.
    #[test]
    fn the_home_fallback_appends_dot_config_before_the_sipnab_directory() -> Result<(), TestError> {
        let got = names_path_from(None, Some("/home/u".into()));
        assert_eq!(got, Some(PathBuf::from("/home/u/.config/sipnab/hosts")));
        Ok(())
    }

    /// `XDG_CONFIG_HOME` wins when both are set: the fallback must not be
    /// consulted at all.
    #[test]
    fn xdg_config_home_takes_precedence_over_home() -> Result<(), TestError> {
        let got = names_path_from(Some("/xdg".into()), Some("/home/u".into()));
        let home_only = names_path_from(None, Some("/home/u".into()));
        assert_ne!(
            got, home_only,
            "with XDG_CONFIG_HOME set the HOME-derived path must not be chosen"
        );
        Ok(())
    }

    /// With neither variable set there is nowhere to persist to, and the
    /// answer is `None` rather than a relative path under the process's
    /// working directory.
    #[test]
    fn a_bare_environment_yields_no_names_path_rather_than_a_relative_one() -> Result<(), TestError>
    {
        let got = names_path_from(None, None);
        assert_eq!(got, None, "got {got:?}");
        assert!(
            !got.is_some_and(|p| p.is_relative()),
            "a relative fallback would scatter hosts files across working dirs"
        );
        Ok(())
    }

    // ── Store wiring ──────────────────────────────────────────────────────

    /// The live capture thread and a capture opened inside the TUI classify
    /// with the same options, and `--rtpproxy-control` is among them.
    #[test]
    fn the_tui_classifies_with_the_command_lines_options() -> Result<(), TestError> {
        let cli = cli_from(&[
            "--rtpproxy-control",
            "192.0.2.40:7722",
            "--no-dialog",
            "--rtpengine-control",
            "192.0.2.5:2223",
        ]);
        let opts = super::tui_pipeline_options(&cli, &crate::config::Config::default(), true);
        assert_eq!(opts.rtpproxy_control, Some("192.0.2.40:7722".parse()?));
        assert_eq!(
            opts.ng_control_port,
            Some(2223),
            "captured ng is read on the --rtpengine-control port"
        );
        assert!(opts.no_dialog);
        assert!(opts.no_rtp);
        assert_eq!(
            opts.sip_portrange, None,
            "a live capture's BPF already filtered, so there is no port gate"
        );

        let plain =
            super::tui_pipeline_options(&cli_from(&[]), &crate::config::Config::default(), false);
        assert_eq!(plain.rtpproxy_control, None);
        assert_eq!(plain.ng_control_port, None, "no control address, no port");
        assert!(!plain.no_dialog && !plain.no_rtp);
        assert!(!plain.hep_parse, "HEP is unwrapped only when asked");
        Ok(())
    }

    /// `-E` and `[capture] hep_parse` reach the options the TUI classifies
    /// with, so its capture thread and a capture opened in the session read a
    /// HEP copy as the headless run does.
    #[test]
    fn the_tui_options_carry_hep_parse_from_the_flag_or_the_key() -> Result<(), TestError> {
        let config = crate::config::Config::default();
        assert!(super::tui_pipeline_options(&cli_from(&["-E"]), &config, false).hep_parse);
        let mut keyed = crate::config::Config::default();
        keyed.capture.hep_parse = Some(true);
        assert!(super::tui_pipeline_options(&cli_from(&[]), &keyed, false).hep_parse);
        Ok(())
    }

    /// Parse a CLI from arguments, `sipnab` included as argv[0].
    fn cli_from(args: &[&str]) -> Cli {
        let mut argv = vec!["sipnab"];
        argv.extend_from_slice(args);
        Cli::parse_from(argv)
    }

    /// One INVITE for `call_id`, carrying `branch` in its top Via.
    ///
    /// Two of these with the same Call-ID and different branches are the
    /// minimal input that tells the two dialog-tracking modes apart: Call-ID
    /// mode files them as one unit, branch mode as two.
    fn invite(call_id: &str, branch: &str) -> Result<crate::sip::SipMessage, TestError> {
        use std::net::{IpAddr, Ipv4Addr};
        let raw = crate::test_utils::build_sip_message(
            "INVITE sip:b@example.net SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 192.0.2.1:5060;branch={branch}"),
                "From: <sip:a@example.com>;tag=1",
                "To: <sip:b@example.net>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
            ],
            b"",
        );
        Ok(crate::sip::parser::parse_sip(
            &raw,
            chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("valid epoch")?,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )?)
    }

    /// A UDP packet carrying a 12-byte RTP header plus 160 bytes of payload,
    /// which at payload type 0 (PCMU) is exactly what the store buffers for
    /// audio export.
    fn pcmu_packet() -> Result<crate::capture::ParsedPacket, TestError> {
        use std::net::{IpAddr, Ipv4Addr};
        Ok(crate::capture::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("valid epoch")?,
            src_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            src_port: 20000,
            dst_port: 30000,
            transport: crate::net::TransportProto::Udp,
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
        })
    }

    /// A PCMU RTP header for sequence `seq` of one stream.
    fn pcmu_header(seq: u16) -> crate::rtp::parser::RtpHeader {
        crate::rtp::parser::RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: seq,
            timestamp: u32::from(seq) * 160,
            ssrc: 0x5150_0001,
            payload_offset: 12,
        }
    }

    /// `--dialog-track branch` must reach the store the TUI writes through.
    ///
    /// This is the regression gate for the defect the flag shipped with: it
    /// was declared, parsed into `Cli::dialog_track`, and never handed to any
    /// store, so setting it changed nothing an operator could see. Asserting
    /// that `build_stores` *called* a setter would not have caught that —
    /// what is asserted here is the observable consequence, that one Call-ID
    /// seen on two Via branches becomes two tracked units.
    /// The TUI's store follows no correlation header unless `[sip]
    /// xcid_headers` names one: the same default as every other entry point.
    #[test]
    fn the_tui_store_follows_no_correlation_header_unless_configured() -> Result<(), TestError> {
        let cli = cli_from(&[]);
        let (unset, _) = build_stores(&cli, &Config::default(), &Default::default());
        assert!(
            unset.read().xcid_headers().is_empty(),
            "X-Call-ID is not a default"
        );
        let mut config = Config::default();
        config.sip.xcid_headers = Some(vec!["X-Call-ID".to_string()]);
        let (set, _) = build_stores(&cli, &config, &Default::default());
        assert_eq!(set.read().xcid_headers(), ["X-Call-ID".to_string()]);
        Ok(())
    }

    /// `-e` reaches the store the TUI shows (#483): a dialog none of whose
    /// messages matched is not shown, one that matched is.
    #[test]
    fn the_match_expression_reaches_the_tui_store() -> Result<(), TestError> {
        let (dialogs, _) = build_stores(
            &cli_from(&["-e", "branch=z9hG4bK-wanted"]),
            &Config::default(),
            &Default::default(),
        );
        {
            let mut ds = dialogs.write();
            ds.process_message(invite("noise@example.com", "z9hG4bK-other")?);
            ds.process_message(invite("wanted@example.com", "z9hG4bK-wanted")?);
        }
        let ds = dialogs.read();
        assert!(
            ds.get("noise@example.com").is_none(),
            "-e must narrow the TUI"
        );
        assert!(ds.get("wanted@example.com").is_some());
        Ok(())
    }

    /// `[display] mouse_capture = false` opens the TUI with capture off
    /// (#484); unset or `true` keeps it on.
    #[test]
    fn the_mouse_capture_key_is_read_from_the_config_file() -> Result<(), TestError> {
        let off: Config = toml::from_str("[display]\nmouse_capture = false\n")?;
        assert!(super::tui_mouse_capture_off(&off));
        let on: Config = toml::from_str("[display]\nmouse_capture = true\n")?;
        assert!(!super::tui_mouse_capture_off(&on));
        assert!(!super::tui_mouse_capture_off(&Config::default()));
        Ok(())
    }

    /// The `[display]` keys a mode only supplies defaults for: unset takes
    /// sipnab's own defaults, a set key wins.
    #[test]
    fn display_prefs_keys_win_over_the_mode_default() -> Result<(), TestError> {
        use crate::tui::{ColorMode, DisplayPrefs, SdpDisplayMode};
        let own = DisplayPrefs::resolve(&Config::default().display, false);
        assert_eq!(
            own,
            DisplayPrefs::mode_default(false),
            "no [display] key: the defaults"
        );
        assert!(
            own.fold && own.autoscroll && !own.extended_flow,
            "defaults: fold on, autoscroll on, extended flow off"
        );
        let set: Config = toml::from_str(
            "[display]\nfold = false\nautoscroll = false\nsdp_display = \"full\"\n\
             color_mode = \"cseq\"\nextended_flow = true\n",
        )?;
        let p = DisplayPrefs::resolve(&set.display, false);
        assert!(
            !p.fold && !p.autoscroll && p.extended_flow,
            "each set boolean key wins over its default"
        );
        assert_eq!(
            p.sdp_display,
            SdpDisplayMode::Full,
            "sdp_display = \"full\" wins"
        );
        assert_eq!(p.color_mode, ColorMode::CSeq, "color_mode = \"cseq\" wins");
        Ok(())
    }

    /// sngrep mode is a set of defaults: retx/auth as separate
    /// arrows, Call-ID coloring, the multi-leg flow, autoscroll off, sngrep's
    /// SDP form; the user's `[display]` keys still win over each.
    #[test]
    fn sngrep_mode_defaults_yield_to_the_users_keys() -> Result<(), TestError> {
        use crate::tui::{ColorMode, DisplayPrefs, SdpDisplayMode};
        let sng = DisplayPrefs::resolve(&Config::default().display, true);
        assert!(
            !sng.fold && !sng.autoscroll && sng.extended_flow,
            "sngrep defaults: no fold, no autoscroll, extended flow: {sng:?}"
        );
        assert_eq!(
            sng.sdp_display,
            SdpDisplayMode::Sngrep,
            "sngrep's SDP form by default"
        );
        assert_eq!(
            sng.color_mode,
            ColorMode::CallId,
            "Call-ID colors by default"
        );
        let set: Config = toml::from_str(
            "[display]\nfold = true\ncolor_mode = \"method\"\nextended_flow = false\n",
        )?;
        let p = DisplayPrefs::resolve(&set.display, true);
        assert!(
            p.fold && !p.extended_flow,
            "the user's fold and extended_flow win: {p:?}"
        );
        assert_eq!(
            p.color_mode,
            ColorMode::Method,
            "the user's color_mode wins"
        );
        assert_eq!(
            p.sdp_display,
            SdpDisplayMode::Sngrep,
            "unset keys keep sngrep's"
        );
        Ok(())
    }

    /// `[display] csv_columns` picks the CSV save's column set, in any case;
    /// unset is the fixed set.
    #[test]
    fn the_csv_columns_key_is_read_from_the_config_file() -> Result<(), TestError> {
        use crate::tui::CsvColumns;
        let call_list: Config = toml::from_str("[display]\ncsv_columns = \"Call-List\"\n")?;
        assert_eq!(
            super::tui_csv_columns(&call_list),
            CsvColumns::CallList,
            "Call-List in any case is the call-list set"
        );
        let fixed: Config = toml::from_str("[display]\ncsv_columns = \"fixed\"\n")?;
        assert_eq!(
            super::tui_csv_columns(&fixed),
            CsvColumns::Fixed,
            "fixed is the fixed set"
        );
        assert_eq!(
            super::tui_csv_columns(&Config::default()),
            CsvColumns::Fixed,
            "unset is the fixed set"
        );
        Ok(())
    }

    /// `[display] view_filter_detail` sets how line 3 opens; unset is the
    /// summary.
    #[test]
    fn the_view_filter_detail_key_is_read_from_the_config_file() -> Result<(), TestError> {
        use crate::tui::ViewFilterDetail;
        let full: Config = toml::from_str("[display]\nview_filter_detail = \"full\"\n")?;
        assert_eq!(super::tui_view_filter_detail(&full), ViewFilterDetail::Full);
        let summary: Config = toml::from_str("[display]\nview_filter_detail = \"summary\"\n")?;
        assert_eq!(
            super::tui_view_filter_detail(&summary),
            ViewFilterDetail::Summary
        );
        assert_eq!(
            super::tui_view_filter_detail(&Config::default()),
            ViewFilterDetail::Summary
        );
        Ok(())
    }

    #[test]
    fn dialog_track_branch_reaches_the_store_and_splits_a_reused_call_id() -> Result<(), TestError>
    {
        let cli = cli_from(&["--dialog-track", "branch"]);
        assert_eq!(
            cli.dialog_args.dialog_track,
            Some(DialogTracking::Branch),
            "precondition: the flag parsed"
        );
        let (dialogs, _streams) = build_stores(&cli, &Config::default(), &Default::default());
        {
            let mut ds = dialogs.write();
            ds.process_message(invite("shared-call-id@example.com", "z9hG4bK-one")?);
            ds.process_message(invite("shared-call-id@example.com", "z9hG4bK-two")?);
        }
        assert_eq!(
            dialogs.read().len(),
            2,
            "--dialog-track branch must group by Call-ID + top-Via branch; one \
             unit here means the flag never reached the store"
        );
        Ok(())
    }

    /// The companion to the test above: without the flag, the same two
    /// messages stay one unit.
    ///
    /// Without this, a store that unconditionally tracked by branch would
    /// pass the branch test while silently changing the default view of every
    /// capture.
    #[test]
    fn the_default_tracking_mode_keeps_one_call_id_in_a_single_unit() -> Result<(), TestError> {
        let cli = cli_from(&[]);
        assert_eq!(
            cli.dialog_args.dialog_track, None,
            "precondition: the flag is unset"
        );
        let (dialogs, _streams) = build_stores(&cli, &Config::default(), &Default::default());
        {
            let mut ds = dialogs.write();
            ds.process_message(invite("shared-call-id@example.com", "z9hG4bK-one")?);
            ds.process_message(invite("shared-call-id@example.com", "z9hG4bK-two")?);
        }
        assert_eq!(
            dialogs.read().len(),
            1,
            "the default is Call-ID grouping: one call, one unit"
        );
        Ok(())
    }

    /// `[limits] max_audio_frames` must reach the stream store.
    ///
    /// Same class as the dialog-track defect and it has bitten this project
    /// before: every `[limits]` key was parsed, validated and documented while
    /// nothing read any of them. The effect asserted is the retention itself —
    /// the ring buffer stops at the configured depth — because a store built
    /// with the key dropped is indistinguishable from one built with it
    /// The relay's startup snapshot must reach the store this mode builds.
    ///
    /// Two live modes build their own stream stores in two different files.
    /// Wiring one and not the other would attribute a call in the TUI and
    /// leave the same call an orphan headless, which is the drift a shared
    /// `apply_relay_snapshot` exists to make unavailable -- but only if both
    /// sites actually call it.
    #[test]
    fn the_relay_snapshot_reaches_the_store_this_mode_builds() -> Result<(), TestError> {
        use crate::relay::reconcile::{RelayLink, RelaySnapshot};
        use crate::rtp::stream_store::EndpointAssertion;
        use std::net::{IpAddr, Ipv4Addr};

        let relay = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let snapshot = RelaySnapshot {
            implementation: crate::relay::RelayImplementation::Rtpengine,
            links: vec![RelayLink {
                address: relay,
                port: 30000,
                call_id: "already-in-progress".to_owned(),
            }],
            taken_at: Some(chrono::Utc::now()),
        };

        let (_dialogs, streams) = build_stores(&cli_from(&[]), &Config::default(), &snapshot);

        let provenance = streams
            .read()
            .sdp_endpoint_provenance(relay, 30000)
            .ok_or("the snapshot must be registered on this mode's store")?;
        assert_eq!(
            provenance.asserted_by,
            EndpointAssertion::media_relay(
                crate::relay::RelayImplementation::Rtpengine,
                crate::relay::ControlDelivery::Encapsulated
            ),
            "the relay asserted this allocation; no party's SDP did"
        );
        assert_eq!(
            provenance.origin, None,
            "sipnab asked for it rather than capturing it"
        );
        Ok(())
    }

    /// applied until RTP actually arrives.
    #[test]
    fn the_configured_audio_frame_cap_reaches_the_stream_store() -> Result<(), TestError> {
        let mut config = Config::default();
        config.limits.max_audio_frames = Some(2);
        let (_dialogs, streams) = build_stores(&cli_from(&[]), &config, &Default::default());
        {
            let mut ss = streams.write();
            let packet = pcmu_packet()?;
            for seq in 1..=5u16 {
                ss.process_rtp(&packet, &pcmu_header(seq), packet.timestamp);
            }
        }
        let store = streams.read();
        let stream = store.iter().next().ok_or("one stream was created")?;
        assert_eq!(
            stream.payload_buffer.len(),
            2,
            "five frames arrived under a cap of 2; an unwired cap leaves all 5 \
             buffered, the default being the whole stream"
        );
        Ok(())
    }

    /// With no `[limits] max_audio_frames`, the store's own default applies
    /// and nothing is dropped at this volume — so the cap test above is
    /// measuring the config value, not the arrival count.
    #[test]
    fn without_a_configured_cap_every_arriving_frame_is_retained() -> Result<(), TestError> {
        let (_dialogs, streams) =
            build_stores(&cli_from(&[]), &Config::default(), &Default::default());
        {
            let mut ss = streams.write();
            let packet = pcmu_packet()?;
            for seq in 1..=5u16 {
                ss.process_rtp(&packet, &pcmu_header(seq), packet.timestamp);
            }
        }
        let store = streams.read();
        let stream = store.iter().next().ok_or("one stream was created")?;
        assert_eq!(stream.payload_buffer.len(), 5);
        Ok(())
    }

    /// `[limits] max_audio_bytes` must reach the stream store the TUI builds.
    #[test]
    fn the_configured_audio_budget_reaches_the_stream_store() {
        use crate::rtp::stream_store::{AudioLimits, MIN_MAX_AUDIO_BYTES};
        let mut config = Config::default();
        config.limits.max_audio_bytes = Some(MIN_MAX_AUDIO_BYTES);
        let (_dialogs, streams) = build_stores(&cli_from(&[]), &config, &Default::default());
        assert_eq!(
            streams.read().audio_limits(),
            AudioLimits {
                max_frames: None,
                max_bytes: MIN_MAX_AUDIO_BYTES as usize,
            }
        );
    }

    /// With no `[limits] max_audio_frames`, a stream keeps more than the
    /// 1500 frames the old default ring held.
    #[test]
    fn without_a_configured_cap_a_stream_keeps_past_the_old_ring() -> Result<(), TestError> {
        let (_dialogs, streams) =
            build_stores(&cli_from(&[]), &Config::default(), &Default::default());
        {
            let mut ss = streams.write();
            let packet = pcmu_packet()?;
            for seq in 1..=1600u16 {
                ss.process_rtp(&packet, &pcmu_header(seq), packet.timestamp);
            }
        }
        let store = streams.read();
        let stream = store.iter().next().ok_or("one stream was created")?;
        assert_eq!(stream.payload_buffer.len(), 1600);
        assert_eq!(stream.payload_frames_dropped, 0);
        Ok(())
    }

    /// `--limit` must bound the dialog store the TUI writes through.
    #[test]
    fn the_dialog_limit_bounds_the_store_the_tui_writes_through() -> Result<(), TestError> {
        let cli = cli_from(&["--limit", "2"]);
        let (dialogs, _streams) = build_stores(&cli, &Config::default(), &Default::default());
        {
            let mut ds = dialogs.write();
            for n in 0..5 {
                ds.process_message(invite(&format!("call-{n}@example.com"), "z9hG4bK-x")?);
            }
        }
        assert_eq!(
            dialogs.read().len(),
            2,
            "five distinct Call-IDs under --limit 2 must leave 2 tracked units"
        );
        Ok(())
    }

    // ── Name setup ────────────────────────────────────────────────────────

    fn saving_to(p: &str) -> Result<std::path::PathBuf, String> {
        Ok(std::path::PathBuf::from(p))
    }

    /// `[names] persist_to_config` off: name edits never reach a config file,
    /// whatever file the run loaded.
    #[test]
    fn name_edits_stay_out_of_the_config_unless_asked() -> Result<(), TestError> {
        let off = super::build_name_setup(
            &cli_from(&[]),
            &Config::default(),
            &saving_to("/home/u/.sipnabrc"),
        );
        assert_eq!(
            off.config_path, None,
            "the default must not write the config file"
        );
        Ok(())
    }

    /// On: name edits go to the file the run LOADED, here `~/.sipnabrc`. They
    /// used to go to `~/.config/sipnab/sipnab.toml` always, which then shadowed
    /// the `~/.sipnabrc` they came from on every later run.
    #[test]
    fn name_edits_go_to_the_file_the_run_loaded() -> Result<(), TestError> {
        let mut config = Config::default();
        config.names.persist_to_config = Some(true);
        let on = super::build_name_setup(&cli_from(&[]), &config, &saving_to("/home/u/.sipnabrc"));
        assert_eq!(
            on.config_path,
            Some(std::path::PathBuf::from("/home/u/.sipnabrc"))
        );
        assert_eq!(on.persist_refused, None);
        Ok(())
    }

    /// On, but the run may not save (it loaded /etc/sipnab/sipnab.toml): no
    /// config path, rather than a guessed one.
    #[test]
    fn name_edits_are_not_persisted_where_saving_is_refused() -> Result<(), TestError> {
        let mut config = Config::default();
        config.names.persist_to_config = Some(true);
        let refused = super::build_name_setup(
            &cli_from(&[]),
            &config,
            &Err("not saved: the settings in use come from /etc/sipnab/sipnab.toml".into()),
        );
        assert_eq!(refused.config_path, None);
        assert_eq!(
            refused.persist_refused.as_deref(),
            Some("not saved: the settings in use come from /etc/sipnab/sipnab.toml"),
            "the refusal is kept for the status line: a TUI run logs only errors"
        );
        Ok(())
    }

    /// The name setup always names the default persistence file, and it is the
    /// XDG one — the `N` dialog has nowhere to save otherwise.
    #[test]
    fn the_name_setup_carries_the_default_persistence_path() -> Result<(), TestError> {
        let setup = super::build_name_setup(&cli_from(&[]), &Config::default(), &saving_to("/x"));
        assert_eq!(setup.save_path, super::default_names_path());
        if let Some(p) = setup.save_path {
            assert!(
                p.ends_with(Path::new("sipnab/hosts")),
                "unexpected persistence path {}",
                p.display()
            );
        }
        Ok(())
    }

    // ── Relay-statistics view ask state ───────────────────────────────────

    /// A permit as a live run would hold one. Minting it transmits nothing:
    /// the permit is proof of a live source, and no relay is contacted by
    /// building the view's state.
    fn live_permit() -> Result<crate::security::transmit_guard::TransmitPermit, TestError> {
        Ok(crate::security::transmit_guard::TransmitPermit::for_source(
            &crate::capture::CaptureSource::Live {
                device: "test0".to_string(),
            },
        )
        .ok_or("a live source grants a permit")?)
    }

    /// No `--rtpengine-control` is `not_configured` whatever the source: a
    /// live run with nothing named to ask still has nobody to ask.
    #[test]
    fn a_run_naming_no_relay_leaves_the_view_not_configured_even_when_live() -> Result<(), TestError>
    {
        use crate::tui::relay_stats::RelayQueryState;
        let state = super::build_tui_relay_query(&cli_from(&[]), Some(live_permit()?), None);
        assert!(
            matches!(state, RelayQueryState::NotConfigured),
            "no relay named must read as not_configured"
        );
        Ok(())
    }

    /// A relay named on a run with no permit (a file) is `not_permitted`, the
    /// other refusal — never collapsed into `not_configured`, because the two
    /// send the operator to different fixes.
    #[test]
    fn a_named_relay_on_a_run_without_a_permit_is_not_permitted() -> Result<(), TestError> {
        use crate::tui::relay_stats::RelayQueryState;
        let cli = cli_from(&["--rtpengine-control", "127.0.0.1:22222"]);
        let state = super::build_tui_relay_query(&cli, None, None);
        assert!(
            matches!(state, RelayQueryState::NotPermitted),
            "a relay the run may not transmit to must read as not_permitted"
        );
        Ok(())
    }

    /// An address that does not parse is `not_configured` even with a permit:
    /// there is no relay to reach, and the operator's own invocation is where
    /// to look.
    #[test]
    fn an_unparseable_relay_address_is_not_configured_even_with_a_permit() -> Result<(), TestError>
    {
        use crate::tui::relay_stats::RelayQueryState;
        let cli = cli_from(&["--rtpengine-control", "relay-without-a-port"]);
        let state = super::build_tui_relay_query(&cli, Some(live_permit()?), None);
        assert!(
            matches!(state, RelayQueryState::NotConfigured),
            "an unparseable address names no relay"
        );
        Ok(())
    }

    /// A parseable relay address and a permit make the view ready, pointed at
    /// exactly the address the operator named.
    #[test]
    fn a_relay_and_a_permit_make_the_view_ready_to_ask_the_named_address() -> Result<(), TestError>
    {
        use crate::tui::relay_stats::RelayQueryState;
        let cli = cli_from(&["--rtpengine-control", "127.0.0.1:22222"]);
        match super::build_tui_relay_query(&cli, Some(live_permit()?), None) {
            RelayQueryState::Ready(access) => assert_eq!(
                access.addr,
                "127.0.0.1:22222".parse::<std::net::SocketAddr>()?,
                "the view names the relay the operator pointed it at"
            ),
            RelayQueryState::NotConfigured => {
                return Err("expected Ready, got NotConfigured".into());
            }
            RelayQueryState::NotPermitted => return Err("expected Ready, got NotPermitted".into()),
        }
        Ok(())
    }

    /// With an engine rule the view's access carries the routing, around
    /// the address the operator named; without one it carries none.
    #[test]
    fn an_engine_rule_gives_the_view_its_routing() -> Result<(), TestError> {
        use crate::relay::engines::{EngineRule, EngineSelection};
        use crate::tui::relay_stats::RelayQueryState;
        let cli = cli_from(&["--rtpengine-control", "127.0.0.1:22222"]);
        let selection = EngineSelection {
            rules: EngineRule::TrustSdp { control_port: 2223 }.into(),
            previous: false,
        };
        let RelayQueryState::Ready(access) =
            super::build_tui_relay_query(&cli, Some(live_permit()?), Some(&selection))
        else {
            return Err("expected Ready".into());
        };
        let routing = access.routing.ok_or("the access carries the routing")?;
        assert_eq!(
            routing.default_engine(),
            "127.0.0.1:22222".parse()?,
            "an engine rule gives the view its routing"
        );
        let RelayQueryState::Ready(plain) =
            super::build_tui_relay_query(&cli, Some(live_permit()?), None)
        else {
            return Err("expected Ready".into());
        };
        assert!(
            plain.routing.is_none(),
            "an engine rule gives the view its routing"
        );
        Ok(())
    }

    /// `--relay-holdings-max` reaches the sessions view's access, so the
    /// view's scan takes the operator's cap; without it the access carries
    /// none and the view takes the default.
    #[test]
    fn the_cap_flag_reaches_the_views_access() -> Result<(), TestError> {
        use crate::tui::relay_stats::RelayQueryState;
        for (extra, want) in [
            (&["--relay-holdings-max", "7"][..], Some(7)),
            (&[][..], None),
        ] {
            let mut argv = vec!["--rtpengine-control", "127.0.0.1:22222"];
            argv.extend_from_slice(extra);
            let RelayQueryState::Ready(access) =
                super::build_tui_relay_query(&cli_from(&argv), Some(live_permit()?), None)
            else {
                return Err("expected Ready".into());
            };
            assert_eq!(access.holdings_max, want, "{argv:?}");
        }
        Ok(())
    }

    // ── The action trail's opening record ─────────────────────────────────

    /// `-I` beats `-d` in the trail's first record, as it does for the capture
    /// that actually opens, and every input is named.
    #[test]
    fn the_trail_names_every_input_file_over_a_device() -> Result<(), TestError> {
        let cli = cli_from(&["-I", "a.pcap", "-I", "b.pcap", "-d", "eth0"]);
        assert_eq!(super::capture_opened_target(&cli), "a.pcap, b.pcap");
        Ok(())
    }

    /// With no input, the trail names the device the capture opened.
    #[test]
    fn the_trail_names_the_device_when_no_file_is_read() -> Result<(), TestError> {
        let cli = cli_from(&["-d", "eth0"]);
        assert_eq!(super::capture_opened_target(&cli), "eth0");
        Ok(())
    }

    /// Neither flag: the capture layer picks an interface, and the trail says
    /// so instead of recording an empty target.
    #[test]
    fn the_trail_names_the_default_interface_when_nothing_was_named() -> Result<(), TestError> {
        assert_eq!(
            super::capture_opened_target(&cli_from(&[])),
            "(default interface)"
        );
        Ok(())
    }

    // ── The status bar's capture source ───────────────────────────────────

    /// `-I` names the files the session reads, by file name. The status bar
    /// used to say `Online (any)` for every session, a file read included.
    #[test]
    fn the_status_bar_names_the_files_a_session_reads() -> Result<(), TestError> {
        let cli = cli_from(&["-I", "/cases/a.pcap", "-I", "b.pcapng"]);
        assert_eq!(
            super::tui_capture_mode(&cli, &Config::default()),
            "Offline (a.pcap, b.pcapng)"
        );
        Ok(())
    }

    /// `-d` names the interface, and beats the config file's device.
    #[test]
    fn the_status_bar_names_the_interface_a_session_captures_on() -> Result<(), TestError> {
        let mut config = Config::default();
        config.capture.device = Some("eth1".to_string());
        let cli = cli_from(&["-d", "eth0"]);
        assert_eq!(super::tui_capture_mode(&cli, &config), "Online (eth0)");
        assert_eq!(
            super::tui_capture_mode(&cli_from(&[]), &config),
            "Online (eth1)"
        );
        Ok(())
    }

    /// A HEP listener with no interface is named as the listener it is.
    #[test]
    fn the_status_bar_names_a_hep_listener() -> Result<(), TestError> {
        let cli = cli_from(&["-L", "udp:0.0.0.0:9060"]);
        assert_eq!(
            super::tui_capture_mode(&cli, &Config::default()),
            "Online (HEP listener udp:0.0.0.0:9060)"
        );
        Ok(())
    }

    // ── The source words of the copied command line (`Y`) ─────────────────

    /// Each `-I` input is kept as given, in order, with `--recursive`.
    #[test]
    fn the_copied_source_names_each_input_as_given() -> Result<(), TestError> {
        let cli = cli_from(&["-I", "/cases/a b.pcap", "-I", "dir", "--recursive"]);
        assert_eq!(
            super::tui_capture_source(&cli, &Config::default()),
            ["-I", "/cases/a b.pcap", "-I", "dir", "--recursive"],
            "the inputs as typed"
        );
        Ok(())
    }

    /// An input beats an interface, as it does for the status bar: `-I`
    /// never opens one.
    #[test]
    fn the_copied_source_prefers_the_input_over_the_interface() -> Result<(), TestError> {
        let cli = cli_from(&["-I", "a.pcap", "-d", "eth0"]);
        assert_eq!(
            super::tui_capture_source(&cli, &Config::default()),
            ["-I", "a.pcap"],
            "no -d with -I"
        );
        Ok(())
    }

    /// `-d` names the interface; the config file's device stands in for it.
    #[test]
    fn the_copied_source_names_the_interface() -> Result<(), TestError> {
        let mut config = Config::default();
        config.capture.device = Some("eth1".to_string());
        assert_eq!(
            super::tui_capture_source(&cli_from(&["-d", "eth0"]), &config),
            ["-d", "eth0"],
            "the flag wins"
        );
        assert_eq!(
            super::tui_capture_source(&cli_from(&[]), &config),
            ["-d", "eth1"],
            "the config's device"
        );
        Ok(())
    }

    /// A HEP listener is named with `-L`, beside an interface.
    #[test]
    fn the_copied_source_names_a_hep_listener() -> Result<(), TestError> {
        let cli = cli_from(&["-d", "eth0", "-L", "udp:0.0.0.0:9060"]);
        assert_eq!(
            super::tui_capture_source(&cli, &Config::default()),
            ["-d", "eth0", "-L", "udp:0.0.0.0:9060"],
            "both sources"
        );
        Ok(())
    }

    /// A run that names no source has no source words.
    #[test]
    fn the_copied_source_is_empty_when_none_is_named() -> Result<(), TestError> {
        assert_eq!(
            super::tui_capture_source(&cli_from(&[]), &Config::default()),
            Vec::<String>::new(),
            "the default interface needs no words"
        );
        Ok(())
    }

    // ── From/To column mode ───────────────────────────────────────────────

    /// `--from-to-mode` wins over the `[display] from_to` config value.
    #[test]
    fn the_from_to_flag_wins_over_the_config_value() -> Result<(), TestError> {
        let mut config = Config::default();
        config.display.from_to = Some("user".to_string());
        let cli = cli_from(&["--from-to-mode", "host-port"]);
        assert_eq!(
            super::resolve_from_to_mode(&cli, &config),
            crate::tui::FromToMode::HostPort
        );
        Ok(())
    }

    /// Without the flag, a valid config value is the starting mode.
    #[test]
    fn a_valid_config_from_to_value_is_the_starting_mode() -> Result<(), TestError> {
        let mut config = Config::default();
        config.display.from_to = Some("user-host-port".to_string());
        assert_eq!(
            super::resolve_from_to_mode(&cli_from(&[]), &config),
            crate::tui::FromToMode::UserHostPort
        );
        Ok(())
    }

    /// A config value naming no mode is ignored rather than guessed at: the
    /// built-in default applies, not the nearest spelling.
    #[test]
    fn an_invalid_config_from_to_value_falls_back_to_the_default() -> Result<(), TestError> {
        let mut config = Config::default();
        config.display.from_to = Some("usr".to_string());
        assert_eq!(
            super::resolve_from_to_mode(&cli_from(&[]), &config),
            crate::tui::FromToMode::Default
        );
        Ok(())
    }

    // ── Live security detection ───────────────────────────────────────────

    /// A packet carrying `raw` as a UDP SIP payload from 192.0.2.10.
    fn sip_packet(raw: Vec<u8>) -> Result<ParsedPacket, TestError> {
        let mut pp = pcmu_packet()?;
        pp.src_addr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10));
        pp.src_port = 5060;
        pp.dst_port = 5060;
        pp.payload = raw.into();
        Ok(pp)
    }

    /// A 401 challenge with an MD5 nonce and no `qop`: two digest weaknesses
    /// in one message, and nothing any other detector reacts to.
    fn weak_digest_challenge() -> Vec<u8> {
        crate::test_utils::build_sip_message(
            "SIP/2.0 401 Unauthorized",
            &[
                "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-weak",
                "From: <sip:a@example.com>;tag=1",
                "To: <sip:a@example.com>;tag=2",
                "Call-ID: weak-digest@example.com",
                "CSeq: 1 REGISTER",
                "WWW-Authenticate: Digest realm=\"example.com\", nonce=\"n1\", algorithm=MD5",
            ],
            b"",
        )
    }

    /// A fresh findings engine like the one `run_tui_mode` builds.
    fn engine() -> parking_lot::RwLock<crate::security::AlertEngine> {
        parking_lot::RwLock::new(crate::security::AlertEngine::new(Vec::new(), None))
    }

    /// A run with no detection flag arms nothing, so the view can say nothing
    /// was watching instead of reading as "all clear".
    #[test]
    fn no_detection_flag_arms_no_live_detector() -> Result<(), TestError> {
        let detectors = super::LiveDetectors::from_cli(&cli_from(&[]), &Config::default());
        assert!(detectors.armed().is_empty(), "got {:?}", detectors.armed());
        Ok(())
    }

    /// Each armed detector is listed under the name it files findings by, and
    /// the list is sorted so the view's header does not depend on flag order.
    #[test]
    fn the_armed_list_names_each_detector_by_its_finding_kind_sorted() -> Result<(), TestError> {
        let mut config = Config::default();
        config.security.kill_scanner = Some(true);
        let cli = cli_from(&["--reg-flood", "--fraud-detect", "--digest-leak"]);
        assert_eq!(
            super::LiveDetectors::from_cli(&cli, &config).armed(),
            vec!["digest", "fraud", "reg_flood", "scanner"]
        );
        Ok(())
    }

    /// An armed digest detector files what it sees under `digest`, the name
    /// the security-findings view and `--alert` rules know it by.
    #[test]
    fn an_armed_digest_detector_files_a_weak_challenge_under_digest() -> Result<(), TestError> {
        let cli = cli_from(&["--digest-leak"]);
        let mut detectors = super::LiveDetectors::from_cli(&cli, &Config::default());
        let ds = parking_lot::RwLock::new(crate::sip::dialog_store::DialogStore::new(16, false));
        let engine = engine();
        detectors.observe(&sip_packet(weak_digest_challenge())?, &ds, &engine);

        let guard = engine.read();
        let all = guard.iter_findings(&[], None, 16);
        assert!(!all.is_empty(), "a weak challenge must produce a finding");
        assert!(
            all.iter().all(|f| f.rule_name == "digest"),
            "every finding is the digest detector's: {:?}",
            all.iter().map(|f| &f.rule_name).collect::<Vec<_>>()
        );
        assert_eq!(
            all[0].src_ip,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)),
            "the finding is about the challenge's sender"
        );
        Ok(())
    }

    /// The same challenge with no detector armed files nothing: an unarmed
    /// detector runs no check at all.
    #[test]
    fn an_unarmed_run_files_nothing_for_the_same_challenge() -> Result<(), TestError> {
        let mut detectors = super::LiveDetectors::from_cli(&cli_from(&[]), &Config::default());
        let ds = parking_lot::RwLock::new(crate::sip::dialog_store::DialogStore::new(16, false));
        let engine = engine();
        detectors.observe(&sip_packet(weak_digest_challenge())?, &ds, &engine);
        assert!(engine.read().iter_findings(&[], None, 16).is_empty());
        Ok(())
    }

    /// A payload that is not SIP is skipped, not misread: the detectors see
    /// only what parses.
    #[test]
    fn a_payload_that_is_not_sip_is_skipped() -> Result<(), TestError> {
        let cli = cli_from(&["--digest-leak"]);
        let mut detectors = super::LiveDetectors::from_cli(&cli, &Config::default());
        let ds = parking_lot::RwLock::new(crate::sip::dialog_store::DialogStore::new(16, false));
        let engine = engine();
        detectors.observe(&sip_packet(vec![0u8; 64])?, &ds, &engine);
        assert!(engine.read().iter_findings(&[], None, 16).is_empty());
        Ok(())
    }
}

/// The TUI processing thread and the startup pieces around it, driven
/// without a terminal.
#[cfg(test)]
mod processor_tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A CLI parsed from `args`, `sipnab` included as argv[0].
    fn cli_from(args: &[&str]) -> Cli {
        let mut argv = vec!["sipnab"];
        argv.extend_from_slice(args);
        Cli::parse_from_args(argv)
    }

    /// An Ethernet/IPv4/UDP frame from 192.0.2.10:5060 to 192.0.2.20:5060
    /// carrying `payload`, as a captured packet.
    fn udp_packet(payload: &[u8]) -> Result<capture::Packet, TestError> {
        Ok(crate::test_utils::udp_packet(payload)?)
    }

    /// An INVITE opening the dialog `call_id`.
    fn invite(call_id: &str) -> Result<capture::Packet, TestError> {
        Ok(crate::test_utils::invite_packet(call_id)?)
    }

    /// A processor over a channel already holding `packets` and then closed,
    /// with the process-wide shutdown flag replaced by `false`.
    fn processor(
        cli: &Cli,
        packets: Vec<capture::Packet>,
        limits: (Option<u64>, Option<std::time::Duration>),
        security_engine: Option<Arc<RwLock<crate::security::AlertEngine>>>,
    ) -> Result<(TuiProcessor, Arc<RwLock<DialogStore>>), TestError> {
        let (tx, rx) = capture::channel::packet_channel(64);
        for p in packets {
            tx.send(p).map_err(|e| format!("queue a packet: {e:?}"))?;
        }
        drop(tx);
        Ok(processor_on(cli, rx, limits, security_engine))
    }

    /// A processor reading `rx`, with the process-wide shutdown flag
    /// replaced by `false`.
    fn processor_on(
        cli: &Cli,
        rx: capture::channel::PacketRx,
        limits: (Option<u64>, Option<std::time::Duration>),
        security_engine: Option<Arc<RwLock<crate::security::AlertEngine>>>,
    ) -> (TuiProcessor, Arc<RwLock<DialogStore>>) {
        let config = Config::default();
        let (dialogs, streams) = build_stores(cli, &config, &Default::default());
        let mut p = TuiProcessor::new(TuiProcessorInputs {
            cli: cli.clone(),
            split: (None, None, None),
            reassembly_cap: 64,
            pipeline_opts: tui_pipeline_options(cli, &config, false),
            relay_orphans: None,
            dialogs: Arc::clone(&dialogs),
            streams,
            rx,
            paused: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            live_detectors: LiveDetectors::from_cli(cli, &config),
            security_engine,
            max_count: limits.0,
            duration: limits.1,
            source_exhausted: None,
            persistence_gate: None,
            autostop: (None, None),
            status_feed: None,
        });
        p.shutdown = || false;
        (p, dialogs)
    }

    /// What a run of the packet thread under `--autostop` left: the dialogs
    /// it analyzed, what it said for the status line, and the `-O` bytes.
    struct AutostopRun {
        /// Dialogs in the store when the thread ended.
        dialogs: usize,
        /// The messages the thread queued for the status line.
        said: Vec<crate::tui::StatusMessage>,
        /// Every `-O` file the run left, concatenated in name order.
        written: Vec<u8>,
    }

    /// The packet-thread settings an `--autostop` test varies.
    #[derive(Default, Clone, Copy)]
    struct AutostopCase {
        /// `--autostop duration:N`.
        duration: Option<std::time::Duration>,
        /// `--autostop filesize:N`, in bytes.
        filesize: Option<u64>,
        /// Write `-O` (into a fresh directory).
        output: bool,
        /// `--split filesize`, in bytes.
        split_bytes: Option<u64>,
        /// Run the thread paused.
        paused: bool,
        /// `--count`.
        count: Option<u64>,
    }

    /// Run the packet thread over `packets` as `case` says.
    fn run_autostop(
        case: AutostopCase,
        packets: Vec<capture::Packet>,
    ) -> Result<AutostopRun, TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.pcap");
        let path_text = path.to_string_lossy().into_owned();
        let args: Vec<&str> = if case.output {
            vec!["-O", &path_text]
        } else {
            Vec::new()
        };
        let cli = cli_from(&args);
        let (mut p, dialogs) = processor(&cli, packets, (case.count, None), None)?;
        let feed = crate::tui::StatusFeed::default();
        p.autostop = (case.duration, case.filesize);
        p.status_feed = Some(feed.clone());
        p.thread.output.split = (case.split_bytes, None, None);
        p.paused
            .store(case.paused, std::sync::atomic::Ordering::Relaxed);
        p.run();
        let mut names: Vec<PathBuf> = std::fs::read_dir(dir.path())?
            .map(|e| e.map(|e| e.path()))
            .collect::<Result<_, _>>()?;
        names.sort();
        let mut written = Vec::new();
        for name in names {
            written.extend(std::fs::read(name)?);
        }
        let said = feed.queued();
        let dialogs = dialogs.read().len();
        Ok(AutostopRun {
            dialogs,
            said,
            written,
        })
    }

    /// Whether `bytes` holds the Call-ID `id`.
    fn holds(bytes: &[u8], id: &str) -> bool {
        bytes.windows(id.len()).any(|w| w == id.as_bytes())
    }

    /// The bytes one INVITE takes in a fresh `-O` file, header included.
    fn one_packet_file_size() -> Result<u64, TestError> {
        let run = run_autostop(
            AutostopCase {
                output: true,
                ..AutostopCase::default()
            },
            vec![invite("one@x")?],
        )?;
        Ok(u64::try_from(run.written.len())?)
    }

    /// What the `--autostop filesize` counter holds after one INVITE: the
    /// file less the classic pcap global header, which the writer has never
    /// counted (`PcapWriter::new`, 24 bytes).
    fn one_record_bytes() -> Result<u64, TestError> {
        Ok(one_packet_file_size()? - 24)
    }

    // ── FILE-1-TUI-AUTOSTOP, success: the TUI stops at the limit ───────

    #[test]
    fn autostop_success_a_filesize_limit_stops_the_thread() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(1),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(
            run.dialogs, 1,
            "the thread must stop after the packet that reached the limit"
        );
        Ok(())
    }

    #[test]
    fn autostop_success_nothing_past_the_limit_is_written() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(1),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert!(
            holds(&run.written, "one@x"),
            "the packet before the stop is in -O"
        );
        assert!(
            !holds(&run.written, "two@x"),
            "the packet after the stop must not be in -O"
        );
        assert!(!holds(&run.written, "three@x"), "no later packet is in -O");
        Ok(())
    }

    #[test]
    fn autostop_success_a_filesize_stop_is_said_on_the_status_line() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(1),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(
            run.said.len(),
            1,
            "one status message for one stop: {:?}",
            run.said
        );
        assert!(
            run.said[0]
                .text
                .starts_with("Autostop: filesize limit reached"),
            "the status line names the limit: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn autostop_success_a_duration_limit_stops_the_thread() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                duration: Some(std::time::Duration::ZERO),
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(
            run.dialogs, 1,
            "a spent --autostop duration must stop the loop"
        );
        Ok(())
    }

    #[test]
    fn autostop_success_a_duration_stop_is_said_on_the_status_line() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                duration: Some(std::time::Duration::ZERO),
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert!(
            run.said
                .iter()
                .any(|m| m.text.starts_with("Autostop: duration limit reached")),
            "the status line names the duration: {:?}",
            run.said
        );
        assert!(
            run.said.iter().all(|m| !m.text.contains("-O")),
            "a run without -O names no -O: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn autostop_success_the_output_is_a_whole_pcap_after_the_stop() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(1),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        let one = one_packet_file_size()?;
        assert_eq!(
            u64::try_from(run.written.len())?,
            one,
            "-O holds the header and the one packet, flushed and closed"
        );
        Ok(())
    }

    #[test]
    fn autostop_success_the_limit_after_two_packets_keeps_two() -> Result<(), TestError> {
        let record = one_record_bytes()?;
        let run = run_autostop(
            AutostopCase {
                filesize: Some(record + 1),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(
            run.dialogs, 2,
            "a limit just past one packet stops after the second"
        );
        assert!(
            !holds(&run.written, "three@x"),
            "the third packet is not written"
        );
        Ok(())
    }

    #[test]
    fn autostop_success_the_status_text_names_the_output() {
        let msg = autostop_status(crate::app::batch::AutostopReached::Filesize(10 << 20), true);
        assert_eq!(
            msg.text,
            "Autostop: filesize limit reached (10 MiB). Capture stopped and -O closed; \
             the calls captured so far stay on screen.",
            "the stop, the file and what the session keeps"
        );
    }

    #[test]
    fn autostop_success_the_status_text_without_output() {
        let msg = autostop_status(
            crate::app::batch::AutostopReached::Duration(std::time::Duration::from_secs(60)),
            false,
        );
        assert_eq!(
            msg.text,
            "Autostop: duration limit reached (60s). Capture stopped; \
             the calls captured so far stay on screen.",
            "no -O to name"
        );
    }

    #[test]
    fn autostop_success_the_status_message_is_information() {
        let msg = autostop_status(crate::app::batch::AutostopReached::Filesize(1), true);
        assert!(
            !msg.is_error,
            "a stop the operator asked for is not an error"
        );
    }

    #[test]
    fn autostop_success_a_duration_stop_with_output_closes_it() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                duration: Some(std::time::Duration::ZERO),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert!(holds(&run.written, "one@x"), "the first packet is written");
        assert!(
            !holds(&run.written, "two@x"),
            "nothing after the stop is written"
        );
        assert!(
            run.said.iter().any(|m| m.text.contains("-O closed")),
            "the status line says -O was closed: {:?}",
            run.said
        );
        Ok(())
    }

    // ── FILE-1-TUI-AUTOSTOP, failure: no limit, no stop ────────────────

    #[test]
    fn autostop_failure_no_autostop_reads_every_packet() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 3, "no --autostop, no stop");
        assert!(run.said.is_empty(), "nothing to say: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn autostop_failure_a_large_filesize_reads_every_packet() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(10 << 20),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 3, "10 MiB is not reached by three packets");
        assert!(holds(&run.written, "three@x"), "every packet is written");
        Ok(())
    }

    #[test]
    fn autostop_failure_a_filesize_without_output_never_stops() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(1),
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 3, "no -O, nothing measured, no stop");
        assert!(run.said.is_empty(), "nothing to say: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn autostop_failure_a_long_duration_reads_every_packet() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                duration: Some(std::time::Duration::from_secs(3600)),
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 3, "an hour is not reached");
        assert!(run.said.is_empty(), "nothing to say: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn autostop_failure_both_limits_unreached_read_every_packet() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                duration: Some(std::time::Duration::from_secs(3600)),
                filesize: Some(10 << 20),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 3, "neither limit is reached");
        Ok(())
    }

    #[test]
    fn autostop_failure_a_count_stop_says_nothing_about_autostop() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                count: Some(1),
                filesize: Some(10 << 20),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 1, "--count stops first");
        assert!(
            run.said.is_empty(),
            "--count is not an autostop: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn autostop_failure_an_empty_input_says_nothing() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(1),
                output: true,
                ..AutostopCase::default()
            },
            Vec::new(),
        )?;
        assert!(
            run.said.is_empty(),
            "no packet, no limit reached: {:?}",
            run.said
        );
        assert_eq!(run.written.len(), 24, "-O holds a header and no packet");
        Ok(())
    }

    #[test]
    fn autostop_failure_a_limit_of_three_packets_reads_all_three() -> Result<(), TestError> {
        let record = one_record_bytes()?;
        let run = run_autostop(
            AutostopCase {
                filesize: Some(3 * record),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(
            run.dialogs, 3,
            "the limit equals three packets, reached on the third"
        );
        assert_eq!(
            run.said.len(),
            1,
            "reached on the last packet: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn autostop_failure_no_status_feed_still_stops() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.pcap");
        let cli = cli_from(&["-O", &path.to_string_lossy()]);
        let (mut p, dialogs) = processor(&cli, three_invites()?, (None, None), None)?;
        p.autostop = (None, Some(1));
        p.run();
        assert_eq!(dialogs.read().len(), 1, "a stop needs no status line");
        Ok(())
    }

    #[test]
    fn autostop_failure_a_shutdown_before_the_limit_says_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.pcap");
        let cli = cli_from(&["-O", &path.to_string_lossy()]);
        let (mut p, _) = processor(&cli, Vec::new(), (None, None), None)?;
        let feed = crate::tui::StatusFeed::default();
        p.autostop = (Some(std::time::Duration::from_secs(3600)), Some(1));
        p.status_feed = Some(feed.clone());
        p.shutdown = || true;
        p.run();
        assert!(
            feed.queued().is_empty(),
            "a stop by signal is not an autostop"
        );
        Ok(())
    }

    #[test]
    fn autostop_failure_the_status_text_never_reads_as_an_error() {
        for has_output in [true, false] {
            let msg = autostop_status(
                crate::app::batch::AutostopReached::Duration(std::time::Duration::from_secs(1)),
                has_output,
            );
            assert!(!msg.is_error, "information, with or without -O");
        }
    }

    // ── FILE-1-TUI-AUTOSTOP, edge ──────────────────────────────────────

    #[test]
    fn autostop_edge_paused_packets_count_toward_the_filesize() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(1),
                output: true,
                paused: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 0, "paused packets are not analyzed");
        assert!(
            holds(&run.written, "one@x"),
            "a paused packet is still written"
        );
        assert!(
            !holds(&run.written, "two@x"),
            "and the limit still stops the writing"
        );
        Ok(())
    }

    #[test]
    fn autostop_edge_split_files_count_together() -> Result<(), TestError> {
        let record = one_record_bytes()?;
        let run = run_autostop(
            AutostopCase {
                filesize: Some(record + 1),
                output: true,
                split_bytes: Some(1),
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(
            run.dialogs, 2,
            "a rotation must not start the count again (FILE-1)"
        );
        assert!(
            !holds(&run.written, "three@x"),
            "the third packet is in no split file"
        );
        Ok(())
    }

    #[test]
    fn autostop_edge_the_limit_reached_on_the_first_packet() -> Result<(), TestError> {
        let record = one_record_bytes()?;
        let run = run_autostop(
            AutostopCase {
                filesize: Some(record),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 1, "a limit equal to one packet stops after it");
        Ok(())
    }

    #[test]
    fn autostop_edge_one_byte_short_of_one_packet_still_stops_after_it() -> Result<(), TestError> {
        let record = one_record_bytes()?;
        let run = run_autostop(
            AutostopCase {
                filesize: Some(record - 1),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(
            run.dialogs, 1,
            "the packet that crosses the limit is kept whole"
        );
        assert!(holds(&run.written, "one@x"), "a packet is never cut");
        Ok(())
    }

    #[test]
    fn autostop_edge_both_limits_reached_says_the_duration() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                duration: Some(std::time::Duration::ZERO),
                filesize: Some(1),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.said.len(), 1, "one stop, one message: {:?}", run.said);
        assert!(
            run.said[0].text.contains("duration limit reached"),
            "the duration is named first, as headless: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn autostop_edge_one_packet_input_at_the_limit() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(1),
                output: true,
                ..AutostopCase::default()
            },
            vec![invite("only@x")?],
        )?;
        assert_eq!(run.dialogs, 1, "the only packet is analyzed");
        assert_eq!(run.said.len(), 1, "the limit is still said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn autostop_edge_the_largest_filesize_never_stops() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                filesize: Some(u64::MAX),
                output: true,
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 3, "u64::MAX bytes is never reached");
        Ok(())
    }

    #[test]
    fn autostop_edge_the_largest_duration_never_stops() -> Result<(), TestError> {
        let run = run_autostop(
            AutostopCase {
                duration: Some(std::time::Duration::MAX),
                ..AutostopCase::default()
            },
            three_invites()?,
        )?;
        assert_eq!(run.dialogs, 3, "Duration::MAX is never reached");
        Ok(())
    }

    #[test]
    fn autostop_edge_the_writer_reports_nothing_before_the_first_packet() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.pcap");
        let cli = cli_from(&["-O", &path.to_string_lossy()]);
        let mut out = TuiOutput::new(&cli, (None, None, None));
        assert_eq!(
            out.run_bytes_written(),
            None,
            "no writer before the first packet"
        );
        out.on_packet(&invite("one@x")?)?;
        assert!(
            out.run_bytes_written().is_some_and(|n| n > 0),
            "bytes counted once written"
        );
        let _ = out.close(false);
        Ok(())
    }

    #[test]
    fn autostop_edge_the_writer_counts_across_a_rotation() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.pcap");
        let cli = cli_from(&["-O", &path.to_string_lossy()]);
        let mut out = TuiOutput::new(&cli, (Some(1), None, None));
        out.on_packet(&invite("one@x")?)?;
        let first = out.run_bytes_written().unwrap_or_default();
        out.on_packet(&invite("two@x")?)?;
        let second = out.run_bytes_written().unwrap_or_default();
        assert!(
            second > first,
            "the run total grows across a rotation: {first} then {second}"
        );
        let _ = out.close(false);
        Ok(())
    }

    #[test]
    fn autostop_edge_a_closed_gate_writes_nothing_and_never_stops() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.pcap");
        let cli = cli_from(&["-O", &path.to_string_lossy()]);
        let (mut p, dialogs) = processor(&cli, three_invites()?, (None, None), None)?;
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(false));
        p.thread.output = TuiOutput::new(&cli, (None, None, None)).with_gate(Some(gate));
        p.autostop = (None, Some(one_record_bytes()? + 1));
        p.run();
        assert_eq!(
            dialogs.read().len(),
            3,
            "withheld packets are not written, so they do not count"
        );
        Ok(())
    }

    /// The end of the input flips the servers' `source_exhausted` flag, so
    /// MCP beside the TUI reports a finished file as finished; a stop does
    /// not, because a stopped run is ending rather than drained.
    #[test]
    fn the_end_of_the_input_marks_the_source_exhausted_and_a_stop_does_not() -> Result<(), TestError>
    {
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (mut p, _) = processor(&cli_from(&[]), three_invites()?, (None, None), None)?;
        p.source_exhausted = Some(Arc::clone(&flag));
        p.run();
        assert!(
            flag.load(std::sync::atomic::Ordering::Relaxed),
            "a drained input must read as exhausted"
        );

        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (mut p, _) = processor(&cli_from(&[]), three_invites()?, (None, None), None)?;
        p.source_exhausted = Some(Arc::clone(&flag));
        p.shutdown = || true;
        p.run();
        assert!(
            !flag.load(std::sync::atomic::Ordering::Relaxed),
            "a stop is not an exhausted source"
        );
        Ok(())
    }

    /// The status line names where MCP over HTTP listens, beside the config
    /// notice rather than instead of it, and says https when it serves TLS.
    #[test]
    fn the_startup_notice_names_the_mcp_address() -> Result<(), TestError> {
        let addr: std::net::SocketAddr = "127.0.0.1:43929".parse()?;
        assert_eq!(
            startup_notice(None, None, None, false),
            None,
            "nothing to say, no notice"
        );
        assert_eq!(
            startup_notice(None, None, Some(addr), false).as_deref(),
            Some("MCP over HTTP at http://127.0.0.1:43929/mcp")
        );
        assert_eq!(
            startup_notice(Some("Reading A.".into()), None, Some(addr), true).as_deref(),
            Some("Reading A. | MCP over HTTP at https://127.0.0.1:43929/mcp")
        );
        assert_eq!(
            startup_notice(Some("Reading A.".into()), None, None, false).as_deref(),
            Some("Reading A.")
        );
        Ok(())
    }

    /// Success (sngrep mode): a `[display]` key the mode ignores is said on
    /// the status line, between the config notice and the MCP address; a
    /// TUI run logs only errors, so its log warning alone is never seen.
    #[test]
    fn the_startup_notice_names_an_ignored_display_key() -> Result<(), TestError> {
        let addr: std::net::SocketAddr = "127.0.0.1:43929".parse()?;
        let cfg: Config = toml::from_str("[display]\nsdp_display = \"sngrep\"\n")?;
        let ignored = crate::tui::DisplayPrefs::ignored_notice(&cfg.display, false);
        let text = ignored
            .clone()
            .ok_or("the key is ignored with the mode off")?;
        assert_eq!(
            startup_notice(None, ignored.clone(), None, false).as_deref(),
            Some(text.as_str()),
            "the notice alone"
        );
        assert_eq!(
            startup_notice(Some("Reading A.".into()), ignored, Some(addr), false),
            Some(format!(
                "Reading A. | {text} | MCP over HTTP at http://127.0.0.1:43929/mcp"
            )),
            "between the config notice and the MCP address"
        );
        Ok(())
    }

    /// Every detector kind the TUI arms reaches `security_findings` by the
    /// same name, and nothing else does.
    #[test]
    fn every_armed_kind_reaches_the_mcp_door() -> Result<(), TestError> {
        let armed: Vec<String> = ["digest", "fraud", "reg_flood", "scanner", "other"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(
            armed_kinds(&armed),
            vec!["digest", "fraud", "reg_flood", "scanner"]
        );
        Ok(())
    }

    /// `-O` beside the TUI writes nothing while the persistence gate is
    /// closed, and writes again once it reopens. The gate covered only the
    /// vCon exporter, and the TUI's `-O` writer was never handed it.
    #[test]
    fn a_closed_persistence_gate_keeps_packets_out_of_the_tui_output() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.pcap");
        let cli = cli_from(&["-O", &path.to_string_lossy()]);
        let gate = Arc::new(crate::output::persistence::PersistenceGate::new(true));
        let mut out = TuiOutput::new(&cli, (None, None, None)).with_gate(Some(Arc::clone(&gate)));
        out.on_packet(&invite("before@x")?)?;
        gate.set(false);
        out.on_packet(&invite("during@x")?)?;
        gate.set(true);
        out.on_packet(&invite("after@x")?)?;
        let _ = out.close(false);
        let written = String::from_utf8_lossy(&std::fs::read(&path)?).into_owned();
        assert!(written.contains("before@x"), "written before the close");
        assert!(
            !written.contains("during@x"),
            "written while the persistence gate was closed"
        );
        assert!(written.contains("after@x"), "written after the reopen");
        Ok(())
    }

    /// Three INVITEs, three dialogs.
    fn three_invites() -> Result<Vec<capture::Packet>, TestError> {
        Ok(vec![invite("one@x")?, invite("two@x")?, invite("three@x")?])
    }

    #[test]
    fn every_packet_reaches_the_store_without_a_limit() -> Result<(), TestError> {
        let (p, dialogs) = processor(&cli_from(&[]), three_invites()?, (None, None), None)?;
        p.run();
        assert_eq!(dialogs.read().len(), 3);
        Ok(())
    }

    #[test]
    fn count_stops_the_thread_after_that_many_packets() -> Result<(), TestError> {
        let (p, dialogs) = processor(&cli_from(&[]), three_invites()?, (Some(1), None), None)?;
        p.run();
        assert_eq!(
            dialogs.read().len(),
            1,
            "--count 1 must stop after one packet"
        );
        Ok(())
    }

    #[test]
    fn an_elapsed_duration_stops_the_thread() -> Result<(), TestError> {
        let limits = (None, Some(std::time::Duration::ZERO));
        let (p, dialogs) = processor(&cli_from(&[]), three_invites()?, limits, None)?;
        p.run();
        assert_eq!(
            dialogs.read().len(),
            1,
            "a spent --duration must stop the loop"
        );
        Ok(())
    }

    /// An armed detector sees the packets the thread processes and files its
    /// findings into the engine the security view reads.
    #[test]
    fn the_thread_runs_the_armed_detectors_into_the_engine() -> Result<(), TestError> {
        let engine = Arc::new(RwLock::new(crate::security::AlertEngine::new(
            Vec::new(),
            None,
        )));
        let challenge = udp_packet(&crate::test_utils::build_sip_message(
            "SIP/2.0 401 Unauthorized",
            &[
                "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-weak",
                "From: <sip:a@example.com>;tag=1",
                "To: <sip:a@example.com>;tag=2",
                "Call-ID: weak-digest@example.com",
                "CSeq: 1 REGISTER",
                "WWW-Authenticate: Digest realm=\"example.com\", nonce=\"n1\", algorithm=MD5",
            ],
            b"",
        ))?;
        let (p, _) = processor(
            &cli_from(&["--digest-leak"]),
            vec![challenge],
            (None, None),
            Some(Arc::clone(&engine)),
        )?;
        p.run();
        assert!(
            !engine.read().iter_findings(&[], None, 16).is_empty(),
            "the weak challenge must be filed as a finding"
        );
        Ok(())
    }

    /// The trail's first record names the capture the session opened.
    #[test]
    fn the_action_trail_opens_with_the_capture_it_records() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join("trail.jsonl");
        let p = path.display().to_string();
        let cli = cli_from(&["-I", "a.pcap", "--tui-audit-file", &p]);
        let trail = open_action_trail(&cli).ok_or("asked for, so opened")?;
        drop(trail);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("trail written: {e:?}"))?;
        assert!(text.contains("\"capture_opened\""), "{text}");
        assert!(open_action_trail(&cli_from(&[])).is_none());
        Ok(())
    }

    /// A trail whose writes failed reports itself incomplete on close.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_incomplete_trail_is_reported_on_close() -> Result<(), TestError> {
        let trail = crate::tui::action_trail::ActionTrail::open(std::path::Path::new("/dev/full"))
            .map_err(|e| format!("/dev/full opens: {e:?}"))?;
        trail.record(&crate::tui::action_trail::ActionRecord {
            action: "capture_opened",
            target: "x",
            format: "",
            outcome: "ok",
            error: "",
        });
        let problems = trail_close_problems(&trail);
        assert!(
            problems.iter().any(|p| p.contains("INCOMPLETE")),
            "{problems:?}"
        );
        Ok(())
    }

    /// Starting the reconciler turns on orphan recording in the store, so a
    /// stream nothing explains is offered to it.
    #[test]
    fn a_started_reconciler_makes_the_store_record_orphans() -> Result<(), TestError> {
        let (_dialogs, streams) =
            build_stores(&cli_from(&[]), &Config::default(), &Default::default());
        let permit = crate::security::transmit_guard::TransmitPermit::for_source(
            &capture::CaptureSource::Live {
                device: "test0".into(),
            },
        )
        .ok_or("live permit")?;
        let client = crate::rtpengine::control::ControlClient::new(
            "127.0.0.1:9".parse().map_err(|e| format!("addr: {e:?}"))?,
            std::time::Duration::from_millis(10),
        );
        let ready = crate::app::bootstrap::ReadyReconciler {
            reconciler: crate::relay::reconcile::Reconciler::new(client).into(),
            permit,
        };
        let relay = start_relay_reconciler(Some(ready), &streams);
        assert!(relay.orphans.is_some() && relay.query_permit.is_some());
        streams.write().process_rtp(
            &crate::capture::ParsedPacket {
                frame_bytes: None,
                frame: None,
                timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("epoch")?,
                src_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                dst_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)),
                src_port: 20000,
                dst_port: 30000,
                transport: crate::net::TransportProto::Udp,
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
            },
            &crate::rtp::parser::RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                csrc_count: 0,
                marker: false,
                payload_type: 0,
                sequence: 1,
                timestamp: 160,
                ssrc: 0x5150_0001,
                payload_offset: 12,
            },
            chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("epoch")?,
        );
        let orphans = streams.write().drain_new_orphan_sockets();
        drop(relay.orphans);
        if let Some(join) = relay.thread {
            join.join()
                .map_err(|e| format!("reconciler thread: {e:?}"))?;
        }
        assert!(
            !orphans.is_empty(),
            "the stream nothing explains is offered"
        );
        Ok(())
    }

    // ── AUTOSTOP-DURATION-WAITS-FOR-A-PACKET: the idle link ────────────
    //
    // `--autostop duration:N` was checked only after a packet, so on a link
    // with no traffic the TUI captured past N until the next packet. Time is
    // the test clock: each pass of the loop moves it one step, through the
    // stand-in for the stop flag, which also asks for a stop after
    // `IDLE_PASSES` passes so that a loop that never stops ends.

    /// Passes of the loop an idle run is given before it is asked to stop.
    const IDLE_PASSES: u32 = 40;

    thread_local! {
        /// The idle run of this thread: the step one pass moves the clock,
        /// and the passes so far.
        static IDLE_RUN: std::cell::Cell<(std::time::Duration, u32)> =
            const { std::cell::Cell::new((std::time::Duration::ZERO, 0)) };
    }

    /// The idle runs' stop flag: one pass of the loop, which moves the test
    /// clock one step; true after [`IDLE_PASSES`] passes.
    fn idle_pass() -> bool {
        IDLE_RUN.with(|c| {
            let (step, passes) = c.get();
            c.set((step, passes + 1));
            crate::test_utils::test_clock_advance(step);
            passes + 1 > IDLE_PASSES
        })
    }

    /// One idle run's settings.
    #[derive(Clone)]
    struct IdleCase {
        /// `--autostop duration:N`.
        duration: Option<std::time::Duration>,
        /// `--autostop filesize:N`, in bytes.
        filesize: Option<u64>,
        /// `--duration`.
        run_duration: Option<std::time::Duration>,
        /// `--count`.
        count: Option<u64>,
        /// Write `-O` (into a fresh directory).
        output: bool,
        /// Run the thread paused.
        paused: bool,
        /// Queue the status line's messages.
        feed: bool,
        /// How far one pass of the loop moves the clock.
        step: std::time::Duration,
        /// Packets queued before the run; the link is idle after them.
        packets: Vec<capture::Packet>,
        /// Keep the channel open after the packets (an idle link); false
        /// closes it (the input ended).
        open: bool,
    }

    impl Default for IdleCase {
        fn default() -> Self {
            Self {
                duration: None,
                filesize: None,
                run_duration: None,
                count: None,
                output: false,
                paused: false,
                feed: true,
                step: std::time::Duration::from_secs(1),
                packets: Vec::new(),
                open: true,
            }
        }
    }

    /// What an idle run left.
    struct IdleRun {
        /// Passes of the loop before it ended.
        passes: u32,
        /// Whether the stand-in stop flag ended it, not the loop itself.
        asked_to_stop: bool,
        /// Dialogs in the store when the thread ended.
        dialogs: usize,
        /// The status line's messages.
        said: Vec<String>,
        /// Every `-O` file, concatenated in name order.
        written: Vec<u8>,
        /// Whether the thread marked the source exhausted.
        exhausted: bool,
    }

    /// `--autostop duration:` `secs` seconds.
    fn secs(secs: u64) -> Option<std::time::Duration> {
        Some(std::time::Duration::from_secs(secs))
    }

    /// Run the packet thread as `case` says, on the test clock.
    fn run_idle(case: IdleCase) -> Result<IdleRun, TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.pcap");
        let path_text = path.to_string_lossy().into_owned();
        let args: Vec<&str> = if case.output {
            vec!["-O", &path_text]
        } else {
            Vec::new()
        };
        let cli = cli_from(&args);
        let (tx, rx) = capture::channel::packet_channel(64);
        for p in case.packets {
            tx.send(p).map_err(|e| format!("queue a packet: {e:?}"))?;
        }
        let tx = case.open.then_some(tx);
        let (mut p, dialogs) = processor_on(&cli, rx, (case.count, case.run_duration), None);
        let feed = crate::tui::StatusFeed::default();
        let exhausted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        p.autostop = (case.duration, case.filesize);
        p.status_feed = case.feed.then(|| feed.clone());
        p.source_exhausted = Some(Arc::clone(&exhausted));
        p.paused
            .store(case.paused, std::sync::atomic::Ordering::Relaxed);
        crate::test_utils::test_clock_start();
        IDLE_RUN.with(|c| c.set((case.step, 0)));
        p.now = crate::test_utils::test_clock_now;
        p.shutdown = idle_pass;
        // No source ends this open channel, so the stand-in stop does not wait
        // for one: on a clock that stands still it would wait for good.
        p.reads_file = true;
        p.run();
        drop(tx);
        // The loop's own passes, without the one read after it ended.
        let passes = IDLE_RUN.with(std::cell::Cell::get).1 - 1;
        let mut names: Vec<PathBuf> = std::fs::read_dir(dir.path())?
            .map(|e| e.map(|e| e.path()))
            .collect::<Result<_, _>>()?;
        names.sort();
        let mut written = Vec::new();
        for name in names {
            written.extend(std::fs::read(name)?);
        }
        Ok(IdleRun {
            passes,
            asked_to_stop: passes >= IDLE_PASSES,
            dialogs: dialogs.read().len(),
            said: feed.queued().into_iter().map(|m| m.text).collect(),
            written,
            exhausted: exhausted.load(std::sync::atomic::Ordering::Relaxed),
        })
    }

    /// Whether the run stopped on `--autostop` by itself, before the
    /// stand-in stop flag.
    fn stopped_by_autostop(run: &IdleRun) -> bool {
        !run.asked_to_stop
            && run
                .said
                .iter()
                .any(|s| s.contains("Autostop: duration limit reached"))
    }

    // Success: an idle link stops at the limit.

    #[test]
    fn idle_success_a_duration_limit_stops_an_idle_link() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3),
            ..IdleCase::default()
        })?;
        assert!(
            stopped_by_autostop(&run),
            "an idle link must stop at --autostop duration:3, not run on: {} passes, said {:?}",
            run.passes,
            run.said
        );
        Ok(())
    }

    #[test]
    fn idle_success_the_stop_comes_on_the_wakeup_that_reaches_the_limit() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3),
            ..IdleCase::default()
        })?;
        assert_eq!(
            run.passes, 3,
            "three one-second passes reach three seconds: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn idle_success_the_idle_stop_is_said_once_on_the_status_line() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(2),
            ..IdleCase::default()
        })?;
        assert_eq!(run.said.len(), 1, "one stop, one message: {:?}", run.said);
        assert!(
            run.said[0].contains("duration limit reached (2s)"),
            "the message names the limit: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn idle_success_the_idle_stop_closes_o_as_a_whole_pcap() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3),
            output: true,
            // The Call-ID of `one_packet_file_size`, so the sizes compare.
            packets: vec![invite("one@x")?],
            ..IdleCase::default()
        })?;
        assert!(
            stopped_by_autostop(&run),
            "the idle link stops: {:?}",
            run.said
        );
        assert_eq!(
            u64::try_from(run.written.len())?,
            one_packet_file_size()?,
            "-O holds the header and the one packet, flushed and closed"
        );
        assert!(
            holds(&run.written, "one@x"),
            "the packet before the idle time is in -O"
        );
        Ok(())
    }

    #[test]
    fn idle_success_the_status_line_says_o_was_closed() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(2),
            output: true,
            ..IdleCase::default()
        })?;
        assert!(
            run.said
                .iter()
                .any(|s| s.contains("Capture stopped and -O closed")),
            "a run with -O says -O was closed: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn idle_success_packets_before_the_limit_are_all_analyzed() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(5),
            packets: vec![invite("a@x")?, invite("b@x")?],
            ..IdleCase::default()
        })?;
        assert!(
            stopped_by_autostop(&run),
            "the idle link stops: {:?}",
            run.said
        );
        assert_eq!(run.dialogs, 2, "both packets before the limit are analyzed");
        Ok(())
    }

    #[test]
    fn idle_success_a_paused_capture_stops_on_an_idle_link() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3),
            paused: true,
            ..IdleCase::default()
        })?;
        assert!(
            stopped_by_autostop(&run),
            "pausing the view does not hold the limit: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn idle_success_an_unreached_count_does_not_hold_the_stop() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3),
            count: Some(10),
            ..IdleCase::default()
        })?;
        assert!(
            stopped_by_autostop(&run),
            "--count 10 with no packets does not hold the duration stop: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn idle_success_every_packet_before_the_idle_stop_is_in_o() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(4),
            output: true,
            packets: vec![invite("first@x")?, invite("second@x")?],
            ..IdleCase::default()
        })?;
        assert!(
            stopped_by_autostop(&run),
            "the idle link stops: {:?}",
            run.said
        );
        assert!(
            holds(&run.written, "first@x") && holds(&run.written, "second@x"),
            "both packets written before the idle time are in -O"
        );
        Ok(())
    }

    #[test]
    fn idle_success_an_idle_stop_marks_the_source_exhausted() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(2),
            ..IdleCase::default()
        })?;
        assert!(
            stopped_by_autostop(&run),
            "the idle link stops: {:?}",
            run.said
        );
        assert!(
            run.exhausted,
            "an autostop is the end of the capture, as after a packet"
        );
        Ok(())
    }

    // Failure: an idle link short of a limit keeps capturing, and nothing
    // else is taken for an autostop.

    #[test]
    fn idle_failure_an_idle_link_short_of_the_limit_keeps_capturing() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3600),
            ..IdleCase::default()
        })?;
        assert!(run.asked_to_stop, "an hour's limit is not reached in 40 s");
        assert!(run.said.is_empty(), "no stop is said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_failure_without_autostop_an_idle_link_keeps_capturing() -> Result<(), TestError> {
        let run = run_idle(IdleCase::default())?;
        assert!(run.asked_to_stop, "no limit, no stop");
        assert!(run.said.is_empty(), "nothing is said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_failure_a_filesize_limit_without_o_never_stops() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            filesize: Some(1),
            ..IdleCase::default()
        })?;
        assert!(run.asked_to_stop, "no -O, no size to reach");
        assert!(run.said.is_empty(), "nothing is said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_failure_an_unreached_filesize_limit_keeps_capturing() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            filesize: Some(1024 * 1024),
            output: true,
            packets: vec![invite("small@x")?],
            ..IdleCase::default()
        })?;
        assert!(run.asked_to_stop, "one INVITE is far below 1 MiB");
        assert!(run.said.is_empty(), "nothing is said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_failure_an_input_that_ends_first_is_no_autostop() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3),
            open: false,
            ..IdleCase::default()
        })?;
        assert_eq!(run.passes, 1, "the closed input ends the first pass");
        assert!(run.said.is_empty(), "no autostop is said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_failure_a_stop_request_first_is_not_an_exhausted_source() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3600),
            ..IdleCase::default()
        })?;
        assert!(run.asked_to_stop, "the stop request ends the run");
        assert!(!run.exhausted, "a stop request is not an exhausted source");
        Ok(())
    }

    #[test]
    fn idle_failure_run_duration_alone_is_left_to_the_capture_source() -> Result<(), TestError> {
        // `--duration` is enforced by the capture source on its own bounded
        // poll (capture/live.rs), which then ends the input; the idle wakeup
        // checks only `--autostop`.
        let run = run_idle(IdleCase {
            run_duration: secs(2),
            ..IdleCase::default()
        })?;
        assert!(
            run.asked_to_stop,
            "the open channel here stands for a source that has not ended"
        );
        assert!(run.said.is_empty(), "no autostop is said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_failure_time_that_stands_still_never_stops() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(1),
            step: std::time::Duration::ZERO,
            ..IdleCase::default()
        })?;
        assert!(run.asked_to_stop, "no time passed, no limit reached");
        assert!(run.said.is_empty(), "nothing is said: {:?}", run.said);
        Ok(())
    }

    // Edge: where exactly the idle stop lands.

    #[test]
    fn idle_edge_the_limit_is_reached_at_equality() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(1),
            ..IdleCase::default()
        })?;
        assert_eq!(run.passes, 1, "one second elapsed meets duration:1");
        assert!(stopped_by_autostop(&run), "said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_edge_a_step_past_the_limit_stops_on_the_first_wakeup() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(1),
            step: std::time::Duration::from_secs(10),
            ..IdleCase::default()
        })?;
        assert_eq!(run.passes, 1, "the first wakeup is past the limit");
        Ok(())
    }

    #[test]
    fn idle_edge_a_limit_between_wakeups_stops_on_the_next_one() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(1),
            step: std::time::Duration::from_millis(400),
            ..IdleCase::default()
        })?;
        assert_eq!(run.passes, 3, "0.4, 0.8, 1.2 s: the third wakeup");
        Ok(())
    }

    #[test]
    fn idle_edge_the_last_pass_before_the_stop_request_still_stops() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(u64::from(IDLE_PASSES)),
            ..IdleCase::default()
        })?;
        assert_eq!(run.passes, IDLE_PASSES, "the 40th pass reaches 40 s");
        assert!(
            run.said
                .iter()
                .any(|s| s.contains("duration limit reached")),
            "the limit, not the stop request, ended it: {:?}",
            run.said
        );
        Ok(())
    }

    #[test]
    fn idle_edge_one_second_past_the_horizon_is_not_reached() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(u64::from(IDLE_PASSES) + 1),
            ..IdleCase::default()
        })?;
        assert!(run.asked_to_stop, "41 s is not reached in 40 passes");
        assert!(run.said.is_empty(), "nothing is said: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_edge_a_packet_just_before_the_limit_is_kept() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3),
            packets: vec![invite("early@x")?, invite("late@x")?],
            ..IdleCase::default()
        })?;
        assert_eq!(run.dialogs, 2, "packets at 1 s and 2 s are analyzed");
        assert_eq!(run.passes, 3, "the idle wakeup at 3 s stops");
        Ok(())
    }

    #[test]
    fn idle_edge_a_packet_just_after_the_limit_is_not_analyzed() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(2),
            packets: vec![invite("one@x")?, invite("two@x")?, invite("three@x")?],
            ..IdleCase::default()
        })?;
        assert_eq!(
            run.dialogs, 2,
            "the packet at 2 s stops the run; the one after it is left"
        );
        assert_eq!(run.said.len(), 1, "one stop: {:?}", run.said);
        Ok(())
    }

    #[test]
    fn idle_edge_an_idle_stop_with_o_and_no_packet_writes_no_file() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(2),
            output: true,
            ..IdleCase::default()
        })?;
        assert!(
            stopped_by_autostop(&run),
            "the idle link stops: {:?}",
            run.said
        );
        assert!(
            run.written.is_empty(),
            "-O opens on the first packet; none came"
        );
        Ok(())
    }

    #[test]
    fn idle_edge_without_a_status_feed_the_idle_link_still_stops() -> Result<(), TestError> {
        let run = run_idle(IdleCase {
            duration: secs(3),
            feed: false,
            ..IdleCase::default()
        })?;
        assert_eq!(run.passes, 3, "the stop does not depend on the status line");
        assert!(!run.asked_to_stop, "the loop ended itself");
        Ok(())
    }
}
