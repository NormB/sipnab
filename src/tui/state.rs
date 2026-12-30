// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Plain state types for the TUI: display-mode enums, save formats,
//! the per-dialog/popup state structs and the View/Popup enums.
//! [`crate::tui::App`] composes these; the controllers mutate them.

use crate::tui::{
    App, Arc, CHURN_REBUILD_MIN, DialogStore, HashSet, Keymap, NameMode, NameResolver, PathBuf,
    Result, RwLock, StreamStore, Theme, call_flow,
};

// ── Display mode enums ──────────────────────────────────────────────

/// SDP display mode for the call flow ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SdpDisplayMode {
    /// No SDP detail — just "(SDP)" label on the arrow.
    #[default]
    None,
    /// Summary — show codec list below the arrow.
    Summary,
    /// Full — show complete SDP body below the arrow.
    Full,
    /// sngrep mode only: the arrow says the method's first three letters and
    /// the media address, `INV (10.0.0.1)`, and one line per RTP media
    /// follows, `audio 12220 (PCMU)`.
    Sngrep,
}

impl SdpDisplayMode {
    /// Cycle to the next mode.
    pub(in crate::tui) fn next(self) -> Self {
        match self {
            Self::None => Self::Summary,
            Self::Summary => Self::Full,
            Self::Full | Self::Sngrep => Self::None,
        }
    }

    /// The next mode in the cycle of a session in or out of sngrep mode: in
    /// it, `Full` is followed by `Sngrep`; out of it, the cycle is
    /// [`Self::next`]'s three states.
    pub fn next_in(self, sngrep: bool) -> Self {
        match self {
            Self::Full if sngrep => Self::Sngrep,
            other => other.next(),
        }
    }

    /// The mode's name, as the settings popup and the help spell it.
    pub(in crate::tui) fn name(self) -> &'static str {
        match self {
            Self::None => "Hidden",
            Self::Summary => "Summary",
            Self::Full => "Full",
            Self::Sngrep => "sngrep",
        }
    }

    /// Human-readable label for the status bar.
    pub(in crate::tui) fn label(self) -> String {
        format!("SDP: {}", self.name())
    }

    /// Parse a `[display] sdp_display` value (`none`, `summary`, `full`).
    /// `None` for any other spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Self::None),
            "summary" => Some(Self::Summary),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    /// [`Self::parse`] for a session in or out of sngrep mode: in it,
    /// `sngrep` is a fourth value.
    pub fn parse_in(s: &str, sngrep: bool) -> Option<Self> {
        match s {
            "sngrep" if sngrep => Some(Self::Sngrep),
            _ => Self::parse(s),
        }
    }
}

/// Timestamp display mode for the call flow ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimestampMode {
    /// Absolute `HH:MM:SS.mmm`.
    Absolute,
    /// Delta from the previous message (`+N.NNNs`).
    #[default]
    DeltaPrev,
    /// Delta from the first message (`+N.NNNs`).
    DeltaFirst,
    /// Time-proportional: insert spacer rows for large timing gaps.
    ///
    /// **Only the call-flow ladder renders this.** It is the one mode whose
    /// behavior is not universal, and the declaration is where a reader
    /// decides what a mode means, so the exception belongs here rather than
    /// only at the call sites that implement it:
    ///
    /// * `call_flow::prepare` stretches the ladder with spacer rows — the
    ///   behavior this doc comment describes.
    /// * The call list (`call_list.rs`) has no distinct rendering and falls
    ///   through to [`TimestampMode::DeltaPrev`]. Spacer rows are a ladder
    ///   concern; a dialog list has no gap to stretch.
    /// * `call_flow::render`'s options-aware Paragraph path also falls back to
    ///   delta-from-previous, with no spacer rows.
    ///
    /// So selecting `Scaled` changes two of the three surfaces not at all. That
    /// is deliberate, but it is not guessable from the name, and a reader who
    /// takes this variant at its word would report the call list as broken.
    Scaled,
}

impl TimestampMode {
    /// Cycle to the next mode.
    pub(in crate::tui) fn next(self) -> Self {
        match self {
            Self::Absolute => Self::DeltaPrev,
            Self::DeltaPrev => Self::DeltaFirst,
            Self::DeltaFirst => Self::Scaled,
            Self::Scaled => Self::Absolute,
        }
    }

    /// Header for the call list's timing column, which shows a dialog's start
    /// time or a delta depending on the mode. Scaled has no call-list
    /// rendering of its own and shows the previous-dialog delta, so it shares
    /// that header. Six characters at most: the column is eight cells wide and
    /// the sort indicator takes two.
    pub(in crate::tui) fn call_list_column_label(self) -> &'static str {
        match self {
            Self::Absolute => "Start",
            Self::DeltaPrev | Self::Scaled => "+Prev",
            Self::DeltaFirst => "+First",
        }
    }

    /// The mode's name, as the settings popup and the help spell it.
    pub(in crate::tui) fn name(self) -> &'static str {
        match self {
            Self::Absolute => "Absolute",
            Self::DeltaPrev => "Delta from previous",
            Self::DeltaFirst => "Delta from first",
            Self::Scaled => "Scaled",
        }
    }

    /// Human-readable label for the status bar.
    pub(in crate::tui) fn label(self) -> String {
        format!("Time: {}", self.name())
    }
}

/// Color mode for call flow arrows and raw message highlighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorMode {
    /// Color by SIP method (INVITE=green, BYE=red, ...).
    #[default]
    Method,
    /// All messages in the same dialog share a color, different dialogs rotate.
    CallId,
    /// Color by CSeq number.
    CSeq,
}

impl ColorMode {
    /// Cycle to the next mode.
    pub(in crate::tui) fn next(self) -> Self {
        match self {
            Self::Method => Self::CallId,
            Self::CallId => Self::CSeq,
            Self::CSeq => Self::Method,
        }
    }

    /// The mode's name, as the settings popup and the help spell it.
    pub(in crate::tui) fn name(self) -> &'static str {
        match self {
            Self::Method => "Method",
            Self::CallId => "Call-ID",
            Self::CSeq => "CSeq",
        }
    }

    /// Human-readable label for the status bar.
    pub(in crate::tui) fn label(self) -> String {
        format!("Color: {}", self.name())
    }

    /// Parse a `[display] color_mode` value (`method`, `call_id`, `cseq`).
    /// `None` for any other spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "method" => Some(Self::Method),
            "call_id" => Some(Self::CallId),
            "cseq" => Some(Self::CSeq),
            _ => None,
        }
    }
}

/// How the call-list From/To columns render a SIP address.
///
/// Cycled with the `u` key. The username is often absent (e.g. domain-only or
/// device URIs), so the default falls back to the host instead of a bare `-`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FromToMode {
    /// Username if present, else `host[:port]` (else `-`).
    #[default]
    Default,
    /// `Host[:port]` only (else `-`).
    HostPort,
    /// Username only (else `-`) — the legacy behavior.
    User,
    /// `user@host:port` when both exist, else whichever exists (else `-`).
    UserHostPort,
}

impl FromToMode {
    /// Cycle to the next mode.
    pub(in crate::tui) fn next(self) -> Self {
        match self {
            Self::Default => Self::HostPort,
            Self::HostPort => Self::User,
            Self::User => Self::UserHostPort,
            Self::UserHostPort => Self::Default,
        }
    }

    /// Human-readable label for the status bar.
    pub(in crate::tui) fn label(self) -> &'static str {
        match self {
            Self::Default => "From/To: Default (user or host)",
            Self::HostPort => "From/To: Host:port",
            Self::User => "From/To: User only",
            Self::UserHostPort => "From/To: User@host:port",
        }
    }

    /// Stable string used in config (`[display] from_to = ...`) and the CLI.
    pub fn as_config_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::HostPort => "host-port",
            Self::User => "user",
            Self::UserHostPort => "user-host-port",
        }
    }

    /// Parse a config/CLI value into a mode. Returns `None` for unknown values.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "default" => Some(Self::Default),
            "host-port" => Some(Self::HostPort),
            "user" => Some(Self::User),
            "user-host-port" => Some(Self::UserHostPort),
            _ => None,
        }
    }

    /// Format a From/To cell from the (already name-resolved) user and host.
    pub(in crate::tui) fn format(self, user: Option<&str>, host: Option<&str>) -> String {
        const DASH: &str = "-";
        match self {
            Self::Default => user.or(host).unwrap_or(DASH).to_string(),
            Self::HostPort => host.unwrap_or(DASH).to_string(),
            Self::User => user.unwrap_or(DASH).to_string(),
            Self::UserHostPort => match (user, host) {
                (Some(u), Some(h)) => format!("{u}@{h}"),
                (Some(u), None) => u.to_string(),
                (None, Some(h)) => h.to_string(),
                (None, None) => DASH.to_string(),
            },
        }
    }
}

/// How status line 3 shows the part of the view filter the F7 dialog built.
///
/// The dialog expands its selections into one DSL expression. Seven checked
/// methods alone are over 150 columns, so the expression is wider than most
/// terminals. `Summary` names each selection in a few words instead; `Full`
/// shows the expression. A filter the operator typed as DSL is shown in full
/// in both modes. Set with `[display] view_filter_detail`, toggled with the
/// `filter_detail` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewFilterDetail {
    /// One short token per dialog selection: `7 methods, From~alice`.
    #[default]
    Summary,
    /// The expression the dialog built, exactly as it is applied.
    Full,
}

impl ViewFilterDetail {
    /// The other mode.
    pub(in crate::tui) fn toggled(self) -> Self {
        match self {
            Self::Summary => Self::Full,
            Self::Full => Self::Summary,
        }
    }

    /// Parse a `[display] view_filter_detail` value. `None` for any other
    /// spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "summary" => Some(Self::Summary),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

// ── Session wiring passed in from CLI/config ────────────────────────

/// How the TUI opens: the `[display]` preferences a mode only supplies
/// defaults for. Precedence, per key: a CLI flag (none of these has one
/// today) > the user's `[display]` key > the mode's default
/// ([`Self::mode_default`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayPrefs {
    /// `[display] fold`: retransmissions and auth retries folded into one
    /// arrow (`e` expands one).
    pub fold: bool,
    /// `[display] autoscroll`: the call list follows new dialogs.
    pub autoscroll: bool,
    /// `[display] sdp_display`: how SDP shows under its arrow.
    pub sdp_display: SdpDisplayMode,
    /// `[display] color_mode`: what colors the arrows.
    pub color_mode: ColorMode,
    /// `[display] extended_flow`: a call opens as the multi-leg flow.
    pub extended_flow: bool,
}

impl DisplayPrefs {
    /// The defaults of the mode the session runs in; `sngrep` is sngrep
    /// mode, else sipnab's own.
    pub fn mode_default(sngrep: bool) -> Self {
        if sngrep {
            Self {
                // sngrep draws each retransmission and auth retry as its own
                // arrow.
                fold: false,
                // sngrep starts with autoscroll off.
                autoscroll: false,
                // The mode's own SDP form on the arrow.
                sdp_display: SdpDisplayMode::Sngrep,
                // The `c` key's Call-ID coloring, and the multi-leg flow
                // (F4), open on.
                color_mode: ColorMode::CallId,
                extended_flow: true,
            }
        } else {
            Self {
                fold: true,
                autoscroll: true,
                sdp_display: SdpDisplayMode::default(),
                color_mode: ColorMode::default(),
                extended_flow: false,
            }
        }
    }

    /// The notice for a `[display]` key this mode ignores, for the status
    /// line at start-up: a TUI run logs only errors, so a logged warning
    /// alone is never seen. `None` when every key is used. The one key it
    /// can name is `sdp_display = "sngrep"` with sngrep mode off.
    pub fn ignored_notice(cfg: &crate::config::DisplayConfig, sngrep: bool) -> Option<String> {
        (!sngrep && cfg.sdp_display.as_deref() == Some("sngrep")).then(|| {
            "Ignoring [display] sdp_display = \"sngrep\": it needs sngrep mode \
             (--sngrep-mode or [display] sngrep_mode = true)"
                .to_string()
        })
    }

    /// The user's `[display]` keys over the mode's defaults. The config
    /// loader has already refused a spelling `parse_in` does not know in
    /// sngrep mode; `sdp_display = "sngrep"` with the mode off is ignored,
    /// logged here and shown on the status line ([`Self::ignored_notice`]).
    pub fn resolve(cfg: &crate::config::DisplayConfig, sngrep: bool) -> Self {
        let d = Self::mode_default(sngrep);
        if let Some(notice) = Self::ignored_notice(cfg, sngrep) {
            tracing::warn!("{notice}");
        }
        Self {
            fold: cfg.fold.unwrap_or(d.fold),
            autoscroll: cfg.autoscroll.unwrap_or(d.autoscroll),
            sdp_display: cfg
                .sdp_display
                .as_deref()
                .and_then(|s| SdpDisplayMode::parse_in(s, sngrep))
                .unwrap_or(d.sdp_display),
            color_mode: cfg
                .color_mode
                .as_deref()
                .and_then(ColorMode::parse)
                .unwrap_or(d.color_mode),
            extended_flow: cfg.extended_flow.unwrap_or(d.extended_flow),
        }
    }
}

/// Name-resolution wiring passed into the TUI from CLI/config.
pub struct NameSetup {
    /// Shared resolver (already populated with hosts / manual mappings).
    pub resolver: Arc<NameResolver>,
    /// Initial name-resolution display mode.
    pub mode: NameMode,
    /// Where the TUI persists manual mappings edited via the `N` dialog.
    pub save_path: Option<PathBuf>,
    /// When `Some`, `N`-dialog edits are ALSO written into the `[names.manual]`
    /// table of this sipnabrc (opt-in via `[names] persist_to_config`).
    pub config_path: Option<PathBuf>,
    /// Why `[names] persist_to_config` could not be honored this run, for the
    /// status line when the session opens. A TUI run logs only errors, so a
    /// warning on stderr would never be seen.
    pub persist_refused: Option<String>,
}

impl Default for NameSetup {
    /// Empty wiring: a fresh resolver, name display off, no persistence
    /// paths.
    fn default() -> Self {
        Self {
            resolver: Arc::new(NameResolver::new()),
            mode: NameMode::Off,
            save_path: None,
            config_path: None,
            persist_refused: None,
        }
    }
}

/// Presentation and naming options for a TUI session, resolved from
/// config/CLI by the caller.
#[derive(Default)]
pub struct TuiOptions {
    /// Resolved color theme.
    pub theme: Theme,
    /// Resolved key bindings.
    pub keymap: Keymap,
    /// Call-list columns to show (config `[display] visible_columns`).
    pub visible_columns: Option<Vec<String>>,
    /// Name-resolution wiring (resolver, mode, persistence paths).
    pub name_setup: NameSetup,
    /// Initial From/To column display mode.
    pub from_to_mode: FromToMode,
    /// One-way path delay the operator declared, from `--one-way-delay` or
    /// `[media] one_way_delay_ms`. `None` means undeclared, which the MOS
    /// resolver treats differently from "declared the default".
    pub declared_one_way_delay_ms: Option<f64>,
    /// The band set every view in this session colors from, resolved once by
    /// [`crate::cli::Cli::quality_bands`] from the flags over `[quality]`.
    ///
    /// Carried through here rather than read at each view for the reason the
    /// type exists at all: one source of truth. A view that resolved its own
    /// would be a view that could disagree, which is the defect
    /// [`crate::rtp::bands::QualityBands`] ended.
    pub quality_bands: crate::rtp::bands::QualityBands,
    /// The run's alias thresholds, for a built-in alias the filter dialog
    /// references as `@name`.
    pub alias_thresholds: crate::sip::dsl::AliasThresholds,
    /// Capture files this session reads, which the save dialog must never
    /// write over (see [`crate::capture::output_guard`]).
    pub protected_inputs: crate::capture::output_guard::ProtectedInputs,
    /// The BPF expression this session's capture is actually running with —
    /// what `bootstrap::plan` resolved and handed to libpcap, NOT the words
    /// the operator typed. Empty means no filter was compiled at all.
    ///
    /// There are two candidate values and only one of them can be shown
    /// without explaining the wrong thing. A live capture given no filter
    /// still runs one: `plan` generates an encapsulation-aware expression
    /// from `--portrange`, and the kernel discards everything it does not
    /// match before sipnab sees a byte. Carrying the operator's text would
    /// leave the status slot empty on every default live run, and an empty
    /// slot reads as "nothing is being filtered" — the false reassurance
    /// that kept the kernel-dropped PPPoE frames invisible when the
    /// generated filter was encapsulation-blind. Where the operator DID
    /// supply an expression the two candidates are the same string: `plan`
    /// warns about what a supplied filter cannot see and never edits it.
    ///
    /// What this value does NOT carry: provenance (the startup log line
    /// `Auto-generated BPF filter: …` is what says sipnab wrote it), and any
    /// filter for a capture opened later from inside the TUI — the `O`
    /// dialog reads its file through `capture::file::open_offline`, which
    /// compiles no filter at all.
    pub bpf_filter: String,
    /// Whether `bpf_filter` is the auto-generated live default (not an operator
    /// expression), so status line 2 can summarize it. Comes from
    /// `CaptureConfig::bpf_filter_generated`, set where the default is generated.
    pub bpf_filter_generated: bool,
    /// Where this session records what the operator did, when
    /// `--tui-audit-file` asked for a trail. `None` -- the default -- writes
    /// nothing anywhere.
    ///
    /// Arrives already OPEN, and that is the fail-closed half of AUDIT2's
    /// decision: a path sipnab cannot open stops the run before the terminal
    /// is taken, where refusing costs nothing. What happens to a write that
    /// fails LATER is the opposite call, and
    /// [`crate::tui::action_trail`] states why.
    pub action_trail: Option<Arc<crate::tui::action_trail::ActionTrail>>,
    /// What the relay-statistics view needs to transmit (ST8): the relay, a
    /// permit, and its address. `None` on a run with no relay configured or no
    /// permit -- a file-backed run, say -- where the view reports the ST-S4
    /// classification instead of asking. Built by the composition root
    /// (`crate::app::tui_mode`), never here.
    pub relay_query: crate::tui::relay_stats::RelayQueryState,
    /// The enforcing peer's `tfps_ctl` locator, for the TFPS-observe view to ask
    /// (banned sources / drop counters). Default answers "not installed". Built
    /// by the composition root (`crate::app::tui_mode`), never here.
    pub tfps_access: crate::security::tfps::TfpsLocator,
    /// The alert engine the capture thread fires security findings into, shared
    /// with the security-findings view. `None` when no detector was armed. Built
    /// by the composition root (`crate::app::tui_mode`).
    pub alert_engine: Option<std::sync::Arc<parking_lot::RwLock<crate::security::AlertEngine>>>,
    /// The detector kinds armed this run, for the findings report. Empty when
    /// none were armed.
    pub armed_detections: Vec<String>,
    /// Whether this run answers the scanners it detects. The TUI never
    /// answers one, so this is `NotAnswering` or `DetectOnly`.
    pub scanner_response: crate::security::findings::ScannerResponse,
    /// The relay-stats poll interval the run was started with (ST8, C5), from
    /// `--relay-stats-interval`. `Some(n)` makes the relay-stats view re-ask
    /// every `n` seconds and label its counters `polled`; `None` asks once.
    pub relay_stats_interval: Option<u64>,
    /// How a capture opened inside the session is classified: the same
    /// options the live capture thread uses.
    pub capture_options: crate::pipeline::PipelineOptions,
    /// Runtime BPF-filter reconfigure control (`Some` only for a single/fanout
    /// live capture): the shared handle the editor's `Enter` stamps a new
    /// filter on. `None` makes the editor validate-only.
    pub reconfigure_control: Option<std::sync::Arc<crate::capture::reconfigure::FilterControl>>,
    /// Channel the capture loops report filter-install outcomes on, drained by
    /// the event loop. Paired with `reconfigure_control`.
    pub reconfigure_outcomes:
        Option<crossbeam_channel::Receiver<crate::capture::reconfigure::FilterApplyOutcome>>,
    /// The single capture file the editor re-scans under a new filter (offline
    /// sessions only). `Some` for `-I one.pcap`; `None` for a live capture, a
    /// multi-file input, or no input.
    pub rescan_path: Option<std::path::PathBuf>,
    /// The capture files on screen, for a save that reads the calls' audio
    /// from them. Empty on a live capture.
    pub second_read: crate::capture::file::SharedSecondRead,
    /// The words that name the run's capture source, as given: each `-I`
    /// input, `--recursive`, or else `-d` and `-L`. The call list's `Y` puts
    /// them in the command line it copies. Empty when the run named none.
    pub capture_source: Vec<String>,
    /// True when the session reads capture files (`-I`) and runs no live
    /// capture. The default, false, is a live session.
    pub offline: bool,
    /// The operator's notes this session starts with: loaded from `--notes`
    /// when that file exists, empty otherwise.
    pub notes: crate::annotate::Notes,
    /// The `--notes` path, which the save dialog's Notes format writes to by
    /// default. `None` when the run named no notes file.
    pub notes_path: Option<std::path::PathBuf>,
    /// `-c` / `--calls-only`: open with only INVITE checked in the filter
    /// dialog and that filter applied, so the call list shows calls (#474).
    pub calls_only: bool,
    /// The run's typed filter, `--filter` or else `[filter] expression`, as
    /// typed: the session opens with it in the filter dialog's Expression
    /// field and applied (#841). `None` when the run has neither.
    pub filter_expression: Option<String>,
    /// `[display] mouse_capture = false`: open with mouse capture off (#484).
    pub mouse_capture_off: bool,
    /// `[display] view_filter_detail`: how status line 3 opens showing the F7
    /// dialog's filter.
    pub view_filter_detail: ViewFilterDetail,
    /// The `[display]` preferences over the mode's defaults. `None` keeps
    /// the defaults of the mode the keymap is in.
    pub display: Option<DisplayPrefs>,
    /// `[display] csv_columns`: which columns the CSV save writes.
    pub csv_columns: super::CsvColumns,
    /// The capture-mode label the status bar opens with (`Online (eth0)`,
    /// `Offline (call.pcap)`). `None` keeps the built-in `Online (any)`.
    pub capture_mode: Option<String>,
    /// The capture channel's meter, where a HEP listener hangs its sender
    /// roster for the HEP senders view. `None` on a session with no capture.
    pub capture_meter: Option<crate::capture::channel::CaptureMeter>,
    /// Where a save from the session writes (the F10 column layout), or the
    /// sentence explaining why it may not: [`crate::config::save_target`] over
    /// the file this run loaded.
    pub config_save: ConfigSave,
    /// A notice for the status line when the session opens, about how the
    /// config was loaded: [`crate::config::config_notice`].
    pub startup_notice: Option<String>,
    /// The notice for a config file whose `[[vcon.rule]]` this TUI run does
    /// not carry out, when it has one: shown when the session opens, and
    /// marked on status line 1 for the whole session.
    pub vcon_rules_unrun: Option<String>,
    /// The queue the capture's packet thread reports on (an `--autostop`
    /// stop), drained into the status line like the clipboard worker's
    /// results. `None` keeps the session's own queue.
    pub status_feed: Option<super::StatusFeed>,
}

/// Where a session's saves write, or why it may not save.
///
/// Its default refuses: a session built without being told which file the run
/// loaded must not guess one, because a guessed file can shadow the real one
/// on the next run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSave(pub Result<std::path::PathBuf, String>);

impl Default for ConfigSave {
    fn default() -> Self {
        Self(Err("not saved: no config file for this session".to_string()))
    }
}

impl TuiOptions {
    /// Build the session's [`App`] and hand it every option in this struct.
    ///
    /// The application lives here, as one function over the whole struct,
    /// because the alternative has already failed once in a way nothing
    /// could see: `App::bpf_filter` was read by `render_status_line2` from
    /// the day the status bar was written and no caller ever set it, so the
    /// "BPF Filter:" slot was blank in every session sipnab ever ran. The
    /// wiring it was missing sat in an inline block in `run_tui_with_pause`,
    /// which needs a terminal and so was never covered by a test. Moving it
    /// into a plain function makes "an option reached the `App`" an
    /// assertion a snapshot test can make.
    ///
    /// # Arguments
    ///
    /// * `dialog_store` — shared SIP dialog store, written by the processing
    ///   thread.
    /// * `stream_store` — shared RTP stream store, written by the processing
    ///   thread.
    ///
    /// # Returns
    ///
    /// The `App` the event loop runs, with theme, keymap, columns, From/To
    /// mode, protected inputs, BPF status text and name resolution applied.
    /// The pause flag and the column-config path stay with the caller: they
    /// are the run's wiring, not presentation resolved from config/CLI.
    pub fn into_app(
        self,
        dialog_store: Arc<RwLock<DialogStore>>,
        stream_store: Arc<RwLock<StreamStore>>,
    ) -> App {
        let mut app = App::new(dialog_store, stream_store, self.theme, self.keymap);
        if let Some(ref cols) = self.visible_columns {
            app.call_list.apply_visible_columns(cols);
        }
        app.set_from_to_mode(self.from_to_mode);
        app.declared_one_way_delay_ms = self.declared_one_way_delay_ms;
        app.quality_bands = self.quality_bands;
        app.alias_thresholds = self.alias_thresholds;
        app.filter_publisher = Some(crate::sip::named_filters::publish);
        app.set_protected_inputs(self.protected_inputs);
        app.set_bpf_filter(self.bpf_filter, self.bpf_filter_generated);
        app.set_resolver(self.name_setup.resolver);
        app.set_name_mode(self.name_setup.mode);
        app.set_names_save_path(self.name_setup.save_path);
        app.set_names_config_path(self.name_setup.config_path);
        // Every startup notice is shown; a later one must not hide an earlier.
        app.vcon_rules_unrun = self.vcon_rules_unrun.is_some();
        let notices: Vec<String> = self
            .startup_notice
            .into_iter()
            .chain(self.vcon_rules_unrun)
            .chain(
                self.name_setup
                    .persist_refused
                    .map(|why| format!("Name edits {why}")),
            )
            .collect();
        app.set_action_trail(self.action_trail);
        app.relay_query = self.relay_query;
        app.set_column_save_target(self.config_save.0);
        app.tfps_access = self.tfps_access;
        app.alert_engine = self.alert_engine;
        app.armed_detections = self.armed_detections;
        app.scanner_response = self.scanner_response;
        app.relay_stats_interval = self.relay_stats_interval;
        app.set_reconfigure(self.reconfigure_control, self.reconfigure_outcomes);
        app.rescan_path = self.rescan_path;
        app.second_read = self.second_read;
        app.capture_source = self.capture_source;
        app.set_live_capture(!self.offline);
        app.set_capture_options(self.capture_options);
        app.set_notes(self.notes, self.notes_path);
        app.capture_meter = self.capture_meter;
        if let Some(feed) = self.status_feed {
            app.async_messages = feed.0;
        }
        app.mouse_capture_enabled = !self.mouse_capture_off;
        app.view_filter_detail = self.view_filter_detail;
        if let Some(prefs) = self.display {
            app.apply_display_prefs(prefs);
        }
        app.csv_columns = self.csv_columns;
        // Last, once the action trail is attached, so the applied filter is
        // recorded the way one applied from the dialog is. The run's typed
        // filter goes in the Expression field first, so `-c` applies with it.
        if let Some(text) = self.filter_expression {
            app.filter_dialog.expression = text;
        }
        if self.calls_only {
            super::controllers::start_calls_only(&mut app);
        } else if !app.filter_dialog.expression.trim().is_empty() {
            super::controllers::apply_filter_dialog(&mut app);
        }
        // Planning refused a filter that does not parse, so this is only
        // reached if the dialog and the plan ever disagreed; it is said
        // rather than left in a dialog nobody opened.
        let refused = app.filter_dialog.error.take();
        if let Some(mode) = self.capture_mode {
            app.set_capture_mode(mode);
        }
        // After the filter: applying one clears the status line, which would
        // drop a notice set before it.
        let notices: Vec<String> = notices.into_iter().chain(refused).collect();
        if !notices.is_empty() {
            app.status_error = Some(notices.join(" | "));
        }
        app
    }
}

/// A single entry in the file-open browser's directory listing.
#[derive(Debug, Clone)]
pub(in crate::tui) struct FileEntry {
    /// File name (no path) — what the user sees in the list.
    pub(in crate::tui) name: String,
    /// Absolute path — what we pass to `begin_pcap_load` or `cd` into.
    pub(in crate::tui) path: PathBuf,
    /// Whether this entry is a directory.
    pub(in crate::tui) is_dir: bool,
}

/// Save file format for the F2 save dialog.
///
/// Cycle order (Tab): PCAP → PCAP-NG → TXT → JSON → NDJSON → CSV →
/// HTML → Markdown → WAV → SIPp → RTP → PCAP
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SaveFormat {
    /// Standard pcap format.
    #[default]
    Pcap,
    /// PCAP-NG format.
    PcapNg,
    /// PCAP-NG with the calls' RTP and RTCP, read from the capture file.
    PcapNgAudio,
    /// Plain text SIP messages (.txt/.sip).
    Txt,
    /// JSON — full call detail with parsed headers, timings, RTP stats.
    Json,
    /// NDJSON — newline-delimited JSON, streaming-friendly for large captures.
    Ndjson,
    /// CSV — summary rows per call/dialog for spreadsheets and BI tools.
    Csv,
    /// HTML ladder diagram (Mermaid + renderer, zero dependencies).
    Html,
    /// Markdown call summary — for tickets and incident documentation.
    Markdown,
    /// WAV audio extracted from RTP (G.711 mu-law/A-law).
    Wav,
    /// SIPp XML scenario for call replay/testing.
    SippXml,
    /// RTP/RTCP quality JSON — jitter, loss, MOS per stream.
    RtpJson,
    /// The operator's notes, as the JSON Lines file `--notes` resumes from.
    Notes,
}

impl SaveFormat {
    /// Cycle to the next format (Tab).
    pub fn next(self) -> Self {
        match self {
            Self::Pcap => Self::PcapNg,
            Self::PcapNg => Self::PcapNgAudio,
            Self::PcapNgAudio => Self::Txt,
            Self::Txt => Self::Json,
            Self::Json => Self::Ndjson,
            Self::Ndjson => Self::Csv,
            Self::Csv => Self::Html,
            Self::Html => Self::Markdown,
            Self::Markdown => Self::Wav,
            Self::Wav => Self::SippXml,
            Self::SippXml => Self::RtpJson,
            Self::RtpJson => Self::Notes,
            Self::Notes => Self::Pcap,
        }
    }

    /// Cycle to the previous format (Shift-Tab).
    pub fn prev(self) -> Self {
        match self {
            Self::Pcap => Self::Notes,
            Self::Notes => Self::RtpJson,
            Self::PcapNg => Self::Pcap,
            Self::PcapNgAudio => Self::PcapNg,
            Self::Txt => Self::PcapNgAudio,
            Self::Json => Self::Txt,
            Self::Ndjson => Self::Json,
            Self::Csv => Self::Ndjson,
            Self::Html => Self::Csv,
            Self::Markdown => Self::Html,
            Self::Wav => Self::Markdown,
            Self::SippXml => Self::Wav,
            Self::RtpJson => Self::SippXml,
        }
    }

    /// File extension for this format.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::PcapNg | Self::PcapNgAudio => "pcapng",
            Self::Txt => "txt",
            Self::Json => "json",
            Self::Ndjson => "ndjson",
            Self::Csv => "csv",
            Self::Html => "html",
            Self::Markdown => "md",
            Self::Wav => "wav",
            Self::SippXml => "xml",
            Self::RtpJson => "rtp.json",
            Self::Notes => "notes.jsonl",
        }
    }

    /// Display label for this format.
    pub fn label(self) -> &'static str {
        match self {
            Self::Pcap => "PCAP",
            Self::PcapNg => "PCAP-NG",
            Self::PcapNgAudio => "PCAP+RTP",
            Self::Txt => "TXT",
            Self::Json => "JSON",
            Self::Ndjson => "NDJSON",
            Self::Csv => "CSV",
            Self::Html => "HTML",
            Self::Markdown => "Markdown",
            Self::Wav => "WAV",
            Self::SippXml => "SIPp",
            Self::RtpJson => "RTP JSON",
            Self::Notes => "NOTES",
        }
    }

    /// Category grouping for the save dialog display.
    pub fn category(self) -> &'static str {
        match self {
            Self::Pcap | Self::PcapNg | Self::PcapNgAudio => "Packet capture",
            Self::Txt | Self::SippXml => "SIP-specific",
            Self::Json | Self::Ndjson | Self::Csv => "Structured/analytics",
            Self::Html | Self::Markdown => "Reporting",
            Self::Wav | Self::RtpJson => "RTP/media",
            Self::Notes => "Operator notes",
        }
    }

    /// Short description for the save dialog.
    pub fn description(self) -> &'static str {
        match self {
            Self::Pcap => "Universal baseline (Wireshark, tcpdump, Homer)",
            Self::PcapNg => "Modern format with metadata and annotations",
            Self::PcapNgAudio => "PCAP-NG with the audio, from the capture file",
            Self::Txt => "Plain text SIP messages",
            Self::Json => "Full call detail for ELK, ClickHouse, etc.",
            Self::Ndjson => "Streaming-friendly for large captures",
            Self::Csv => "Summary rows for spreadsheets and BI tools",
            Self::Html => "Ladder diagram page (Mermaid), no dependencies",
            Self::Markdown => "Call summary for tickets and incidents",
            Self::Wav => "Decoded G.711 audio per RTP stream",
            Self::SippXml => "Replayable SIPp scenario for QA testing",
            Self::RtpJson => "Jitter, packet loss, MOS per stream",
            Self::Notes => "Your notes, to resume with --notes (not analysis)",
        }
    }
}

// ── Filter dialog state ────────────────────────────────────────────

/// SIP methods displayed as checkboxes in the filter dialog.
/// Arranged in two columns.
pub(in crate::tui) const FILTER_METHODS: [&str; 10] = [
    "REGISTER",
    "OPTIONS",
    "INVITE",
    "PUBLISH",
    "SUBSCRIBE",
    "MESSAGE",
    "NOTIFY",
    "REFER",
    "INFO",
    "UPDATE",
];

/// Number of text input fields in the filter dialog.
pub(in crate::tui) const FILTER_TEXT_FIELD_COUNT: usize = 10;

/// Focus index of the Expression field: the last text field, right after
/// Named filter, so the two fields that take Filter DSL sit together.
pub(in crate::tui) const EXPRESSION_FIELD_IDX: usize = 9;

/// Total focusable items: 10 text fields + 10 method checkboxes + the
/// "All" master checkbox + 2 buttons.
pub(in crate::tui) const FILTER_ITEM_COUNT: usize =
    FILTER_TEXT_FIELD_COUNT + FILTER_METHODS.len() + 3;

/// Focus index of the "All" master checkbox (enable/disable every method
/// at once), right after the text fields and ABOVE the method grid — it
/// governs the methods, so it reads and tabs first.
pub(in crate::tui) const ALL_METHODS_IDX: usize = FILTER_TEXT_FIELD_COUNT;
/// Focus index of the FIRST per-method checkbox (REGISTER).
pub(in crate::tui) const METHOD_CHECKBOX_BASE: usize = ALL_METHODS_IDX + 1;
/// Index of the "Filter" button in focused_field.
pub(in crate::tui) const FILTER_BUTTON_IDX: usize = METHOD_CHECKBOX_BASE + FILTER_METHODS.len();
/// Index of the "Cancel" button in focused_field.
pub(in crate::tui) const CANCEL_BUTTON_IDX: usize = FILTER_BUTTON_IDX + 1;

/// Number of rows in the settings popup.
pub(in crate::tui) const SETTINGS_ITEM_COUNT: usize = 6;

/// Structured state for the settings popup dialog.
#[derive(Debug, Clone, Default)]
pub(in crate::tui) struct SettingsDialogState {
    /// Currently highlighted row (0-based).
    pub(in crate::tui) focused_item: usize,
}

/// One endpoint offered for naming in the "Name Address" popup.
#[derive(Debug, Clone, Default)]
pub(in crate::tui) struct NameTarget {
    /// The IP being named (display + resolution key).
    pub(in crate::tui) ip: String,
    /// Editable name text for this IP.
    pub(in crate::tui) name: String,
}

/// State for the "Name Address" popup (map IPs to host/FQDN names).
///
/// Holds every endpoint the current view exposes — a call's participants, or a
/// stream's two ends — so the user can `Tab`/`Shift-Tab` between them and edit
/// any one's name, not just the first. Each target keeps its own edited text;
/// `Enter` applies them all.
#[derive(Debug, Clone, Default)]
pub(in crate::tui) struct NameDialogState {
    /// Endpoints available to name, in display order.
    pub(in crate::tui) targets: Vec<NameTarget>,
    /// Index of the endpoint currently being edited.
    pub(in crate::tui) active: usize,
    /// Cursor position within the active target's name.
    pub(in crate::tui) cursor: usize,
    /// Validation error shown inline; while set, Enter keeps the popup
    /// open so the typed name can be corrected instead of being discarded.
    pub(in crate::tui) error: Option<String>,
}

/// State for the F2 save dialog popup.
///
/// Kept on [`App`] (not inside the popup variant) so the edited path and
/// chosen format survive closing and reopening the dialog.
#[derive(Debug, Clone, Default)]
pub(in crate::tui) struct SaveDialogState {
    /// File path input.
    pub(in crate::tui) path: String,
    /// Cursor position within the path string.
    pub(in crate::tui) cursor: usize,
    /// How many dialogs the chosen format saves.
    pub(in crate::tui) dialog_count: usize,
    /// How many dialogs the session holds.
    pub(in crate::tui) total_count: usize,
    /// How many of the saved dialogs are checked in the call list.
    pub(in crate::tui) selected_count: usize,
    /// How many messages the saved dialogs hold.
    pub(in crate::tui) message_count: usize,
    /// Selected save format (PCAP, PCAP-NG, TXT, ...).
    pub(in crate::tui) format: SaveFormat,
}

/// State for the file-open dialog (browser + manual path entry).
///
/// Kept on [`App`] so the last-browsed directory is the starting point the
/// next time the dialog opens.
#[derive(Debug, Clone)]
pub(in crate::tui) struct FileOpenState {
    /// Path being edited (used only in manual-path mode).
    pub(in crate::tui) path: String,
    /// Cursor position in the manual path.
    pub(in crate::tui) cursor: usize,
    /// Current directory being browsed.
    pub(in crate::tui) dir: PathBuf,
    /// Entries in the current directory (dirs first, then pcaps).
    pub(in crate::tui) entries: Vec<FileEntry>,
    /// Selected row in the entries list.
    pub(in crate::tui) selected: usize,
    /// Typed filter substring (narrows the entries list).
    pub(in crate::tui) filter: String,
    /// Manual-path edit mode (Tab toggles).
    pub(in crate::tui) manual_mode: bool,
    /// Error from the last directory read (e.g. permission denied after a
    /// privilege drop), shown in the browser instead of a blank list.
    /// `None` when the directory was read successfully.
    pub(in crate::tui) error: Option<String>,
}

impl Default for FileOpenState {
    /// Browser mode starting in the process's current directory (falling
    /// back to `/`), with empty path, filter and entries.
    fn default() -> Self {
        Self {
            path: String::new(),
            cursor: 0,
            dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
            entries: Vec::new(),
            selected: 0,
            filter: String::new(),
            manual_mode: false,
            error: None,
        }
    }
}

/// Per-view state for the call flow ladder: selection, scrolling, display
/// toggles and the render-time caches that map visible rows back to raw
/// message indices.
#[derive(Debug, Clone)]
pub(in crate::tui) struct CallFlowViewState {
    /// Scroll offset for the ladder.
    pub(in crate::tui) scroll: usize,
    /// Index of the currently selected message in the ladder.
    pub(in crate::tui) selected: usize,
    /// Scroll offset for the detail (right) panel in split view.
    pub(in crate::tui) detail_scroll: u16,
    /// Line-wrap mode for the detail panel: `true` wraps long header lines
    /// at the pane width, `false` truncates them and lets ←/→ scroll
    /// horizontally (an h-scrollbar appears when lines overflow). Toggled
    /// with `w`; toggling resets [`Self::detail_hscroll`].
    pub(in crate::tui) detail_wrap: bool,
    /// Horizontal scroll offset (display columns) for the detail panel,
    /// only active while [`Self::detail_wrap`] is off.
    pub(in crate::tui) detail_hscroll: u16,
    /// In the split view, whether keyboard focus is on the detail (right)
    /// pane. `false` = ladder (left). Toggled with Tab. Only meaningful while
    /// [`Self::raw_preview`] is on; navigation keys act on the focused pane.
    pub(in crate::tui) detail_focused: bool,
    /// Whether the raw preview split is active.
    /// Default is `true`: split view on by default.
    pub(in crate::tui) raw_preview: bool,
    /// Split percentage for the raw preview (right) pane (10..=80, default 40).
    pub(in crate::tui) raw_preview_pct: u16,
    /// Whether the operator has moved the split themselves.
    ///
    /// Until they do, a multi-participant ladder may widen past
    /// [`Self::raw_preview_pct`] so its arrow labels fit — a good default,
    /// because an unread ladder with truncated labels is harder to use than a
    /// narrow detail pane. Once they press the resize key, the percentage is
    /// honored verbatim and labels truncate instead.
    ///
    /// Without this flag the widening had no off switch, so ←/→ moved the
    /// percentage while the rendered boundary stayed put: the key registered,
    /// the status line updated, and nothing moved (#184).
    pub(in crate::tui) raw_preview_pct_user_set: bool,
    /// sngrep mode: the raw pane width set with `9` / `0`; `None` = the
    /// width the ladder leaves (`T` goes back to it).
    pub(in crate::tui) sngrep_raw_fixed: Option<u16>,
    /// sngrep mode: `(raw pane text width, screen width)` as last drawn,
    /// what `9` / `0` step from.
    pub(in crate::tui) sngrep_raw_drawn: (u16, u16),
    /// sngrep mode `D`: only the messages that carry SDP (per call).
    pub(in crate::tui) sdp_only: bool,
    /// sngrep mode `M`: only the media arrows.
    pub(in crate::tui) only_media: bool,
    /// sngrep mode `s`: `false` = compressed, one column per name; `true` =
    /// a column per address:port.
    pub(in crate::tui) split: bool,
    /// Whether extended (multi-leg) flow is active.
    pub(in crate::tui) extended: bool,
    /// Call-IDs of the checkbox-selected dialogs this flow merges, in
    /// display order (Enter on a multi-selection). Empty = classic
    /// single-dialog flow of the view's anchor Call-ID.
    pub(in crate::tui) merged_calls: Vec<String>,
    /// When set, the ladder is filtered to a single transaction — the CSeq
    /// grouping key (number + method) anchored when the filter was toggled
    /// on. `None` shows the whole dialog. See [`call_flow::transaction_key`].
    pub(in crate::tui) transaction_filter: Option<(u32, String)>,
    /// Whether RTP stream info is displayed in the flow.
    pub(in crate::tui) show_rtp: bool,
    /// First selected message for diff comparison (Space key): the dialog
    /// it lives in and its index there (merged flows interleave dialogs).
    pub(in crate::tui) diff_selected: Option<(String, usize)>,
    /// Marked message index for delta measurement (set with 'm').
    pub(in crate::tui) mark_index: Option<usize>,
    /// Set of message indices where folds are expanded ('e' toggles).
    pub(in crate::tui) fold_expanded: HashSet<usize>,
    /// `[display] fold`: whether retransmissions and auth retries fold at
    /// all. Off draws each as its own arrow.
    pub(in crate::tui) fold: bool,
    /// Cached rendered message count (after folding).
    pub(in crate::tui) cached_msg_count: usize,
    /// Indices of FormattedMessages that carry an RTP bar (Enter drill-down).
    pub(in crate::tui) cached_rtp_bar_indices: std::collections::HashSet<usize>,
    /// Per visible ladder row, the raw message index it renders (`None` for
    /// RTP bars). Updated on every render; maps [`Self::selected`] (a
    /// visible-row position) back to the underlying message for the detail
    /// pane, Enter, diff selection and fold expansion.
    pub(in crate::tui) cached_raw_indices: Vec<Option<usize>>,
    /// Cross-tick ladder layout cache (WS4.3c), refreshed by
    /// `App::sync_caches`; the render pass only re-styles it.
    pub(in crate::tui) ladder: LadderCache,
}

impl Default for CallFlowViewState {
    /// Top of the ladder, split raw-preview on at 40%, wrap on, all
    /// toggles/marks/caches cleared.
    fn default() -> Self {
        Self {
            scroll: 0,
            selected: 0,
            detail_scroll: 0,
            detail_wrap: true,
            detail_hscroll: 0,
            detail_focused: false,
            raw_preview: true,
            raw_preview_pct: 40,
            raw_preview_pct_user_set: false,
            sngrep_raw_fixed: None,
            sngrep_raw_drawn: (0, 0),
            sdp_only: false,
            only_media: false,
            split: false,
            extended: false,
            fold: true,
            merged_calls: Vec::new(),
            transaction_filter: None,
            show_rtp: false,
            diff_selected: None,
            mark_index: None,
            fold_expanded: HashSet::new(),
            cached_msg_count: 0,
            cached_rtp_bar_indices: std::collections::HashSet::new(),
            cached_raw_indices: Vec::new(),
            ladder: LadderCache::default(),
        }
    }
}

/// Which dialog-store state a cached ladder layout was derived from.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::tui) enum LadderSource {
    /// Single-dialog view: the dialog's `(messages.len, updated_at)`
    /// fingerprint — traffic on unrelated dialogs keeps the cache warm.
    Dialog(usize, chrono::DateTime<chrono::Utc>),
    /// Extended (multi-leg) view: the whole-store generation, since
    /// correlated legs can appear anywhere. `find_correlated` and the
    /// merge+sort of leg messages therefore run only on a layout miss.
    ExtendedStore(u64),
}

/// Key identifying one exact ladder-layout derivation: if every field
/// matches, the cached participants/rows are still valid and only the
/// style stage needs to run. Style-only inputs (theme, color mode,
/// selection) are deliberately absent.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::tui) struct LadderKey {
    /// Anchor dialog's Call-ID (the view's subject).
    pub(in crate::tui) call_id: String,
    /// Store-state fingerprint the layout was derived from.
    pub(in crate::tui) source: LadderSource,
    /// Active single-transaction filter, if any.
    pub(in crate::tui) transaction_filter: Option<(u32, String)>,
    /// SDP display mode (changes row content/heights).
    pub(in crate::tui) sdp_mode: SdpDisplayMode,
    /// Timestamp display mode (Scaled inserts spacer rows).
    pub(in crate::tui) ts_mode: TimestampMode,
    /// Whether RTP rows (streams, or the SDP-derived bar) are laid out.
    pub(in crate::tui) show_rtp: bool,
    /// Name-resolution mode (changes participant labels).
    pub(in crate::tui) name_mode: crate::names::NameMode,
    /// [`crate::names::NameResolver::generation`] — participant labels.
    pub(in crate::tui) resolver_generation: u64,
    /// [`LadderCache::media_rev`] when the call's RTP streams feed the
    /// layout (RTP display on); `None` when it is off, so stream churn
    /// cannot force a relayout.
    pub(in crate::tui) media_rev: Option<u64>,
    /// Message indices whose retransmit folds are expanded.
    pub(in crate::tui) fold_expanded: HashSet<usize>,
    /// Checked dialogs a multi-selection flow merges (display order);
    /// empty for the classic single-dialog ladder.
    pub(in crate::tui) merged_calls: Vec<String>,
    /// sngrep mode `(D, M, s)`: SDP-only, media-only, compressed columns.
    pub(in crate::tui) sngrep_view: (bool, bool, bool),
}

/// The dialogs whose RTP streams the call flow draws: what the view shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::tui) struct MediaScope {
    /// The view's anchor Call-ID.
    pub(in crate::tui) call_id: String,
    /// Whether the extended (multi-leg) view is on.
    pub(in crate::tui) extended: bool,
    /// The dialogs a multi-selection flow merges (empty otherwise).
    pub(in crate::tui) merged_calls: Vec<String>,
}

/// Cross-tick cache of the laid-out ladder (the theme-free, expensive half
/// of a prepared call flow): derived at most once per tick by
/// `App::sync_caches` and reused across ticks while [`LadderKey`] matches;
/// the render pass re-runs only the cheap style stage over it.
#[derive(Debug, Clone, Default)]
pub(in crate::tui) struct LadderCache {
    /// Key the cached layout was derived under; `None` until first derivation.
    pub(in crate::tui) key: Option<LadderKey>,
    /// Laid-out participant columns (endpoints), in display order.
    pub(in crate::tui) participants: Vec<call_flow::Participant>,
    /// Laid-out ladder rows (messages, SDP detail, RTP bars, spacers).
    pub(in crate::tui) rows: Vec<call_flow::LayoutRow>,
    /// The RTP streams of the dialogs the view shows, as of the last
    /// stream-store scan: one ladder row each while the RTP display is on.
    pub(in crate::tui) rtp_streams: Vec<call_flow::RtpFlowStream>,
    /// Which dialogs `rtp_streams` was scanned for; `None` until the first
    /// scan, and while the RTP display is off.
    pub(in crate::tui) streams_scope: Option<MediaScope>,
    /// Bumped whenever a scan changes `rtp_streams` (a new stream, a new
    /// link, a packet count that moved); the ladder key carries it.
    pub(in crate::tui) media_rev: u64,
    /// Floors stream-store rescans for the same scope, so packet counts
    /// refresh about three times a second rather than on every tick.
    pub(in crate::tui) media_churn: ChurnFloor,
    /// Per position in the laid-out message slice: which dialog the
    /// message belongs to and its index within THAT dialog's messages.
    /// Filled for merged/extended ladders (their slice interleaves several
    /// dialogs); empty for single-dialog ladders, where the position IS
    /// the index into the anchor dialog.
    pub(in crate::tui) index_map: Vec<(String, usize)>,
    /// Floors churn-driven relayouts: store/stream generation advances
    /// are adopted at most once per floor while every other key change
    /// (user input, dialog's own messages) still relays out immediately.
    pub(in crate::tui) churn: ChurnFloor,
}

impl NameDialogState {
    /// IP string of the active target (empty if none).
    pub(in crate::tui) fn active_ip(&self) -> &str {
        self.targets.get(self.active).map_or("", |t| t.ip.as_str())
    }

    /// Editable name of the active target (empty if none).
    pub(in crate::tui) fn active_name(&self) -> &str {
        self.targets
            .get(self.active)
            .map_or("", |t| t.name.as_str())
    }

    /// Mutable handle to the active target's name, if any.
    pub(in crate::tui) fn active_name_mut(&mut self) -> Option<&mut String> {
        let a = self.active;
        self.targets.get_mut(a).map(|t| &mut t.name)
    }

    /// Move the active target to the next endpoint (wraps), placing the cursor
    /// at the end of its current name.
    pub(in crate::tui) fn focus_next(&mut self) {
        if !self.targets.is_empty() {
            self.active = (self.active + 1) % self.targets.len();
            self.cursor = self.active_name().len();
        }
    }

    /// Move the active target to the previous endpoint (wraps).
    pub(in crate::tui) fn focus_prev(&mut self) {
        if !self.targets.is_empty() {
            self.active = (self.active + self.targets.len() - 1) % self.targets.len();
            self.cursor = self.active_name().len();
        }
    }
}

/// A half-open `[after, before)` time window: an inclusive lower bound and an
/// exclusive upper bound, each open (`None`) when unset. The filter dialog
/// parses its `After`/`Before` fields into one of these.
pub(in crate::tui) type TimeWindow = (
    Option<chrono::DateTime<chrono::Utc>>,
    Option<chrono::DateTime<chrono::Utc>>,
);

/// The DSL term the filter dialog's Header field compiles to, or `None` when
/// the field is blank.
///
/// `Name: text` becomes `header."Name" =~ '<text, regex-escaped>'`, so the text
/// is a literal substring exactly as in every other text field of the dialog.
/// A bare `Name` — or `Name:` with nothing after it — becomes
/// `header."Name" =~ ''`, which selects the calls carrying the header at all.
/// The name is split at the FIRST colon, which no header name can contain.
///
/// The name is quoted rather than validated here: the DSL checks it against the
/// same RFC 3261 token rule the SIP parser uses, and a name that fails comes
/// back as a parse error the dialog shows inline, instead of a second copy of
/// the rule deciding differently.
fn header_filter_term(field: &str) -> Option<String> {
    let field = field.trim();
    if field.is_empty() {
        return None;
    }
    let (name, text) = match field.split_once(':') {
        Some((name, text)) => (name.trim(), text.trim()),
        None => (field, ""),
    };
    Some(format!(
        "header.\"{}\" =~ '{}'",
        name.replace('"', "\\\""),
        escape_filter_text(text)
    ))
}

/// Regex-escape user text for embedding in a DSL string literal, so the text
/// the operator typed matches as a LITERAL substring.
///
/// A literal quote is smuggled through as the regex byte escape `\x27` /
/// `\x22` rather than a DSL escape, so the delimiter can never end the literal
/// early whichever quote the expression uses.
fn escape_filter_text(s: &str) -> String {
    regex::escape(s)
        .replace('\'', "\\x27")
        .replace('"', "\\x22")
}

/// Structured state for the filter dialog.
#[derive(Debug, Clone)]
pub struct FilterDialogState {
    /// SIP From header filter text.
    pub(in crate::tui) sip_from: String,
    /// SIP To header filter text.
    pub(in crate::tui) sip_to: String,
    /// Source IP/port filter text.
    pub(in crate::tui) source: String,
    /// Destination IP/port filter text.
    pub(in crate::tui) destination: String,
    /// Payload content filter text.
    pub(in crate::tui) payload: String,
    /// Named-header filter text: `Name: text` selects the calls carrying a
    /// header of that name whose value contains the text, and a bare `Name`
    /// selects the calls carrying the header at all. Compiles to the DSL's
    /// `header.<name>` family, so any header works — registered, vendor or
    /// user-defined, `X-` or not.
    pub(in crate::tui) header: String,
    /// Lower time bound, RFC 3339; empty means unbounded below. INCLUSIVE.
    pub(in crate::tui) time_after: String,
    /// Upper time bound, RFC 3339; empty means unbounded above. EXCLUSIVE, so
    /// the pair is the half-open `[after, before)` window the REST
    /// `/v1/dialogs` route and the MCP `search_by_time` tool apply.
    pub(in crate::tui) time_before: String,
    /// Names of `[filters]` entries, space-separated, each with or without a
    /// leading `@`. Each becomes `@name` and they AND together.
    pub(in crate::tui) named: String,
    /// A Filter DSL expression typed as it is: any text `--filter` accepts.
    /// It is resolved and parsed by the rule `--filter` uses, not escaped, and
    /// it ANDs with every other field. Empty means no expression.
    pub(in crate::tui) expression: String,
    /// The names the run's `[filters]` defines, filled when the dialog opens
    /// and shown beside the Named field.
    pub(in crate::tui) known_names: Vec<String>,
    /// Method checkbox states, indexed by position in FILTER_METHODS.
    pub(in crate::tui) methods: [bool; 10],
    /// Currently focused UI element index. The boundaries derive from
    /// `FILTER_TEXT_FIELD_COUNT`: 0..N-1 = text fields, then the "All" master
    /// checkbox, the method checkboxes, and the Filter/Cancel buttons.
    pub(in crate::tui) focused_field: usize,
    /// Cursor position within the currently focused text field.
    pub(in crate::tui) cursor_pos: usize,
    /// Parse error shown inline; while set, Enter keeps the dialog open so
    /// the typed values can be corrected instead of being discarded.
    pub(in crate::tui) error: Option<String>,
    /// Whether `F1` has put the Filter DSL's field help in the lower part of
    /// the dialog. Off each time the dialog opens.
    pub(in crate::tui) show_help: bool,
    /// The name typed into the `F2` "Save as" prompt; `Some` while the
    /// prompt is open, when the dialog's other keys wait for it.
    pub(in crate::tui) save_name: Option<String>,
    /// The line a successful save leaves in the dialog: the name and the
    /// file it went to. Cleared when the dialog opens.
    pub(in crate::tui) notice: Option<String>,
    /// Set when the last `F2` save kept the name for this session only,
    /// because no config file could be written: shown in the lower part of
    /// the dialog until Esc, F2 or the dialog opening again.
    pub(in crate::tui) session_note: Option<SessionNote>,
}

/// A named filter kept for this session only: why it is not in a file, and
/// the `[filters]` entry line to add to one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::tui) struct SessionNote {
    /// The lines shown: what happened, why (path and cause), what to do.
    pub(in crate::tui) lines: Vec<String>,
    /// `name = "definition"`, quoted as a config file holds it; `F3`
    /// copies it.
    pub(in crate::tui) entry: String,
}

impl Default for FilterDialogState {
    /// Empty text fields, every method checked (show all), focus on the
    /// first field, no error.
    fn default() -> Self {
        Self {
            sip_from: String::new(),
            sip_to: String::new(),
            source: String::new(),
            destination: String::new(),
            payload: String::new(),
            header: String::new(),
            time_after: String::new(),
            time_before: String::new(),
            named: String::new(),
            expression: String::new(),
            known_names: Vec::new(),
            // All SIP methods checked by default == show every message. The
            // method filter only narrows once the user unchecks something.
            methods: [true; 10],
            focused_field: 0,
            cursor_pos: 0,
            error: None,
            show_help: false,
            save_name: None,
            notice: None,
            session_note: None,
        }
    }
}

impl FilterDialogState {
    /// Whether at least one SIP method checkbox is checked. When none are
    /// checked the call list shows nothing (see `apply_filter_dialog`).
    pub(in crate::tui) fn any_method_checked(&self) -> bool {
        self.methods.iter().any(|&v| v)
    }

    /// Whether every SIP method checkbox is checked — the "All" master
    /// checkbox renders checked exactly then.
    pub(in crate::tui) fn all_methods_checked(&self) -> bool {
        self.methods.iter().all(|&v| v)
    }

    /// The "All" master checkbox: from a fully-checked state it disables
    /// every method; from any other state it enables every method first.
    pub(in crate::tui) fn toggle_all_methods(&mut self) {
        let target = !self.all_methods_checked();
        self.methods = [target; 10];
    }

    /// Get a reference to the text field at the given index (0..FILTER_TEXT_FIELD_COUNT).
    pub(in crate::tui) fn text_field(&self, idx: usize) -> &str {
        match idx {
            0 => &self.sip_from,
            1 => &self.sip_to,
            2 => &self.source,
            3 => &self.destination,
            4 => &self.payload,
            5 => &self.header,
            6 => &self.time_after,
            7 => &self.time_before,
            8 => &self.named,
            EXPRESSION_FIELD_IDX => &self.expression,
            _ => "",
        }
    }

    /// Get a mutable reference to the text field at the given index (0..FILTER_TEXT_FIELD_COUNT).
    pub(in crate::tui) fn text_field_mut(&mut self, idx: usize) -> Option<&mut String> {
        match idx {
            0 => Some(&mut self.sip_from),
            1 => Some(&mut self.sip_to),
            2 => Some(&mut self.source),
            3 => Some(&mut self.destination),
            4 => Some(&mut self.payload),
            5 => Some(&mut self.header),
            6 => Some(&mut self.time_after),
            7 => Some(&mut self.time_before),
            8 => Some(&mut self.named),
            EXPRESSION_FIELD_IDX => Some(&mut self.expression),
            _ => None,
        }
    }

    /// Whether the currently focused element is a text field.
    pub(in crate::tui) fn is_text_field_focused(&self) -> bool {
        self.focused_field < FILTER_TEXT_FIELD_COUNT
    }

    /// Whether the currently focused element is a checkbox.
    pub(in crate::tui) fn is_checkbox_focused(&self) -> bool {
        self.focused_field >= FILTER_TEXT_FIELD_COUNT && self.focused_field < FILTER_BUTTON_IDX
    }

    /// Get the METHOD checkbox index (0-9) for the currently focused
    /// element; the "All" master checkbox is not a method slot.
    pub(in crate::tui) fn checkbox_index(&self) -> Option<usize> {
        if self.is_checkbox_focused() && self.focused_field != ALL_METHODS_IDX {
            Some(self.focused_field - METHOD_CHECKBOX_BASE)
        } else {
            None
        }
    }

    /// Move focus to the next element.
    pub(in crate::tui) fn focus_next(&mut self) {
        if self.focused_field + 1 < FILTER_ITEM_COUNT {
            self.focused_field += 1;
        } else {
            self.focused_field = 0;
        }
        self.sync_cursor();
    }

    /// Move focus to the previous element.
    pub(in crate::tui) fn focus_prev(&mut self) {
        if self.focused_field > 0 {
            self.focused_field -= 1;
        } else {
            self.focused_field = FILTER_ITEM_COUNT - 1;
        }
        self.sync_cursor();
    }

    /// Sync cursor position to end of the newly focused text field.
    pub(in crate::tui) fn sync_cursor(&mut self) {
        if self.is_text_field_focused() {
            let len = self.text_field(self.focused_field).len();
            self.cursor_pos = len;
        }
    }

    /// Move checkbox focus down one row.
    ///
    /// The checkboxes are a 2-column grid (left = even indices, right = odd).
    /// Down walks a column to its bottom, then continues into the top of the
    /// next column, then to the buttons — so vertical navigation alone reaches
    /// every checkbox (the right column was previously unreachable this way).
    pub(in crate::tui) fn checkbox_down(&mut self) {
        if self.focused_field == ALL_METHODS_IDX {
            // "All" row (above the grid) -> first method (REGISTER).
            self.focused_field = METHOD_CHECKBOX_BASE;
            return;
        }
        if let Some(idx) = self.checkbox_index() {
            let next = idx + 2;
            if next < FILTER_METHODS.len() {
                // Same column, one row down.
                self.focused_field = METHOD_CHECKBOX_BASE + next;
            } else if idx % 2 == 0 {
                // Bottom of the LEFT column -> top of the RIGHT column.
                self.focused_field = METHOD_CHECKBOX_BASE + 1;
            } else {
                // Bottom of the RIGHT column -> the buttons row.
                self.focused_field = FILTER_BUTTON_IDX;
            }
        }
    }

    /// Move checkbox focus up one row (reverse of [`Self::checkbox_down`]).
    pub(in crate::tui) fn checkbox_up(&mut self) {
        if self.focused_field == ALL_METHODS_IDX {
            // "All" row (above the grid) -> last text field.
            self.focused_field = FILTER_TEXT_FIELD_COUNT - 1;
            self.sync_cursor();
            return;
        }
        if let Some(idx) = self.checkbox_index() {
            if idx >= 2 {
                // Same column, one row up.
                self.focused_field = METHOD_CHECKBOX_BASE + (idx - 2);
            } else if idx == 1 {
                // Top of the RIGHT column -> bottom of the LEFT column.
                self.focused_field = METHOD_CHECKBOX_BASE + (FILTER_METHODS.len() - 2);
            } else {
                // Top of the LEFT column (REGISTER) -> the "All" row.
                self.focused_field = ALL_METHODS_IDX;
            }
        }
    }

    /// Move checkbox focus right one column (same row).
    pub(in crate::tui) fn checkbox_right(&mut self) {
        if let Some(idx) = self.checkbox_index()
            && idx % 2 == 0
            && idx + 1 < FILTER_METHODS.len()
        {
            self.focused_field = METHOD_CHECKBOX_BASE + idx + 1;
        }
    }

    /// Move checkbox focus left one column (same row).
    pub(in crate::tui) fn checkbox_left(&mut self) {
        if let Some(idx) = self.checkbox_index()
            && idx % 2 == 1
        {
            self.focused_field = METHOD_CHECKBOX_BASE + idx - 1;
        }
    }

    /// Toggle the currently focused checkbox ("All" toggles every method).
    pub(in crate::tui) fn toggle_checkbox(&mut self) {
        if self.focused_field == ALL_METHODS_IDX {
            self.toggle_all_methods();
        } else if let Some(idx) = self.checkbox_index() {
            self.methods[idx] = !self.methods[idx];
        }
    }

    /// Build a DSL filter expression from the current dialog state.
    /// Returns `None` if all fields are empty and no methods are checked.
    ///
    /// Field text is matched as a LITERAL substring: it is regex-escaped
    /// before being embedded, so `a+b` means the user a+b and an unbalanced
    /// `(` can never produce a parse error.
    pub(in crate::tui) fn build_filter_expression(&self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();

        if !self.sip_from.is_empty() {
            parts.push(format!(
                "from.user =~ '{}'",
                escape_filter_text(&self.sip_from)
            ));
        }
        if !self.sip_to.is_empty() {
            parts.push(format!("to.user =~ '{}'", escape_filter_text(&self.sip_to)));
        }
        if !self.source.is_empty() {
            parts.push(format!("src.ip =~ '{}'", escape_filter_text(&self.source)));
        }
        if !self.destination.is_empty() {
            parts.push(format!(
                "dst.ip =~ '{}'",
                escape_filter_text(&self.destination)
            ));
        }
        if !self.payload.is_empty() {
            parts.push(format!(
                "payload =~ '{}'",
                escape_filter_text(&self.payload)
            ));
        }
        if let Some(term) = header_filter_term(&self.header) {
            parts.push(term);
        }
        parts.extend(
            self.named
                .split_whitespace()
                .map(|word| format!("@{}", word.trim_start_matches('@'))),
        );

        // Method filter: if some (but not all or none) methods are checked
        let checked: Vec<&str> = self
            .methods
            .iter()
            .enumerate()
            .filter(|(_, v)| **v)
            .map(|(i, _)| FILTER_METHODS[i])
            .collect();
        let total = self.methods.len();
        if !checked.is_empty() && checked.len() < total {
            let method_filter = checked
                .iter()
                .map(|m| format!("method == '{m}'"))
                .collect::<Vec<_>>()
                .join(" OR ");
            parts.push(format!("({})", method_filter));
        }

        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" AND "))
        }
    }

    /// The selections in a few words, for status line 3's summary mode.
    ///
    /// One token per field that is set, in the dialog's order. Typed text is
    /// kept as typed, so `From~alice` names the From field and the text
    /// matched. A `[filters]` name is kept as `@name`. The method checkboxes
    /// become a count, or the method's name when one is checked. A time bound
    /// is kept as typed after `after` or `before`.
    ///
    /// # Returns
    /// `None` when nothing narrows the list: every field empty and every
    /// method checked.
    pub(in crate::tui) fn summary(&self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        let checked = self.methods.iter().filter(|&&on| on).count();
        if checked == 0 {
            parts.push("no methods".to_string());
        } else if checked == 1 {
            let i = self.methods.iter().position(|&on| on).unwrap_or_default();
            parts.push(FILTER_METHODS[i].to_string());
        } else if checked < self.methods.len() {
            parts.push(format!("{checked} methods"));
        }
        for (label, text) in [
            ("From", &self.sip_from),
            ("To", &self.sip_to),
            ("Src", &self.source),
            ("Dst", &self.destination),
            ("Payload", &self.payload),
        ] {
            if !text.is_empty() {
                parts.push(format!("{label}~{text}"));
            }
        }
        let header = self.header.trim();
        if !header.is_empty() {
            parts.push(format!("Header~{header}"));
        }
        parts.extend(
            self.named
                .split_whitespace()
                .map(|word| format!("@{}", word.trim_start_matches('@'))),
        );
        let expression = self.expression.trim();
        if !expression.is_empty() {
            parts.push(format!("expr {expression}"));
        }
        for (label, text) in [("after", &self.time_after), ("before", &self.time_before)] {
            if !text.is_empty() {
                parts.push(format!("{label} {text}"));
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }

    /// Clear all fields and checkboxes back to defaults.
    pub(in crate::tui) fn clear(&mut self) {
        self.sip_from.clear();
        self.sip_to.clear();
        self.source.clear();
        self.destination.clear();
        self.payload.clear();
        self.header.clear();
        self.time_after.clear();
        self.time_before.clear();
        self.named.clear();
        self.expression.clear();
        // Re-check every method so "clear filter" means show all, matching the
        // dialog's default state.
        self.methods = [true; 10];
        self.focused_field = 0;
        self.cursor_pos = 0;
    }

    /// Return the currently focused field index (for testing).
    pub fn focused_field(&self) -> usize {
        self.focused_field
    }

    /// Whether all fields are empty and every method is checked — that is,
    /// no active filter.
    ///
    /// No production caller gates on it: the apply path calls
    /// [`Self::build_filter_expression`], which already returns `None` for an
    /// all-empty dialog. It is kept because three unit tests in `tui/mod.rs`
    /// assert on it — `filter_dialog_default_all_methods_checked` and the two
    /// `clear()` tests use it as the single predicate for "back to no active
    /// filter", which is a stronger assertion than re-listing every field.
    /// Deleting it deletes that.
    ///
    /// The `cfg_attr` states what is actually true — dead in a non-test build,
    /// live under `cargo test` — rather than a blanket `allow`, which would
    /// also hide it if those tests ever went away.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::tui) fn is_empty(&self) -> bool {
        self.sip_from.is_empty()
            && self.sip_to.is_empty()
            && self.source.is_empty()
            && self.destination.is_empty()
            && self.payload.is_empty()
            && self.header.is_empty()
            && self.time_after.is_empty()
            && self.time_before.is_empty()
            && self.named.is_empty()
            && self.expression.is_empty()
            // All methods checked == no method narrowing == an "empty" filter.
            && self.methods.iter().all(|&v| v)
    }

    /// Parse the two time bounds into a half-open `[after, before)` window.
    ///
    /// An empty field is an open bound (`None`). A non-empty field must be RFC
    /// 3339 — the form the REST `after`/`before` query params take — and a value
    /// that does not parse comes back as an error naming the field, so the
    /// dialog shows it inline and keeps the typed text rather than discarding a
    /// near-miss timestamp. The upper bound is exclusive; the window itself is
    /// applied through `crate::cursor::in_time_window`, the one shared rule.
    pub(in crate::tui) fn parse_time_window(&self) -> Result<TimeWindow, String> {
        fn parse(
            field: &str,
            label: &str,
        ) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
            let s = field.trim();
            if s.is_empty() {
                return Ok(None);
            }
            // The one parser every surface reads a time bound with.
            crate::cursor::parse_instant(s)
                .map(Some)
                .map_err(|e| format!("{label} time: {e}"))
        }
        Ok((
            parse(&self.time_after, "After")?,
            parse(&self.time_before, "Before")?,
        ))
    }
}

// ── View enum ───────────────────────────────────────────────────────

/// Which relay-statistics answer the `RelayStats` view is showing (ST8).
///
/// `?` and `K` move between these within one view rather than opening new ones,
/// so the mode is part of the view's identity and a state test can assert it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayStatsMode {
    /// The relay's own counters -- global (C1) when the view has no call, or
    /// scoped to one call (C2) when it does.
    Counters,
    /// The names the relay knows (C3), reached with `?`. Always the relay's full
    /// name set, independent of any call the view is scoped to.
    Names,
    /// The relay's per-call count beside this capture's (C4), reached with `K`.
    /// Only meaningful when the view is scoped to a call.
    Compare,
    /// What the relay holds and whether media reaches it (SG2), reached with
    /// `H`: a row per held call with each direction's verdict. Refreshes
    /// `list` and the call under the cursor while open; `a` queries every
    /// held call once.
    Sessions,
    /// One held call's directions and sockets, reached with Enter from
    /// [`Self::Sessions`]. The view's `call_id` names the call.
    SessionCall,
    /// That call's relay sockets beside what this capture saw on each,
    /// reached with `K` from [`Self::SessionCall`].
    SessionCompare,
}

impl RelayStatsMode {
    /// Whether this mode is answered by the sessions snapshot rather than by
    /// a one-shot ask.
    #[must_use]
    pub const fn is_sessions(self) -> bool {
        matches!(
            self,
            Self::Sessions | Self::SessionCall | Self::SessionCompare
        )
    }
}

/// Which view is currently displayed in the TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// Main call/dialog list table.
    CallList,
    /// RTP stream list table.
    StreamList,
    /// Ladder diagram for a specific dialog (by Call-ID).
    CallFlow(String),
    /// Chronological call-timeline view for a specific dialog (by Call-ID).
    CallTimeline(String),
    /// Raw SIP message viewer (message index within a dialog).
    RawMessage {
        /// Call-ID of the dialog containing this message.
        call_id: String,
        /// Index into the dialog's message list.
        message_index: usize,
    },
    /// Side-by-side diff of two SIP messages.
    MessageDiff {
        /// Call-ID of the dialog.
        call_id: String,
        /// Index of the first message.
        msg1_idx: usize,
        /// Index of the second message.
        msg2_idx: usize,
    },
    /// Combined raw detail of several messages (one transaction or the whole
    /// dialog) stacked into a single scrollable view.
    CombinedDetail {
        /// Call-ID of the dialog.
        call_id: String,
        /// Original message indices to show, in order.
        indices: Vec<usize>,
        /// Scope label for the title (e.g. "transaction" or "dialog").
        scope: &'static str,
    },
    /// Keybinding help overlay.
    Help,
    /// Statistics summary view.
    Statistics,
    /// Busiest-participant ranking (by source IP): the volume-and-abuse triage
    /// view, the same ranking the MCP `top_talkers` tool and `GET /v1/talkers`
    /// answer. Opened with `g` from the call list.
    Talkers,
    /// Carrier metrics per group (ASR/NER/ACD by destination IP): the
    /// route-quality table `GET /v1/dialogs/rates` answers, computed through the
    /// shared `crate::sip::group_metrics` accumulator. Opened with `m`.
    CarrierMetrics,
    /// Two calls compared field by field: the same `state`, `final_status_code`,
    /// `msg_count` and `methods` differences `GET /v1/dialogs/compare` and the
    /// MCP `compare_dialogs` tool name, over the shared `compare_dialogs` rule.
    /// Opened with `c` from the call list when exactly two calls are checked.
    CompareDialogs {
        /// Call-ID of the first call to compare.
        a: String,
        /// Call-ID of the second call to compare.
        b: String,
    },
    /// Everything one endpoint (an IP) did across the capture: dialog counts by
    /// method and state, INVITE outcomes, registration, banners and media — the
    /// same scan `GET /v1/endpoints` and the MCP `describe_endpoint` tool report.
    /// Opened with `e` from the call list, on the selected call's source address.
    EndpointRollup {
        /// The endpoint's address, as a string (parsed back to a selector).
        ip: String,
    },
    /// The capture's own health: the loss, decode and media-path counters
    /// `GET /v1/stats` reports under `capture_quality`, with a degraded flag.
    /// Opened with `h` from the call list. Reads process-global counters, so it
    /// renders straight from `CaptureQuality::current` each frame.
    CaptureHealth,
    /// Who is feeding this run's HEP listener, who went silent and who it is
    /// refusing: the roster `--hep-senders`, `GET /v1/hep/senders` and the MCP
    /// `hep_senders` tool report, rendered by the same table as the CLI.
    /// Opened with `s` from [`View::CaptureHealth`], and `Esc` returns there.
    HepSenders,
    /// Call volume over time: dialogs per fixed-width bucket, drawn as a text
    /// histogram — the same buckets `GET /v1/timeline` and the MCP `timeline`
    /// tool report. Opened with `b` from the call list.
    CallVolume,
    /// A dialog's SDP offer/answer timeline: each offer and answer, its codecs,
    /// media anchor and mode, and mid-call events — the distilled view of what
    /// `RawMessage` shows as raw SDP, the same `sdp_timeline` the MCP
    /// `get_sdp_timeline` tool reads. Opened with `o` on the selected call.
    SdpTimeline {
        /// Call-ID of the dialog whose SDP timeline is shown.
        call_id: String,
    },
    /// A dialog's RFC conformance findings: the lint the same
    /// `GET /v1/dialogs/{id}/lint` route and MCP `lint_dialog` tool report,
    /// each finding with its severity, RFC citation and evidence. Opened with
    /// `f` on the selected call.
    Conformance {
        /// Call-ID of the dialog to lint.
        call_id: String,
    },
    /// The enforcing TFPS peer's current state: the sources it bans, or its
    /// per-source drop counters, read from `tfps_ctl`. Opened with `x` from the
    /// call list; `b`/`d` switch facets. Independent of any call.
    TfpsObserve {
        /// Which facet — banned sources or drop counters — is showing.
        mode: crate::tui::tfps_observe::TfpsMode,
    },
    /// The armed detectors' recorded security findings — the same the
    /// `GET /v1/security/findings` route and MCP `security_findings` tool report,
    /// fed live by the capture thread. Opened with `a` from the call list. When
    /// no detector was armed, it says so rather than reading as "nothing found".
    SecurityFindings,
    /// The live relay's own statistics, asked over its control socket (ST8).
    ///
    /// Distinct from [`View::Statistics`], which is about what THIS capture saw:
    /// lower-case `s` asks what sipnab measured, upper-case `S` asks what the
    /// relay says. `call_id` scopes the counters to one call (C2) when set, or
    /// asks the relay's globals (C1) when absent; `mode` selects counters, the
    /// names the relay knows (C3), or a comparison against this capture (C4).
    RelayStats {
        /// The call this view is scoped to, or `None` for the relay's globals.
        call_id: Option<String>,
        /// Which answer is shown: counters, names, or a comparison.
        mode: RelayStatsMode,
    },
    /// The full BPF capture-filter expression, shown verbatim in a popup.
    ///
    /// Status line 2 summarizes the auto-generated default (its expression runs
    /// to thousands of columns); this is where the full, pasteable text is one
    /// keystroke away, wrapped to the popup width. A later increment makes it
    /// editable and adds scrolling for a filter taller than the popup.
    BpfFilter,
    /// Live call-quality dashboard (aggregate MOS/jitter/loss, worst first).
    QualityDashboard,
    /// RTP stream detail (by StreamKey).
    StreamDetail(crate::rtp::stream::StreamKey),
    /// Packet Loss Map for a stream (by StreamKey): a sequence-position
    /// density strip of where the stream's retained packet loss occurred.
    /// Opened with `L` from stream detail / the quality dashboard; Esc
    /// returns to the stream's detail view.
    StreamLossMap(crate::rtp::stream::StreamKey),
}

/// Which clear a [`Popup::ClearConfirm`] is asking about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearKind {
    /// `F5`/`Ctrl+L`: the checked dialogs, or every dialog and stream.
    Calls,
    /// `i`: the dialogs the view filter does not match.
    NonMatching,
    /// `I`: the dialogs the view filter matches.
    Matching,
}

/// Modal popup dialogs that overlay the current view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Popup {
    /// Save capture popup with editable file path.
    SaveDialog,
    /// Filter expression input popup.
    FilterDialog,
    /// Settings/preferences popup.
    SettingsDialog,
    /// File-open dialog for loading a pcap file.
    FileOpenDialog,
    /// "Name Address" popup: map the selected IP to a host/FQDN.
    NameAddress,
    /// "Quit sipnab?" confirmation.
    ///
    /// Opened by the quit key and by Esc, which in every other view means "go
    /// back" and in the call list meant "go away" —
    /// [issue #283](https://github.com/NormB/sipnab/issues/283). `Ctrl-C`
    /// bypasses it entirely.
    QuitConfirm,
    /// "Discard captured calls?" before a clear during a live capture,
    /// whose packets cannot be read again. Names the clear it is asking
    /// about.
    ClearConfirm(ClearKind),
    /// The one-line editor for an operator note on the selected message,
    /// opened with `C` in the call flow and the raw-message view.
    NoteEditor,
    /// "Open another capture?" while operator notes are not saved to a notes
    /// file. The notes are about frames of the capture on screen, so opening
    /// another one drops them.
    UnsavedNotes,
    /// A capture load waits on a password for an encrypted archive member.
    /// Masked, with Ctrl-R to reveal until the next attempt.
    ArchivePassword,
    /// "This call uses G.729. Download the decoder tables from itu.int
    /// now?" -- the first time a G.729 stream appears on a host without the
    /// tables. See `controllers::g729_offer`.
    G729Install,
    /// The command line `Y` in the call list copied: `sipnab`, the capture
    /// source and `--filter` with the filter in force. Shown on every copy,
    /// because an OSC 52 write is not acknowledged and the TUI cannot tell
    /// whether a clipboard took it.
    CommandLine(String),
}

/// The note being typed, and the frame it is about.
#[derive(Debug)]
pub(in crate::tui) struct NoteEditorState {
    /// The frame the note goes on: the message's own pointer.
    pub(in crate::tui) frame: crate::capture::packet::FrameRef,
    /// What the operator is typing.
    pub(in crate::tui) editor: crate::annotate::tui::NoteEditor,
}

/// A capture open waiting on the unsaved-notes question.
#[derive(Debug, Clone)]
pub(in crate::tui) struct PendingSwap {
    /// The capture to open.
    pub(in crate::tui) path: String,
    /// The BPF filter to re-scan it with, when this is a re-scan.
    pub(in crate::tui) filter: Option<String>,
}

/// Key identifying one exact displayed-dialog derivation: if every field
/// matches, the cached row order is still valid.
#[derive(Debug, Clone, PartialEq)]
pub(in crate::tui) struct DisplayedKey {
    /// [`crate::sip::dialog_store::DialogStore::generation`] at derivation.
    pub(in crate::tui) generation: u64,
    /// Human-readable active-filter text (uniquely describes the filter).
    pub(in crate::tui) filter_text: String,
    /// Search query in effect at derivation.
    pub(in crate::tui) query: String,
    /// Sort column in effect at derivation.
    pub(in crate::tui) sort_column: crate::tui::call_list::SortColumn,
    /// Sort direction in effect at derivation (`true` = ascending).
    pub(in crate::tui) sort_ascending: bool,
    /// The call list's `d` (only dialogs not over) at derivation.
    pub(in crate::tui) only_open: bool,
}

/// Cross-tick cache of the displayed dialog list (filter + search + sort):
/// derived at most once per tick by `App::sync_caches`, reused by the
/// status-bar counts, autoscroll and the render pass — and reused across
/// ticks entirely while the store generation and view inputs are unchanged.
#[derive(Debug, Default)]
pub(in crate::tui) struct DisplayedCache {
    /// Key the cached list was derived under; `None` until first derivation.
    pub(in crate::tui) key: Option<DisplayedKey>,
    /// Call-IDs in display order.
    pub(in crate::tui) ids: Vec<String>,
    /// The capture's clock (`DialogStore::capture_now`) read when `ids` was
    /// derived; the State cells use it so a frame never rescans the store.
    pub(in crate::tui) capture_now: Option<chrono::DateTime<chrono::Utc>>,
    /// Floors generation-driven rebuilds (user inputs bypass it).
    pub(in crate::tui) floor: ChurnFloor,
}

/// What is wrong with the calls the call list has on screen.
///
/// The render fills it, because only the render knows which rows fit. It asks
/// again at the churn floor rather than at a store generation: packets that
/// go missing in a stream do not move a generation.
#[derive(Debug, Default)]
pub(in crate::tui) struct CallMarksCache {
    /// The sentence for each call looked at, `None` for a call without fault.
    pub(in crate::tui) by_call: crate::tui::call_list::CallMarks,
    /// When `by_call` may be dropped and asked again.
    pub(in crate::tui) floor: ChurnFloor,
}

/// Rate limiter for generation-driven cache rebuilds: `ready()` is true
/// when at least [`CHURN_REBUILD_MIN`] has passed since the last `mark()`
/// (or nothing was ever marked, so first derivations are immediate).
#[derive(Debug, Clone, Default)]
pub(in crate::tui) struct ChurnFloor(Option<std::time::Instant>);

impl ChurnFloor {
    /// Whether a churn-driven rebuild is allowed now: `true` when at
    /// least `CHURN_REBUILD_MIN` has passed since the last `mark()` or
    /// nothing was ever marked.
    pub(in crate::tui) fn ready(&self) -> bool {
        self.0.is_none_or(|t| t.elapsed() >= CHURN_REBUILD_MIN)
    }

    /// Record that a rebuild just happened, starting a new floor window.
    pub(in crate::tui) fn mark(&mut self) {
        self.0 = Some(std::time::Instant::now());
    }

    /// Reset the floor so the next `ready()` is immediately true. Used on
    /// discrete completion events (a background pcap load landing) — the
    /// UI must reflect those on the very next tick, not a floor later.
    pub(in crate::tui) fn clear(&mut self) {
        self.0 = None;
    }

    /// Backdate the floor so the next `ready()` is true — stands in for
    /// real time passing between ticks (test helper).
    pub(in crate::tui) fn elapse_for_test(&mut self) {
        self.0 = self.0.map(|t| t - 2 * CHURN_REBUILD_MIN);
    }
}

/// Everything that shaped the cached stream-list rows.
#[derive(Debug, PartialEq)]
pub(in crate::tui) struct StreamDisplayedKey {
    /// Stream-store generation at derivation.
    pub(in crate::tui) stream_generation: u64,
    /// Dialog-store generation — the display filter matches through the
    /// associated dialog, so dialog changes reshape the list too. `None`
    /// when no filter was active (dialogs then don't participate).
    pub(in crate::tui) dialog_generation: Option<u64>,
    /// Human-readable active-filter text at derivation.
    pub(in crate::tui) filter_text: String,
    /// Search query at derivation.
    pub(in crate::tui) query: String,
    /// Sort order at derivation, and whether from the highest value down.
    pub(in crate::tui) sort: (crate::tui::stream_list::StreamSort, bool),
}

/// Cross-tick cache of the displayed stream list (search + filter + sort):
/// derived in `App::sync_caches`, consumed by the stream-list render and
/// the navigation clamps — which previously re-filtered the whole store
/// under a blocking read lock on every keypress.
#[derive(Debug, Default)]
pub(in crate::tui) struct StreamDisplayedCache {
    /// Key the cached rows were derived under; `None` until first derivation.
    pub(in crate::tui) key: Option<StreamDisplayedKey>,
    /// Stream keys in display order.
    pub(in crate::tui) keys: Vec<crate::rtp::stream::StreamKey>,
    /// In a narrowed list, how many streams sipnab linked to no call: the
    /// narrowing cannot judge them, so the status line counts them.
    pub(in crate::tui) unattributed: usize,
    /// Floors generation-driven rebuilds (user inputs bypass it).
    pub(in crate::tui) floor: ChurnFloor,
}

/// Cross-tick cache of the statistics view's aggregate text, previously
/// recomputed from every dialog on every frame.
#[derive(Debug, Default)]
pub(in crate::tui) struct StatsCache {
    /// (dialog generation, stream generation) the text was derived from.
    pub(in crate::tui) key: Option<(u64, u64)>,
    /// Pre-rendered statistics text the view scrolls through.
    pub(in crate::tui) text: String,
    /// Floors generation-driven recomputation of the aggregate text.
    pub(in crate::tui) floor: ChurnFloor,
}

/// Cross-tick cache of the carrier-metrics table text.
///
/// Reads both stores (streams ground the MOS side), so it keys on both
/// generations like [`StatsCache`], and is floored the same way.
#[derive(Debug, Default)]
pub(in crate::tui) struct CarrierMetricsCache {
    /// (dialog generation, stream generation) the table was derived from.
    pub(in crate::tui) key: Option<(u64, u64)>,
    /// Pre-rendered metrics table the view scrolls through.
    pub(in crate::tui) text: String,
    /// Floors generation-driven recomputation of the table.
    pub(in crate::tui) floor: ChurnFloor,
}

/// Cross-tick cache of the per-endpoint rollup text.
///
/// A full-store scan like [`CarrierMetricsCache`] (`describe` walks every dialog
/// and stream), cached for the same reason and keyed the same way — plus the
/// endpoint identity, because the view is parameterized: a different endpoint is
/// a different report even at the same store generations, so scrolling one must
/// not serve another's text.
#[derive(Debug, Default)]
pub(in crate::tui) struct EndpointCache {
    /// (endpoint value, dialog generation, stream generation) the report was
    /// derived from.
    pub(in crate::tui) key: Option<(String, u64, u64)>,
    /// Pre-rendered rollup text the view scrolls through.
    pub(in crate::tui) text: String,
    /// Floors generation-driven recomputation of the report.
    pub(in crate::tui) floor: ChurnFloor,
}

/// Cross-tick cache of the call flow's correlation summary
/// ([`crate::tui::call_flow::correlation::summary`]), shown on the status
/// line. Keyed on the call and the dialog store's generation, because the
/// call's other leg can arrive while the call is open; floored, because the
/// summary walks the store.
#[derive(Debug, Default)]
pub(in crate::tui) struct FlowCorrelationCache {
    /// (Call-ID, dialog generation) the summary was derived from.
    pub(in crate::tui) key: Option<(String, u64)>,
    /// The summary; empty when there is nothing to say.
    pub(in crate::tui) text: String,
    /// Floors generation-driven recomputation.
    pub(in crate::tui) floor: ChurnFloor,
}

/// Cross-tick cache of the call-volume histogram text.
///
/// A full-store bucketing like [`TalkersCache`], cached for the same reason and
/// keyed the same way: the histogram is dialog-derived (bucketed by
/// `created_at`) and reads no streams, so the dialog generation alone decides
/// whether it is stale.
#[derive(Debug, Default)]
pub(in crate::tui) struct VolumeCache {
    /// The dialog generation the histogram was derived from.
    pub(in crate::tui) key: Option<u64>,
    /// Pre-rendered histogram text the view scrolls through.
    pub(in crate::tui) text: String,
    /// Floors generation-driven recomputation of the histogram.
    pub(in crate::tui) floor: ChurnFloor,
}

/// Cross-tick cache of the talkers ranking text.
///
/// A full-store aggregation like [`StatsCache`], and cached for the same
/// reason: ranking every participant on every frame while the view is open
/// would recompute over the whole dialog store each redraw. Keyed on the dialog
/// generation alone — the ranking is dialog-derived and reads no streams.
#[derive(Debug, Default)]
pub(in crate::tui) struct TalkersCache {
    /// The dialog generation the ranking was derived from.
    pub(in crate::tui) key: Option<u64>,
    /// Pre-rendered ranking text the view scrolls through.
    pub(in crate::tui) text: String,
    /// Floors generation-driven recomputation of the ranking.
    pub(in crate::tui) floor: ChurnFloor,
}

// ── Background work shared with the event loop ─────────────────────

/// Progress shared between the UI thread and a background pcap-load worker.
/// The worker increments `packets` while parsing, then deposits the
/// [`PcapLoadOutcome`] and flips `done`; the event-loop tick polls it.
pub struct PcapLoadProgress {
    /// Basename shown in the "Loading …" status line.
    pub filename: String,
    /// Packets parsed so far (worker-incremented).
    pub packets: std::sync::atomic::AtomicU64,
    /// Set by the worker once parsing finished and `result` is present.
    pub done: std::sync::atomic::AtomicBool,
    /// The finished load's outcome, taken exactly once by the poller.
    pub result: parking_lot::Mutex<Option<PcapLoadOutcome>>,
}

impl PcapLoadProgress {
    /// Fresh progress for a load of `filename`.
    pub fn new(filename: &str) -> Self {
        Self {
            filename: filename.to_string(),
            packets: std::sync::atomic::AtomicU64::new(0),
            done: std::sync::atomic::AtomicBool::new(false),
            result: parking_lot::Mutex::new(None),
        }
    }
}

/// Everything a finished background pcap load hands back to the UI thread.
/// Stores are already populated (the worker writes through the shared
/// `Arc<RwLock>` stores exactly like live capture); this carries only what
/// needs the `&mut App` the worker cannot have.
pub struct PcapLoadOutcome {
    /// Final status-line message.
    pub message: String,
    /// Whether the load failed, so `message` draws as an error.
    pub failed: bool,
    /// SIP message count (0 with streams present ⇒ jump to the stream list).
    pub sip_count: u64,
    /// Capture-mode label ("Offline (file)").
    pub capture_mode: String,
    /// Names from an embedded pcapng Name Resolution Block, applied to the
    /// resolver on the UI thread.
    pub file_names: Vec<(std::net::IpAddr, String)>,
    /// What a password-protected archive in the load came to, for the action
    /// trail: `(archive, members decrypted, members locked)`. Never a password.
    pub archive_passwords: Option<(String, usize, usize)>,
    /// Whether the load read the file under a BPF filter: a re-scan from the
    /// `B` editor. An `O` open reads the file unfiltered.
    pub rescanned: bool,
}

/// Which source the filter in status line 2's BPF slot was applied to.
///
/// Line 1 names what is on screen. When that is not the source the filter was
/// applied to, or when a filter was applied to a file rather than compiled
/// into the session's capture, the slot names the source after the filter so
/// the two rows do not read as one statement about one source (#190).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum BpfSource {
    /// The session's own capture, as it was started: no marker.
    #[default]
    Session,
    /// The live capture that keeps running behind a file opened in-session.
    LiveCapture,
    /// A re-scan of a capture file under the `B` editor's filter.
    FileRescan,
}

impl BpfSource {
    /// The source after a capture-file load finishes.
    ///
    /// # Arguments
    /// * `live_capture` - whether a live capture runs behind this session.
    /// * `rescanned` - whether the load read the file under a filter (`B`).
    ///
    /// # Returns
    /// [`BpfSource::FileRescan`] for a re-scan: the filter was applied to the
    /// file. Otherwise [`BpfSource::LiveCapture`] when a live capture runs
    /// behind the file, whose filter the slot still shows, and
    /// [`BpfSource::Session`] when none does.
    pub(crate) fn after_load(live_capture: bool, rescanned: bool) -> Self {
        if rescanned {
            Self::FileRescan
        } else if live_capture {
            Self::LiveCapture
        } else {
            Self::Session
        }
    }

    /// The words status line 2 appends to the filter, or `None` for the
    /// session's own capture.
    pub(crate) fn marker(self) -> Option<&'static str> {
        match self {
            Self::Session => None,
            Self::LiveCapture => Some("[live capture]"),
            Self::FileRescan => Some("[file re-scan]"),
        }
    }
}

/// A save accepted by the save dialog but deferred one event-loop tick, so
/// the "Saving…" status paints before the (blocking) write runs.
pub struct PendingSave {
    /// Export format chosen in the dialog.
    pub format: SaveFormat,
    /// Destination path as typed.
    pub path: String,
}
