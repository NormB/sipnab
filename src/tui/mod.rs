// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Interactive terminal UI for sipnab.
//!
//! Provides the full-screen terminal mode: a TUI with call list,
//! RTP stream list, call flow ladder diagrams, and raw message viewing.
//! Built on [`ratatui`] + [`crossterm`] with adaptive refresh rates
//! (100ms active, 500ms idle, immediate on keypress).

pub mod action_trail;
#[cfg(feature = "archive")]
pub(crate) mod archive_password;
pub mod bpf_editor;
pub mod call_flow;
pub mod call_list;
pub mod dashboard;
pub mod header_form;
pub mod help;
pub(crate) mod loss_map;
pub mod msg_raw;
pub mod relay_sessions;
pub mod relay_stats;
pub mod stream_detail;
pub mod stream_list;
pub mod tfps_observe;
pub(crate) mod timeline;

use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

use anyhow::Result;
use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{self, EnterAlternateScreen};
use parking_lot::RwLock;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use crate::names::{NameMode, NameResolver};
use crate::rtp::stream_store::StreamStore;
use crate::sip::dialog_store::DialogStore;
use crate::sip::dsl::FilterExpr;

use call_list::CallListState;
use stream_list::StreamListState;

use crate::config::{KeybindingsConfig, ThemeConfig, parse_color, parse_keycode};

mod clipboard;
mod controllers;
mod csv_columns;
mod expression_history;
mod filter_command;
mod filter_help;
mod input_parse;
mod render;
mod save;
mod sngrep_mode;
#[cfg(test)]
mod sngrep_mode_tests;
mod state;
mod terminal_input;
mod test_api;
mod theme;

#[doc(hidden)]
pub use controllers::{
    CallFlowAction, CallListAction, CallVolumeAction, CaptureHealthAction, CarrierMetricsAction,
    CombinedDetailAction, CompareDialogsAction, ConformanceAction, DashboardAction,
    EndpointRollupAction, HelpAction, HepSendersAction, LossMapAction, MessageDiffAction,
    RawMessageAction, SdpTimelineAction, SecurityFindingsAction, StatisticsAction,
    StreamDetailAction, StreamListAction, TalkersAction, TfpsObserveAction, TimelineAction,
    call_flow_action, call_list_action, call_volume_action, capture_health_action,
    carrier_metrics_action, combined_detail_action, compare_dialogs_action, conformance_action,
    dashboard_action, endpoint_rollup_action, help_action, hep_senders_action, loss_map_action,
    message_diff_action, raw_message_action, sdp_timeline_action, security_findings_action,
    statistics_action, stream_detail_action, stream_list_action, talkers_action,
    tfps_observe_action, timeline_action,
};
use controllers::{
    apply_filter_dialog, begin_pcap_load_confirmed, checked_displayed_call_ids,
    filtered_dialog_count, get_selected_call_id, get_selected_dialog_endpoints, handle_key_event,
    open_file_dialog, open_name_dialog_for, open_note_editor, open_save_popup,
};
pub use csv_columns::CsvColumns;
use render::{RenderFeedback, render_app};
use save::{
    save_to_csv_path, save_to_json_path, save_to_markdown_path, save_to_mermaid_path,
    save_to_ndjson_path, save_to_notes_path, save_to_pcap_path, save_to_rtp_json_path,
    save_to_sipp_path, save_to_txt_path, save_to_wav_path,
};
pub use state::*;
pub use theme::*;

/// Turn on sngrep mode: sngrep's keys, layout, help and key bar on the
/// screens sngrep has, and its colors unless NO_COLOR is set. The mode is
/// the one flag [`Theme::sngrep`]. See the crate-internal `sngrep_mode`
/// module.
pub fn enable_sngrep_mode(theme: &mut Theme) {
    sngrep_mode::apply_theme(theme);
}

// ── App state ───────────────────────────────────────────────────────

/// Top-level application state for the TUI.
pub struct App {
    /// Shared dialog store (written by the processing thread).
    dialog_store: Arc<RwLock<DialogStore>>,
    /// Shared RTP stream store (written by the processing thread).
    stream_store: Arc<RwLock<StreamStore>>,
    /// Currently active view.
    current_view: View,
    /// Active modal popup overlay (rendered on top of the current view).
    active_popup: Option<Popup>,
    /// The answer moved to in an open two-answer confirmation, with the
    /// popup it was moved in. `None` until a move: the popup's preselected
    /// answer is selected. See `controllers::confirm`.
    confirm_choice: Option<(Popup, controllers::Answer)>,
    /// State for the call list table.
    call_list: CallListState,
    /// State for the stream list table.
    stream_list: StreamListState,
    /// Set to `true` to exit the event loop.
    should_quit: bool,
    /// Version string (semver + git commit + compiled feature list) shown in
    /// the help view. Stored on the App so tests can inject a deterministic
    /// value instead of the build-dependent `cli::build_version()` output.
    version: String,
    /// The running libpcap's summary line — the report `--version` prints —
    /// shown under the version in the help view. Stored for the same reason
    /// as `version`: tests pin it, because the real one names whichever
    /// libpcap the test host happens to run.
    libpcap: String,
    /// When data was last updated (for adaptive refresh).
    last_data_update: Instant,
    /// Dialog count at the last event-loop check; a change marks data as
    /// freshly updated so the poll rate stays in active mode.
    last_known_dialog_count: usize,
    /// Consecutive render ticks skipped because a store write lock was
    /// contended; at FORCED_DRAW_AFTER_SKIPS the next tick blocks instead
    /// of skipping, so a write-saturated capture can't starve the UI.
    contended_skips: u32,
    /// Scroll offset (lines) for the stream detail view.
    stream_detail_scroll: usize,
    /// View to return to when pressing Esc from StreamDetail.
    stream_detail_return_view: Option<View>,
    /// Where Esc in the stream list goes: the call flow `r` opened it from.
    /// `None` returns to the call list (#482).
    stream_list_return_view: Option<View>,
    /// The Call-IDs the stream list is narrowed to, when `r` opened it from a
    /// call flow: the dialogs that flow shows. `None` lists every stream.
    stream_list_scope: Option<Vec<String>>,
    /// `a` in a narrowed stream list: show every stream, keeping the
    /// narrowing for the next `a`.
    stream_list_show_all: bool,
    /// View to return to when pressing Esc from RawMessage (the raw view can
    /// be opened from the call list OR the call flow).
    raw_msg_return_view: Option<View>,
    /// Structured filter dialog state (preserved between opens).
    pub filter_dialog: FilterDialogState,
    /// The Expression field's history for this session: the expressions the
    /// dialog applied, newest first, which Up and Down recall.
    expression_history: expression_history::ExpressionHistory,
    /// The words that name the capture source the session was started with
    /// (`-I` inputs, `--recursive`, `-d`, `-L`), for the command line `Y`
    /// copies. Empty when the session named none.
    capture_source: Vec<String>,
    /// The run's resolved `[filters]`, which the dialog's Named field and
    /// `@name` references read. The table installed at startup, held here so
    /// a test can give the app any table.
    pub(crate) named_filters: crate::sip::named_filters::NamedFilters,
    /// Where an `F2` save publishes the run's new table, so the REST API
    /// and MCP server of this process resolve the name at once: the
    /// process's live table in a real session (`TuiOptions::into_app`),
    /// `None` in a test app, which must not change the process's table.
    pub(crate) filter_publisher: Option<fn(crate::sip::named_filters::NamedFilters)>,
    /// The thresholds a built-in alias referenced as `@name` compares against:
    /// the run's, set by the TUI launcher.
    pub(crate) alias_thresholds: crate::sip::dsl::AliasThresholds,
    /// Settings popup state.
    settings_dialog: SettingsDialogState,
    /// Active filter expression (applied to the call list).
    active_filter: Option<FilterExpr>,
    /// Human-readable text of the active filter (for the status bar). Carries
    /// the time window too, so the displayed-list cache key invalidates when the
    /// window changes.
    active_filter_text: String,
    /// The F7 dialog's selections in a few words, set when the dialog applies
    /// the active filter. `None` when the filter came from anywhere else, so a
    /// typed expression is never abbreviated.
    active_filter_summary: Option<String>,
    /// Whether status line 3 shows the dialog's filter as its summary or as
    /// the full expression. Lives on the session, so it holds across views.
    view_filter_detail: ViewFilterDetail,
    /// Which columns the CSV save writes (`[display] csv_columns`).
    csv_columns: csv_columns::CsvColumns,
    /// Active time-window lower bound (inclusive) — the filter dialog's `After`
    /// field, applied to the call list beside `active_filter`.
    active_time_after: Option<chrono::DateTime<chrono::Utc>>,
    /// Active time-window upper bound (exclusive) — the dialog's `Before` field.
    active_time_before: Option<chrono::DateTime<chrono::Utc>>,
    /// Transient status-line message (cleared on next view change). Despite
    /// the name it carries information as well as errors: whether it draws as
    /// an error is decided by `status_alert`, never by its words.
    status_error: Option<String>,
    /// The status message that was raised as an error with
    /// [`App::set_status_error`]. The message on the line is an error exactly
    /// when it equals this, so a later information message written straight
    /// into `status_error` can never inherit an earlier error's color.
    status_alert: Option<String>,
    /// Call flow ladder state (selection, scroll, toggles, render caches).
    flow: CallFlowViewState,
    /// Horizontal headroom the call-flow detail pane had at the last frame
    /// that drew it: `Some(0)` means the message fits and ←/→ cannot move
    /// it, `None` means no frame has drawn the pane yet (nothing to
    /// report). Written by [`App::apply_render_feedback`], read by the
    /// call-flow controller — the pane width is render-only knowledge, and
    /// without it a clamped ←/→ press was indistinguishable from a working
    /// one and so said nothing at all (#188).
    ///
    /// Belongs in [`CallFlowViewState`] beside `detail_hscroll`; it sits on
    /// `App` only because that struct was held by another change.
    flow_detail_max_hscroll: Option<u16>,
    /// Scroll offset for raw message view.
    raw_msg_scroll: u16,
    /// Scroll offset for the F1 help view (clamped to content height in render).
    help_scroll: u16,
    /// Scroll offset for the statistics view (clamped to content in render).
    stats_scroll: u16,
    talkers_scroll: u16,
    carrier_metrics_scroll: u16,
    /// Clamped scroll of the two-call comparison view (`c`).
    compare_scroll: u16,
    /// Clamped scroll of the per-endpoint rollup view (`e`).
    endpoint_scroll: u16,
    /// Clamped scroll of the capture-health view (`h`).
    capture_health_scroll: u16,
    /// Scroll offset of the HEP senders view.
    hep_senders_scroll: u16,
    /// The capture channel's meter, where a HEP listener hangs its sender
    /// roster. Read each frame by the HEP senders view and the capture-health
    /// summary line; `None` on a session with no capture.
    pub(crate) capture_meter: Option<crate::capture::channel::CaptureMeter>,
    /// Clamped scroll of the call-volume histogram view (`b`).
    call_volume_scroll: u16,
    /// Clamped scroll of the SDP offer/answer timeline view (`o`).
    sdp_timeline_scroll: u16,
    /// Clamped scroll of the RFC-conformance view (`f`).
    conformance_scroll: u16,
    /// Clamped scroll of the TFPS-observe view (`x`).
    tfps_scroll: u16,
    /// Clamped scroll of the security-findings view (`a`).
    security_scroll: u16,
    /// Scroll offset for the relay-statistics view (ST8; clamped in render).
    relay_stats_scroll: u16,
    /// Selected row in the quality dashboard's worst-streams table.
    dashboard_selected: usize,
    /// View to return to when closing the quality dashboard.
    dashboard_return_view: Option<View>,
    /// Snapshot the quality dashboard renders from; rebuilt in
    /// `sync_caches` while the dashboard is open so the draw pass stays
    /// read-only (skip-tick contract).
    dashboard_snapshot: Option<dashboard::DashboardSnapshot>,
    /// Displayed dialog-row count at the previous render (autoscroll's
    /// sticky-bottom reference point).
    last_rendered_dialog_rows: usize,
    /// Scroll offset for the message diff view (clamped to content in render).
    diff_scroll: u16,
    /// Search query for inline search.
    search_query: String,
    /// Whether search input mode is active.
    search_active: bool,
    /// Capture mode label: "Online (device)" or "Offline (filename)".
    capture_mode: String,
    /// BPF filter string shown in status line 2: the expression this
    /// session's capture was compiled with, set once at startup from
    /// [`TuiOptions::bpf_filter`](crate::tui::state::TuiOptions::bpf_filter)
    /// via [`TuiOptions::into_app`](crate::tui::state::TuiOptions::into_app).
    ///
    /// It is the EFFECTIVE filter — what `bootstrap::plan` handed to libpcap
    /// — and not what the operator typed, because on a live capture those
    /// differ: with no filter given, `plan` generates one from
    /// `--portrange`, and the kernel drops what it does not match. Empty
    /// therefore means no filter was compiled, which is the normal state for
    /// `-I` and never the state of a live capture.
    ///
    /// Not updated by an in-session `O` file open: that path reads its file
    /// with no filter at all, and the label above it changes to
    /// `Offline (…)` while the live capture this describes keeps running.
    bpf_filter: String,
    /// Whether `bpf_filter` is the auto-generated live default rather than an
    /// operator-supplied expression. When set, status line 2 shows a compact
    /// summary instead of the default's thousand-column expression.
    bpf_filter_generated: bool,
    /// Which source `bpf_filter` was applied to, when that is no longer
    /// simply this session's own capture: the live capture still running
    /// behind a file opened in-session (#190), or a re-scan of a capture file
    /// under the `B` editor's filter. Status line 2 names it after the filter.
    ///
    /// The slot is marked rather than cleared. The live capture keeps running
    /// and keeps writing to the same stores, so the filter is still in force
    /// for that half — blanking it would replace an incomplete truth with a
    /// false one, and "no filter compiled" is a specific claim this session
    /// cannot make.
    bpf_source: BpfSource,
    /// Whether a live capture (device or HEP listener) runs behind this
    /// session. False for a session started on capture files (`-I`), where
    /// no in-session open or re-scan can leave a live capture running.
    live_capture: bool,
    /// Scroll offset for the full-BPF-filter popup (`B`). The generated
    /// default filter runs to well over a thousand columns; wrapped, it can be
    /// taller than the popup, so the operator scrolls to read all of it rather
    /// than seeing a prefix and an ellipsis. Clamped to the content height in
    /// [`render::render_bpf_filter`] each frame, so an over-eager `End`/`PgDn`
    /// self-corrects; reset to `0` when the popup closes.
    bpf_scroll: u16,
    /// The append editor's state for the `B` popup: the expression the operator
    /// is typing and the AND/OR mode. Empty input composes to the current
    /// filter unchanged, so an unopened or untouched editor shows exactly the
    /// effective filter. Reset when the popup closes. See
    /// [`crate::tui::bpf_editor::BpfEditor`].
    bpf_editor: bpf_editor::BpfEditor,
    /// Runtime BPF-filter reconfigure control, shared with the capture loop(s).
    /// `Some` only for a single/fanout live capture; `None` (file/uprobe/HEP/
    /// multi-device) makes the editor validate-only. The editor's `Enter`
    /// stamps a request here; the loops install it and report back on
    /// `reconfigure_outcomes`.
    reconfigure_control: Option<std::sync::Arc<crate::capture::reconfigure::FilterControl>>,
    /// Where the capture loops report filter-install outcomes; drained each
    /// tick to confirm or reject a pending re-apply.
    reconfigure_outcomes:
        Option<crossbeam_channel::Receiver<crate::capture::reconfigure::FilterApplyOutcome>>,
    /// The generation and composed filter of an apply awaiting confirmation, so
    /// the matching outcome knows what to promote to `bpf_filter`. `None` when
    /// nothing is in flight.
    bpf_pending: Option<(u64, String)>,
    /// The capture file the editor's `Enter` re-scans under a new filter, when
    /// this is an offline session with a single input. `Some` for `-I one.pcap`
    /// or the last file an in-session `O` open loaded; `None` for a live capture
    /// (which re-applies instead), a multi-file input, or no input, where the
    /// editor stays validate-only. Only the render/controller read it.
    rescan_path: Option<std::path::PathBuf>,
    /// The capture files on screen, for a save with the calls' audio.
    second_read: crate::capture::file::SharedSecondRead,
    /// The command line's classification options, applied to a capture opened
    /// from inside the TUI exactly as to one named with `-I`. Without them an
    /// in-session open read the file as if no option had been given.
    capture_options: crate::pipeline::PipelineOptions,
    /// Cached total dialog count (updated when lock is available).
    cached_dialog_count: usize,
    /// Messages dropped at ingest by method (`--drop-method`,
    /// `--only-method`), refreshed with `cached_dialog_count`.
    cached_dropped_by_method: u64,
    /// Displayed dialog list cache (filter+search+sort, derived per tick).
    displayed: DisplayedCache,
    /// What is wrong with the calls on screen, for the call list's marks.
    call_marks: CallMarksCache,
    /// Cached displayed dialog count (updated when lock is available).
    cached_displayed_count: usize,
    /// Displayed stream list cache (search+filter, derived per tick).
    stream_displayed: StreamDisplayedCache,
    /// Statistics view aggregate-text cache.
    stats: StatsCache,
    talkers: TalkersCache,
    carrier_metrics: CarrierMetricsCache,
    endpoint: EndpointCache,
    /// The call flow's correlation summary for the status line.
    flow_correlation: FlowCorrelationCache,
    call_volume: VolumeCache,
    /// Relay-statistics view cache and the ask in flight (ST8).
    relay_stats: relay_stats::RelayStatsCache,
    /// The relay sessions view's kept answer, cursor and snapshot in flight.
    relay_sessions: relay_sessions::SessionsCache,
    /// What the relay-statistics view needs to transmit, or which ST-S4
    /// invocation refusal applies when it cannot ask (no relay, or no permit).
    relay_query: relay_stats::RelayQueryState,
    /// TFPS-observe view cache and the ask in flight (banned sources / drops).
    tfps: tfps_observe::TfpsCache,
    /// The enforcing peer's `tfps_ctl` locator, for the observe view to ask.
    /// Default (no ctl) answers "not installed"; the real one is threaded in by
    /// [`crate::tui::state::TuiOptions::into_app`].
    tfps_access: crate::security::tfps::TfpsLocator,
    /// The alert engine the capture thread fires security findings into, shared
    /// so the security-findings view can `build_report` from it. `None` when no
    /// detector was armed for this run (the view then says nothing was watching).
    alert_engine: Option<std::sync::Arc<RwLock<crate::security::AlertEngine>>>,
    /// The detector kinds armed this run, for the report's "what was watching"
    /// line. Empty when none were armed.
    armed_detections: Vec<String>,
    /// Whether this run answers the scanners it detects, for the report's
    /// scanner-response line.
    scanner_response: crate::security::findings::ScannerResponse,
    /// The relay-stats poll interval this run was started with (ST8, C5). `Some`
    /// makes the view re-ask on the interval and label its counters `polled`.
    relay_stats_interval: Option<u64>,
    /// When the relay-stats view last started an ask, to time the C5 re-poll.
    relay_stats_asked_at: Option<std::time::Instant>,
    /// Stream-store generation the dashboard snapshot was derived from.
    dashboard_generation: Option<u64>,
    /// Floors churn-driven dashboard snapshot rebuilds.
    dashboard_floor: ChurnFloor,
    /// Save dialog popup state (path/format survive reopening).
    save: SaveDialogState,
    /// File-open dialog state (last-browsed directory survives reopening).
    file_open: FileOpenState,
    /// In-flight background pcap load, polled by the event-loop tick.
    pcap_load: Option<Arc<PcapLoadProgress>>,
    /// Save deferred one tick so the "Saving…" status paints before the
    /// (blocking) write runs.
    pending_save: Option<PendingSave>,
    /// Completion messages pushed by detached workers (clipboard export),
    /// drained into the status line each tick.
    async_messages: Arc<parking_lot::Mutex<Vec<StatusMessage>>>,
    /// The copy `Y` in the call list runs on its clipboard worker:
    /// [`clipboard::copy_to_clipboard`] in production; tests install one that
    /// never touches a clipboard (`use_slow_test_clipboard_for_test`).
    clipboard_copy: fn(&str) -> StatusMessage,
    /// Whether the terminal should capture mouse events (wheel scrolling).
    /// Toggled with F12; while `false` the terminal's native drag-to-select
    /// works, at the cost of wheel scrolling. The event loop reconciles the
    /// terminal state with this flag after each input drain.
    mouse_capture_enabled: bool,

    // ── Call flow display modes ────────────────────────────────────
    /// Header-name display form (as captured / expanded / compact) for
    /// every view that shows full message text.
    header_form: header_form::HeaderFormMode,
    /// Name-resolution display mode (Off / Names / Dns).
    name_mode: NameMode,
    /// One-way path delay the operator declared, if any — see
    /// [`crate::rtp::quality::resolve_one_way_delay`]. `None` means they said
    /// nothing, not that they chose the default.
    pub(crate) declared_one_way_delay_ms: Option<f64>,
    /// The one band set every view in this session colors from, resolved at
    /// startup from `--jitter-warn-ms` and friends over `[quality]`.
    ///
    /// Held here for the same reason [`Self::theme`] is: it is a decision the
    /// session makes once, and a view free to resolve its own is free to
    /// disagree with the pane beside it. That disagreement is not
    /// hypothetical — it is the defect [`crate::rtp::bands::QualityBands`] was
    /// written to end, where four views banded one stream three ways.
    pub(crate) quality_bands: crate::rtp::bands::QualityBands,
    /// Shared IP -> name resolver (manual mappings, hosts, reverse DNS).
    resolver: Arc<NameResolver>,
    /// Path the manual mappings persist to (set from config/CLI).
    names_save_path: Option<PathBuf>,
    /// When `Some`, `N`-dialog edits are also written into this sipnabrc's
    /// `[names.manual]` table (opt-in via `[names] persist_to_config`).
    names_config_path: Option<PathBuf>,
    /// Where the F10 column selector's `s` (save) action writes
    /// `[display] visible_columns`. `None` in tests / when no home dir exists.
    column_config_path: Result<PathBuf, String>,
    /// "Name Address" popup state.
    name_dialog: NameDialogState,
    /// SDP display mode (None / Summary / Full).
    sdp_display_mode: SdpDisplayMode,
    /// Timestamp display mode (Absolute / Delta-prev / Delta-first).
    timestamp_mode: TimestampMode,
    /// Color mode for arrows (Method / CallId / CSeq).
    color_mode: ColorMode,
    /// How the call-list From/To columns render (user / host:port / both).
    from_to_mode: FromToMode,
    /// Whether syntax highlighting is enabled in raw message view.
    syntax_highlight: bool,
    /// Whether packet processing is paused (TUI-local flag).
    paused: bool,
    /// The config file defines a `[[vcon.rule]]`, which this TUI run does not
    /// carry out: status line 1 says so for the whole session.
    pub vcon_rules_unrun: bool,
    /// Shared pause flag for the processing thread.
    /// When `true`, the processing thread skips `process_message()`.
    paused_flag: Arc<AtomicBool>,
    /// Resolved TUI color theme.
    pub theme: Theme,
    /// Resolved key bindings.
    pub keymap: Keymap,
    /// Audio player for RTP stream playback (lazily initialized).
    #[cfg(feature = "audio")]
    audio_player: Option<crate::rtp::playback::AudioPlayer>,
    /// Cached message from a previously failed audio-init attempt.
    /// Once set, subsequent Play presses surface this instead of
    /// retrying (which would re-emit libasound errors).
    #[cfg(feature = "audio")]
    audio_init_error: Option<String>,
    /// Playback deferred one tick so the "Decoding…" status paints before
    /// the (blocking) decode/resample runs — same pattern as pending_save.
    #[cfg(feature = "audio")]
    pending_audio_play: bool,
    /// Capture files this session is reading, which a save must never write
    /// over. Seeded from `-I` and extended by every capture opened in-session.
    protected_inputs: crate::capture::output_guard::ProtectedInputs,
    /// Where this session's state-changing actions are recorded, when
    /// `--tui-audit-file` asked for a trail. `None` is the default and means
    /// nothing is written anywhere — see [`crate::tui::action_trail`].
    ///
    /// Shared rather than owned so the exit path in
    /// [`crate::app::tui_mode`] can read [`ActionTrail::exit_notice`] after
    /// this `App` is gone.
    action_trail: Option<Arc<action_trail::ActionTrail>>,
    /// The operator's notes, keyed by frame. Output only: the analysis never
    /// reads them (Invariant "Operator notes are output, never input" in `docs/internals/invariants.md`).
    notes: crate::annotate::Notes,
    /// Where the Notes save format writes by default: the `--notes` file.
    notes_path: Option<PathBuf>,
    /// The note being typed while [`Popup::NoteEditor`] is open.
    note_editor: Option<NoteEditorState>,
    /// The capture open that [`Popup::UnsavedNotes`] is asking about.
    pending_swap: Option<PendingSwap>,
    /// Questions a running load asks about archive passwords.
    #[cfg(feature = "archive")]
    archive_asks: Option<std::sync::mpsc::Receiver<archive_password::PasswordAsk>>,
    /// The question [`Popup::ArchivePassword`] is showing.
    #[cfg(feature = "archive")]
    archive_entry: Option<archive_password::PasswordEntry>,
    /// The session's archive passwords: the configured ones and the ones
    /// that opened an archive of the capture on screen. A load borrows it for
    /// its thread and gives it back. Cleared when another capture opens and
    /// when the session ends.
    #[cfg(feature = "archive")]
    archive_keyring: SessionKeyring,
    /// The offer to install the G.729 tables: made once, where a G.729
    /// stream first appears without them.
    g729_offer: controllers::g729_offer::G729Offer,
}

/// A TUI session's archive keyring, shared with the load thread that borrows
/// it.
#[cfg(feature = "archive")]
pub(crate) type SessionKeyring =
    Arc<parking_lot::Mutex<Option<crate::capture::archive::password::Keyring>>>;

impl App {
    /// Create a new application state with shared stores.
    ///
    /// # Arguments
    ///
    /// * `dialog_store` — shared SIP dialog store, written by the
    ///   processing thread.
    /// * `stream_store` — shared RTP stream store, written by the
    ///   processing thread.
    /// * `theme` — resolved color theme.
    /// * `keymap` — resolved key bindings.
    ///
    /// # Returns
    ///
    /// A fresh `App` on the call-list view with default display modes,
    /// empty caches, and a private (unshared) pause flag.
    pub fn new(
        dialog_store: Arc<RwLock<DialogStore>>,
        stream_store: Arc<RwLock<StreamStore>>,
        theme: Theme,
        keymap: Keymap,
    ) -> Self {
        Self {
            dialog_store,
            stream_store,
            version: crate::cli::build_version(),
            libpcap: crate::capture::libpcap::running().summary_line(),
            current_view: View::CallList,
            active_popup: None,
            confirm_choice: None,
            call_list: {
                // sngrep mode starts with autoscroll off; sipnab's own mode
                // starts it on.
                let mut call_list = CallListState::new();
                call_list.autoscroll = !theme.sngrep;
                call_list
            },
            stream_list: StreamListState::new(),
            should_quit: false,
            last_data_update: Instant::now(),
            contended_skips: 0,
            last_known_dialog_count: 0,
            stream_detail_scroll: 0,
            stream_detail_return_view: None,
            stream_list_return_view: None,
            stream_list_scope: None,
            stream_list_show_all: false,
            raw_msg_return_view: None,
            filter_dialog: FilterDialogState::default(),
            expression_history: expression_history::ExpressionHistory::default(),
            capture_source: Vec::new(),
            named_filters: (*crate::sip::named_filters::installed()).clone(),
            filter_publisher: None,
            alias_thresholds: crate::sip::dsl::AliasThresholds::default(),
            settings_dialog: SettingsDialogState::default(),
            active_filter: None,
            active_filter_text: String::new(),
            active_filter_summary: None,
            view_filter_detail: ViewFilterDetail::default(),
            csv_columns: csv_columns::CsvColumns::default(),
            active_time_after: None,
            active_time_before: None,
            status_error: None,
            status_alert: None,
            flow: CallFlowViewState::default(),
            flow_detail_max_hscroll: None,
            bpf_source: BpfSource::Session,
            // `App::new` describes the built-in `Online (any)` session; a run
            // on capture files says otherwise through `TuiOptions::offline`.
            live_capture: true,
            bpf_scroll: 0,
            bpf_editor: bpf_editor::BpfEditor::new(),
            reconfigure_control: None,
            reconfigure_outcomes: None,
            bpf_pending: None,
            rescan_path: None,
            second_read: Arc::default(),
            capture_options: crate::pipeline::PipelineOptions::default(),
            raw_msg_scroll: 0,
            help_scroll: 0,
            stats_scroll: 0,
            talkers_scroll: 0,
            carrier_metrics_scroll: 0,
            compare_scroll: 0,
            endpoint_scroll: 0,
            capture_health_scroll: 0,
            hep_senders_scroll: 0,
            capture_meter: None,
            call_volume_scroll: 0,
            sdp_timeline_scroll: 0,
            conformance_scroll: 0,
            tfps_scroll: 0,
            security_scroll: 0,
            relay_stats_scroll: 0,
            dashboard_selected: 0,
            stream_displayed: StreamDisplayedCache::default(),
            stats: StatsCache::default(),
            talkers: TalkersCache::default(),
            carrier_metrics: CarrierMetricsCache::default(),
            endpoint: EndpointCache::default(),
            flow_correlation: FlowCorrelationCache::default(),
            call_volume: VolumeCache::default(),
            relay_stats: relay_stats::RelayStatsCache::default(),
            relay_sessions: relay_sessions::SessionsCache::default(),
            relay_query: relay_stats::RelayQueryState::default(),
            tfps: tfps_observe::TfpsCache::default(),
            tfps_access: crate::security::tfps::TfpsLocator::default(),
            alert_engine: None,
            armed_detections: Vec::new(),
            scanner_response: Default::default(),
            relay_stats_interval: None,
            relay_stats_asked_at: None,
            dashboard_generation: None,
            dashboard_floor: ChurnFloor::default(),
            dashboard_return_view: None,
            dashboard_snapshot: None,
            last_rendered_dialog_rows: 0,
            diff_scroll: 0,
            search_query: String::new(),
            search_active: false,
            capture_mode: "Online (any)".to_string(),
            bpf_filter: String::new(),
            bpf_filter_generated: false,
            cached_dialog_count: 0,
            cached_dropped_by_method: 0,
            displayed: DisplayedCache::default(),
            call_marks: CallMarksCache::default(),
            cached_displayed_count: 0,
            save: SaveDialogState::default(),
            file_open: FileOpenState::default(),
            pcap_load: None,
            pending_save: None,
            async_messages: Arc::new(parking_lot::Mutex::new(Vec::new())),
            clipboard_copy: clipboard::copy_to_clipboard,
            mouse_capture_enabled: true,
            name_mode: NameMode::default(),
            declared_one_way_delay_ms: None,
            quality_bands: crate::rtp::bands::QualityBands::default(),
            resolver: Arc::new(NameResolver::new()),
            names_save_path: None,
            names_config_path: None,
            column_config_path: Err("not saved: no config file for this session".to_string()),
            action_trail: None,
            name_dialog: NameDialogState::default(),
            header_form: header_form::HeaderFormMode::default(),
            // sngrep mode opens on its SDP form; sipnab's own mode starts
            // hidden.
            sdp_display_mode: if theme.sngrep {
                SdpDisplayMode::Sngrep
            } else {
                SdpDisplayMode::default()
            },
            timestamp_mode: TimestampMode::default(),
            color_mode: ColorMode::default(),
            from_to_mode: FromToMode::default(),
            syntax_highlight: true,
            paused: false,
            vcon_rules_unrun: false,
            paused_flag: Arc::new(AtomicBool::new(false)),
            theme,
            keymap,
            #[cfg(feature = "audio")]
            audio_player: None,
            #[cfg(feature = "audio")]
            audio_init_error: None,
            #[cfg(feature = "audio")]
            pending_audio_play: false,
            protected_inputs: Default::default(),
            notes: crate::annotate::Notes::new(),
            notes_path: None,
            note_editor: None,
            pending_swap: None,
            #[cfg(feature = "archive")]
            archive_asks: None,
            #[cfg(feature = "archive")]
            archive_entry: None,
            #[cfg(feature = "archive")]
            archive_keyring: Arc::new(parking_lot::Mutex::new(None)),
            g729_offer: Default::default(),
        }
    }

    /// Classify a capture opened from inside the TUI with the command line's
    /// `options`, as a file named with `-I` is.
    pub(crate) fn set_capture_options(&mut self, options: crate::pipeline::PipelineOptions) {
        self.capture_options = options;
    }

    /// Start the session with `notes`, and make `path` the file the save
    /// dialog's Notes format writes to by default.
    pub fn set_notes(&mut self, notes: crate::annotate::Notes, path: Option<PathBuf>) {
        self.notes = notes;
        self.notes_path = path;
    }

    /// Declare the capture files this session reads, so the save dialog
    /// refuses to write over them.
    pub fn set_protected_inputs(
        &mut self,
        protected: crate::capture::output_guard::ProtectedInputs,
    ) {
        self.protected_inputs = protected;
    }

    /// Add a capture opened during the session to the protected set. The file
    /// the TUI is displaying is an input whether the command line named it or
    /// the file-open dialog did.
    pub(crate) fn protect_input_file(&mut self, path: &std::path::Path) {
        self.protected_inputs.protect_file(path);
    }

    /// Attach the session's action trail, or leave it off.
    ///
    /// Off is the default and the only state most runs are ever in; see
    /// [`crate::tui::action_trail`] for what the trail records and, more to
    /// the point, what it deliberately does not.
    pub fn set_action_trail(&mut self, trail: Option<Arc<action_trail::ActionTrail>>) {
        self.action_trail = trail;
    }

    /// The session's action trail, when one is attached.
    #[must_use]
    pub fn action_trail(&self) -> Option<&Arc<action_trail::ActionTrail>> {
        self.action_trail.as_ref()
    }

    /// Record one state-changing action, if a trail is attached.
    ///
    /// The single door every action goes through, so the "is a trail
    /// attached" test and the fail-open handling exist once. A caller that
    /// reached [`ActionTrail::record`] directly would be a caller free to
    /// forget the status message.
    ///
    /// # Arguments
    ///
    /// * `action` — the fixed vocabulary term, see
    ///   [`action_trail::ActionRecord::action`].
    /// * `target` — the capture path, filter text or export destination.
    /// * `format` — the export format, empty for everything else.
    /// * `outcome` — `ok`, `failed` or `refused`.
    /// * `error` — the reason, empty when there is none.
    ///
    /// # Side effects
    ///
    /// Appends to the trail file. When the write FAILS the run continues and
    /// the status line is overwritten with the reason, which is the fail-open
    /// decision recorded in [`crate::tui::action_trail`]: the operator may be
    /// holding a live capture that exists nowhere else, and stopping the TUI
    /// to protect the record of the evidence would destroy the evidence.
    pub(crate) fn record_action(
        &mut self,
        action: &str,
        target: &str,
        format: &str,
        outcome: &str,
        error: &str,
    ) {
        let Some(trail) = self.action_trail.clone() else {
            return;
        };
        if let Some(warning) = trail.record(&action_trail::ActionRecord {
            action,
            target,
            format,
            outcome,
            error,
        }) {
            self.set_status_error(warning);
        }
    }

    /// Drop the active filter and record that it was dropped.
    ///
    /// One method for four call sites -- the filter popup's empty-fields
    /// apply, its F9, and the F9 binding in both the call list and the call
    /// flow. Each of those cleared the same two fields itself, and a trail
    /// entry written at three of the four would be a trail that reported the
    /// last narrowing as still in force for whichever way the operator
    /// actually used.
    ///
    /// Call it LAST at a site that also clears `status_error`: a failed trail
    /// write replaces the status line with its warning, and clearing the
    /// status afterwards would erase the one notice the operator gets.
    ///
    /// # Side effects
    ///
    /// Appends a `filter_cleared` record when a trail is attached, and may
    /// overwrite the status line when that append fails.
    pub(crate) fn clear_active_filter(&mut self) {
        self.active_filter = None;
        self.active_filter_text.clear();
        self.active_filter_summary = None;
        self.active_time_after = None;
        self.active_time_before = None;
        self.record_action("filter_cleared", "", "", "ok", "");
    }

    /// Show `msg` on the status line as an error: something did not happen
    /// and the operator should know. Information is written to `status_error`
    /// directly.
    pub(crate) fn set_status_error(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.status_alert = Some(msg.clone());
        self.status_error = Some(msg);
    }

    /// Whether the message on the status line now was raised as an error.
    pub(crate) fn status_is_error(&self) -> bool {
        self.status_error.is_some() && self.status_error == self.status_alert
    }

    /// Set the capture mode label (`mode`) displayed in the status bar.
    pub fn set_capture_mode(&mut self, mode: String) {
        self.capture_mode = mode;
    }

    /// Set the BPF filter string (`filter`) displayed in the status bar, and
    /// whether it is the auto-generated live default (`generated`) so the status
    /// line can summarize the default instead of drawing its full expression.
    pub fn set_bpf_filter(&mut self, filter: String, generated: bool) {
        self.bpf_filter = filter;
        self.bpf_filter_generated = generated;
    }

    /// Wire the runtime BPF-filter reconfigure control and outcome channel.
    /// Both `Some` (a single/fanout live capture) or both `None`.
    pub fn set_reconfigure(
        &mut self,
        control: Option<std::sync::Arc<crate::capture::reconfigure::FilterControl>>,
        outcomes: Option<
            crossbeam_channel::Receiver<crate::capture::reconfigure::FilterApplyOutcome>,
        >,
    ) {
        self.reconfigure_control = control;
        self.reconfigure_outcomes = outcomes;
    }

    /// Whether this session can re-apply the capture filter at runtime — true
    /// only for a single/fanout live capture. The editor uses it to apply on
    /// `Enter` rather than merely validate.
    pub(in crate::tui) fn can_reapply_filter(&self) -> bool {
        self.reconfigure_control.is_some()
    }

    /// Stamp a request to re-apply `filter` on the shared control and remember
    /// it as pending, so the matching outcome can promote it to `bpf_filter`.
    /// A no-op (returns false) when this session cannot re-apply.
    pub(in crate::tui) fn request_filter_reapply(&mut self, filter: String) -> bool {
        let Some(control) = self.reconfigure_control.as_ref() else {
            return false;
        };
        let generation = control.request(filter.clone());
        self.bpf_pending = Some((generation, filter));
        true
    }

    /// Drain filter-install outcomes reported by the capture loop(s). On the
    /// outcome that matches the pending request, promote the applied filter to
    /// `bpf_filter` (so further edits append to it) and report on the status
    /// line, or report the rejection and leave the running filter unchanged.
    ///
    /// # Side effects
    /// Consumes queued outcomes; may set `bpf_filter`, `status_error`, clear
    /// `bpf_pending`, and reset the editor when an apply lands.
    pub(in crate::tui) fn drain_filter_outcomes(&mut self) {
        use crate::capture::reconfigure::FilterApplyOutcome;
        let Some(rx) = self.reconfigure_outcomes.as_ref() else {
            return;
        };
        // Snapshot the queued outcomes first, then act — try_recv borrows the
        // receiver, and acting needs `&mut self`.
        let mut outcomes = Vec::new();
        while let Ok(outcome) = rx.try_recv() {
            outcomes.push(outcome);
        }
        for outcome in outcomes {
            match outcome {
                FilterApplyOutcome::Applied { generation } => {
                    if let Some((pending_gen, filter)) = self.bpf_pending.take() {
                        if pending_gen == generation {
                            self.bpf_filter = filter;
                            self.bpf_filter_generated = false;
                            self.bpf_editor = bpf_editor::BpfEditor::new();
                            self.status_error =
                                Some("filter changed; applies to new packets".to_string());
                        } else {
                            // A stale/duplicate outcome (another socket, or an
                            // older generation): keep waiting for our own.
                            self.bpf_pending = Some((pending_gen, filter));
                        }
                    }
                }
                FilterApplyOutcome::Rejected { generation, error } => {
                    if let Some((pending_gen, _)) = self.bpf_pending
                        && pending_gen == generation
                    {
                        self.bpf_pending = None;
                        self.set_status_error(format!("filter rejected: {error}"));
                    }
                }
            }
        }
    }

    /// Mark data as freshly updated: resets the adaptive refresh timer so
    /// `poll_timeout` returns the active (fast) interval.
    pub fn mark_data_updated(&mut self) {
        self.last_data_update = Instant::now();
    }

    /// Drain completion messages pushed by detached workers into the status
    /// line — one per tick, so consecutive results each get a visible frame.
    ///
    /// # Side effects
    ///
    /// Locks the `async_messages` mutex briefly; when the queue is
    /// non-empty, removes its first entry and overwrites `status_error`
    /// with it.
    pub(crate) fn drain_async_messages(&mut self) {
        let next = {
            let mut queue = self.async_messages.lock();
            (!queue.is_empty()).then(|| queue.remove(0))
        };
        if let Some(msg) = next {
            self.show_status(msg);
        }
    }

    /// Put `msg` on the status line with the severity it carries.
    pub(crate) fn show_status(&mut self, msg: StatusMessage) {
        if msg.is_error {
            self.set_status_error(msg.text);
        } else {
            self.status_error = Some(msg.text);
        }
    }

    /// Execute a playback request deferred by one tick (the "Decoding…"
    /// frame has painted by the time this runs): lazy player init, decode/
    /// resample, and the plugin play call.
    ///
    /// No-op unless `pending_audio_play` is set (it is always cleared).
    ///
    /// # Side effects
    ///
    /// Lazily constructs `audio_player` on first use; on init failure
    /// caches the message in `audio_init_error` so later presses don't
    /// retry. Takes a read lock on the stream store, may block on decode/
    /// resample plus the audio backend, and writes the outcome (played /
    /// error / "Stream not found") into `status_error`.
    #[cfg(feature = "audio")]
    pub(crate) fn run_pending_audio(&mut self) {
        if !self.pending_audio_play {
            return;
        }
        self.pending_audio_play = false;

        if self.audio_player.is_none() {
            match crate::rtp::playback::AudioPlayer::new() {
                Ok(player) => self.audio_player = Some(player),
                Err(e) => {
                    let msg = format!("Audio init failed: {e}");
                    self.set_status_error(msg.clone());
                    self.audio_init_error = Some(msg);
                    return;
                }
            }
        }

        if let Some(player) = &self.audio_player
            && let View::StreamDetail(ref key) = self.current_view
        {
            let result = {
                let store = self.stream_store.read();
                store.get(key).map(|stream| player.play_stream(stream))
            };
            match result {
                Some(Ok(msg)) => self.status_error = Some(msg),
                Some(Err(e)) => self.set_status_error(format!("Playback error: {e}")),
                None => self.set_status_error(
                    "Stream not found: it is no longer in memory. Esc returns to the stream list.",
                ),
            }
        }
    }

    /// No-op without the audio feature so callers stay cfg-free.
    #[cfg(not(feature = "audio"))]
    pub(crate) fn run_pending_audio(&mut self) {}

    /// Execute a save the dialog deferred by one tick (the "Saving…" frame
    /// has painted by the time this runs, right after the draw).
    ///
    /// No-op when no save is pending (`pending_save` is always taken).
    ///
    /// # Side effects
    ///
    /// Dispatches to the format-specific writer, which takes store read
    /// locks and performs blocking file I/O; the result message (success
    /// or failure) is written into `status_error`.
    pub(crate) fn run_pending_save(&mut self) {
        let Some(pending) = self.pending_save.take() else {
            return;
        };
        let path = pending.path;
        // The save dialog takes a free-form path, and the capture on screen is
        // the obvious name to type. Every writer below creates-or-truncates, so
        // this is checked before dispatch, not inside each of the eleven
        // formats — a guard in ten of eleven places is not a guard.
        if let Err(msg) = self
            .protected_inputs
            .check(std::path::Path::new(&path), "Save to", false)
        {
            // Recorded, not skipped. "The operator tried to write over the
            // capture they were reading" is exactly what a review is looking
            // for, and a trail holding only what succeeded answers the
            // opposite question.
            self.set_status_error(msg.clone());
            // AFTER the status line is set, never before: a failed trail write
            // replaces the status message with its own warning, and doing this
            // the other way round would overwrite the one notice the operator
            // gets that the trail is now incomplete.
            self.record_action("export", &path, pending.format.extension(), "refused", &msg);
            return;
        }
        let msg = match pending.format {
            SaveFormat::Pcap => save_to_pcap_path(self, &path, false),
            SaveFormat::PcapNg => save_to_pcap_path(self, &path, true),
            SaveFormat::PcapNgAudio => save::save_with_audio(self, &path),
            SaveFormat::Txt => save_to_txt_path(self, &path),
            SaveFormat::Json => save_to_json_path(self, &path),
            SaveFormat::Ndjson => save_to_ndjson_path(self, &path),
            SaveFormat::Csv => save_to_csv_path(self, &path),
            SaveFormat::Html => save_to_mermaid_path(self, &path),
            SaveFormat::Markdown => save_to_markdown_path(self, &path),
            SaveFormat::Wav => save_to_wav_path(self, &path),
            SaveFormat::SippXml => save_to_sipp_path(self, &path),
            SaveFormat::RtpJson => save_to_rtp_json_path(self, &path),
            SaveFormat::Notes => save_to_notes_path(self, &path),
        };
        // The one choke point every one of the eleven formats passes through,
        // which is why the trail is written here and not in each writer: a
        // record in ten of eleven places is not a record.
        let outcome = save::export_outcome(&msg);
        // The trail's own ok/failed rule decides the color too, so the status
        // line and the record can never disagree about whether it worked.
        if outcome == "ok" {
            self.status_error = Some(msg.clone());
        } else {
            self.set_status_error(msg.clone());
        }
        // After the status line, for the reason given in the refused branch
        // above.
        self.record_action(
            "export",
            &path,
            pending.format.extension(),
            outcome,
            if outcome == "ok" { "" } else { &msg },
        );
    }

    /// sngrep mode: the ladder row (raw index) of the message Space selected
    /// for a compare, when the ladder shows it. `None` outside sngrep mode.
    pub(in crate::tui) fn sngrep_marked_raw(&self, view_cid: &str) -> Option<usize> {
        let (cid, idx) = self
            .flow
            .diff_selected
            .as_ref()
            .filter(|_| self.theme.sngrep)?;
        if !self.flow.ladder.index_map.is_empty() {
            return self
                .flow
                .ladder
                .index_map
                .iter()
                .position(|(c, i)| c == cid && i == idx);
        }
        // A transaction filter renumbers the rows; its index is not a row.
        (cid == view_cid && self.flow.transaction_filter.is_none()).then_some(*idx)
    }

    /// Open the session with these `[display]` preferences.
    pub(crate) fn apply_display_prefs(&mut self, prefs: DisplayPrefs) {
        self.flow.fold = prefs.fold;
        self.call_list.autoscroll = prefs.autoscroll;
        self.sdp_display_mode = prefs.sdp_display;
        self.color_mode = prefs.color_mode;
        self.flow.extended = prefs.extended_flow;
    }

    /// Reset all per-call transient state when entering a call flow view.
    /// Scroll, selection, fold expansion, marks and diff selection are all
    /// positions within ONE dialog's ladder; carrying them into another
    /// dialog would highlight/expand arbitrary rows there. Display settings
    /// (timestamp mode, SDP mode, colors, split) are app-global and persist.
    pub(crate) fn reset_call_flow_view_state(&mut self) {
        self.flow.scroll = 0;
        self.flow.selected = 0;
        self.flow.detail_scroll = 0;
        self.flow.transaction_filter = None;
        self.flow.cached_msg_count = 0;
        self.flow.cached_rtp_bar_indices.clear();
        self.flow.cached_raw_indices.clear();
        self.flow.fold_expanded.clear();
        self.flow.mark_index = None;
        self.flow.diff_selected = None;
        self.flow.merged_calls.clear();
        self.flow.sdp_only = false;
    }

    /// Keep the relay-statistics view's answer current (ST8).
    ///
    /// Absorbs a worker's reply (discarding one for a mode or call the user has
    /// since left), then kicks off a new ask when the view's `(call_id, mode)`
    /// is neither what is shown nor what is in flight. The ask runs on a worker
    /// thread, so this never blocks the loop.
    fn drive_relay_stats(&mut self) {
        let want = match &self.current_view {
            View::RelayStats { call_id, mode } => (call_id.clone(), *mode),
            _ => return,
        };
        if want.1.is_sessions() {
            self.drive_relay_sessions(want.0.as_deref(), want.1);
            return;
        }
        // Take any finished reply by value first, so the body can mutate the
        // cache without the receiver's borrow still being live.
        let received = self
            .relay_stats
            .rx
            .as_ref()
            .and_then(|rx| rx.try_recv().ok());
        if let Some(reply) = received {
            // A reply for what we are still showing lands; one for a mode/call
            // the user left is dropped, its header would be wrong.
            if reply.key == want {
                self.relay_stats.text = reply.text;
            }
            self.relay_stats.showing = Some(reply.key);
            self.relay_stats.pending = None;
            self.relay_stats.rx = None;
        }
        // C5: a set poll interval forces a re-ask of the COUNTERS once it
        // elapses, so the header's `polled every Ns` stays honest. Names and
        // compare are one-shot; only the counters view polls.
        if want.1 == RelayStatsMode::Counters
            && self.relay_stats.pending.is_none()
            && relay_stats::poll_due(
                self.relay_stats_asked_at,
                std::time::Instant::now(),
                self.relay_stats_interval,
            )
        {
            self.relay_stats.showing = None;
        }
        let up_to_date = self.relay_stats.showing.as_ref() == Some(&want)
            || self.relay_stats.pending.as_ref() == Some(&want);
        if !up_to_date {
            self.start_relay_stats_ask(want);
        }
    }

    /// Drive the relay sessions view (SG2): take a finished snapshot, start
    /// the next when one is due or a scan was asked for, and compose the text
    /// the render pass shows.
    ///
    /// Runs only while a sessions mode is open, so nothing is asked while the
    /// view is closed. The snapshot runs on a worker; this thread only reads
    /// the stores.
    fn drive_relay_sessions(&mut self, call_id: Option<&str>, mode: RelayStatsMode) {
        let now = std::time::Instant::now();
        // The store is read only while a snapshot is in flight: a landed one
        // samples the capture once, for its capture rate.
        if self.relay_sessions.pending() {
            // Dialogs before streams, the order every reader takes them in.
            let dialogs = self.dialog_store.read();
            let ss = self.stream_store.read();
            let counts = crate::output::query::relay_capture::counts_in(&ss);
            let sip = |c: &str| crate::output::query::relay_join::sip_parties(&dialogs, c);
            self.relay_sessions.absorb_rated(
                now,
                crate::relay::rate::monotonic_now(),
                Some(&counts),
                Some(&sip),
            );
        }
        let access = match &self.relay_query {
            relay_stats::RelayQueryState::Ready(a) => a.clone(),
            other => {
                // No relay or no permit: the ST-S4 refusal, and no thread.
                if let Some(text) = other.invocation_refusal() {
                    self.relay_stats.text = text;
                }
                return;
            }
        };
        let due = relay_sessions::refresh_due(
            self.relay_sessions.asked_at,
            now,
            self.relay_stats_interval,
        );
        if !self.relay_sessions.pending() && (due || self.relay_sessions.scan_requested) {
            let selected = match mode {
                RelayStatsMode::Sessions => self.relay_sessions.selected_call(),
                _ => call_id.map(str::to_string),
            };
            let scan = std::mem::take(&mut self.relay_sessions.scan_requested);
            let dialogs = Arc::clone(&self.dialog_store);
            let ended: Arc<dyn Fn(&str) -> bool + Send + Sync> = Arc::new(move |c: &str| {
                crate::output::query::relay_sessions::sip_saw_end(&dialogs.read(), c)
            });
            let sdp_dialogs = Arc::clone(&self.dialog_store);
            let sdp_of: crate::relay::engines::SdpLookup = Arc::new(move |c: &str| {
                crate::relay::engines::call_sightings(&sdp_dialogs.read(), c)
            });
            // The one cap rule, from `--relay-holdings-max`. Its parser
            // refuses 0, so the refusal is only reachable from an access
            // built by hand; the view then says so and asks nothing.
            let cap = match crate::relay::scan_cap::scan_cap(None, access.holdings_max) {
                Ok(cap) => cap,
                Err(e) => {
                    self.relay_stats.text = format!("--relay-holdings-max: {e}\n");
                    return;
                }
            };
            self.relay_sessions.rx = Some(relay_sessions::spawn_snapshot_for(
                access, selected, scan, cap, ended, sdp_of,
            ));
            self.relay_sessions.asked_at = Some(now);
        }
        self.relay_stats.text = match (mode, call_id) {
            (RelayStatsMode::SessionCall, Some(cid)) => {
                relay_sessions::compose_call(&self.relay_sessions, cid)
            }
            (RelayStatsMode::SessionCompare, Some(cid)) => {
                let call = self
                    .relay_sessions
                    .answered
                    .as_ref()
                    .and_then(|s| s.calls.iter().find(|c| c.call_id == cid));
                match call {
                    Some(call) => {
                        let ss = self.stream_store.read();
                        relay_sessions::compose_socket_compare(call, &|addr, port, way| {
                            crate::output::query::relay_capture::captured_on(
                                ss.iter(),
                                cid,
                                addr,
                                port,
                                way,
                            )
                        })
                    }
                    None => relay_sessions::compose_call(&self.relay_sessions, cid),
                }
            }
            _ => relay_sessions::compose_list(&self.relay_sessions, now),
        };
    }

    /// Drive the TFPS-observe view's off-thread ask: absorb a finished reply,
    /// and spawn a fresh one when the shown facet no longer matches the view's.
    ///
    /// Separate from `sync_caches` for the same reason `drive_relay_stats` is:
    /// the worker mutates `self` while `sync_caches` holds a store read guard.
    fn drive_tfps(&mut self) {
        let want = match &self.current_view {
            View::TfpsObserve { mode } => *mode,
            _ => return,
        };
        // Take a finished reply by value first, then mutate the cache.
        let received = self.tfps.rx.as_ref().and_then(|rx| rx.try_recv().ok());
        if let Some(reply) = received {
            // A reply for the facet the user left is dropped; its header would
            // be wrong.
            if reply.mode == want {
                self.tfps.text = reply.text;
            }
            self.tfps.showing = Some(reply.mode);
            self.tfps.pending = None;
            self.tfps.rx = None;
        }
        let up_to_date = self.tfps.showing == Some(want) || self.tfps.pending == Some(want);
        if !up_to_date {
            self.tfps.pending = Some(want);
            self.tfps.rx = Some(crate::tui::tfps_observe::spawn_tfps_ask(
                self.tfps_access.clone(),
                want,
            ));
        }
    }

    /// Start one relay-stats ask for `want`: render the invocation refusal
    /// directly when the run cannot ask (no thread), else compute this capture's
    /// side of a comparison and spawn the worker that transmits.
    fn start_relay_stats_ask(&mut self, want: (Option<String>, RelayStatsMode)) {
        let access = match &self.relay_query {
            relay_stats::RelayQueryState::Ready(a) => a.clone(),
            other => {
                // No relay or no permit: the ST-S4 invocation refusal, told
                // apart, and no thread. Marked `showing` so it is not re-asked.
                if let Some(text) = other.invocation_refusal() {
                    self.relay_stats.text = text;
                }
                self.relay_stats.showing = Some(want);
                self.relay_stats.pending = None;
                self.relay_stats.rx = None;
                return;
            }
        };
        let (call_id, mode) = &want;
        // sipnab's own side of a comparison: a call with no linked stream is
        // ABSENT, not a measured zero (ST9).
        let sipnab_side = if *mode == RelayStatsMode::Compare {
            call_id.as_ref().and_then(|cid| {
                let ss = self.stream_store.read();
                ss.streams_for(cid)
                    .next()
                    .is_some()
                    .then(|| ss.measured_packet_count_for(cid))
            })
        } else {
            None
        };
        let origin = relay_stats::fetch_origin(self.relay_stats_interval);
        self.relay_stats.text = "asking the relay…".to_string();
        self.relay_stats.pending = Some(want.clone());
        self.relay_stats_asked_at = Some(std::time::Instant::now());
        // The call's evidence (its ng offers and SDP), read here on the UI
        // thread, chooses its engine when an engine rule is configured.
        let sightings = call_id.as_deref().map_or_else(Default::default, |cid| {
            crate::relay::engines::call_sightings(&self.dialog_store.read(), cid)
        });
        self.relay_stats.rx = Some(relay_stats::spawn_ask(
            access,
            want,
            sipnab_side,
            origin,
            sightings,
        ));
    }

    /// Refresh the store-derived caches and apply sticky-bottom autoscroll.
    /// Called from the event-loop tick before each render (the only writer
    /// besides [`Self::apply_render_feedback`]), so the render pass itself
    /// stays free of state writes.
    ///
    /// The displayed dialog list (filter + search + sort) is derived AT
    /// MOST once here and cached in [`DisplayedCache`], keyed on the store
    /// generation plus every view input that affects it — the status-bar
    /// count, autoscroll and the render pass all reuse it, and while
    /// nothing changed it survives across ticks untouched.
    ///
    /// Uses `try_read()`: on lock contention the caches simply keep their
    /// previous values until the next tick, matching the render pass's
    /// skip-on-contention behavior.
    ///
    /// # Side effects
    ///
    /// * Takes non-blocking (`try_read`) read locks on the dialog store
    ///   and, per view, the stream store — never a write lock, never
    ///   blocking.
    /// * Rebuilds, at most once per churn floor: the quality-dashboard
    ///   snapshot, the displayed dialog-ID cache (`displayed`), the
    ///   displayed stream-key cache (`stream_displayed`), the statistics
    ///   text (`stats`), and the call-flow ladder layout
    ///   (`flow.ladder`) — each keyed on store generations plus the view
    ///   inputs that shape it; changed user inputs bypass the floor.
    /// * Updates `cached_dialog_count` / `cached_displayed_count`, clamps
    ///   the call-list and dashboard selections to the shrunk lists, and
    ///   applies sticky-bottom autoscroll (updating
    ///   `last_rendered_dialog_rows`).
    /// * Marks each rebuilt cache's `ChurnFloor`.
    fn sync_caches(&mut self) {
        self.sync_dashboard();

        // A handle of its own, so the read guard borrows it rather than
        // `self` and every cache below can be written while it is held.
        let dialog_store = Arc::clone(&self.dialog_store);
        let Some(store) = dialog_store.try_read() else {
            return;
        };
        self.cached_dialog_count = store.len();
        self.cached_dropped_by_method = store.total_messages_dropped_by_method();

        self.sync_displayed_dialogs(&store);
        self.cached_displayed_count = self.displayed.ids.len();
        if self.current_view == View::CallList {
            self.autoscroll_call_list();
        }
        self.sync_stream_list(&store);
        self.sync_text_views(&store);
        self.sync_ladder(&store);
        self.sync_flow_correlation(&store);
    }

    /// The call flow's correlation summary for the status line. Rebuilt at
    /// once for a different call, so opening a call never shows the last
    /// call's legs; for the same call, when the store changed and the floor
    /// allows, because its other leg can arrive while the view is open.
    fn sync_flow_correlation(&mut self, store: &DialogStore) {
        let View::CallFlow(ref cid) = self.current_view else {
            return;
        };
        let c = &mut self.flow_correlation;
        if c.key.as_ref().is_some_and(|(k, _)| k != cid) {
            c.key = None;
        }
        refresh_text(
            TextCacheParts {
                key: &mut c.key,
                text: &mut c.text,
                floor: &mut c.floor,
            },
            (cid.clone(), store.generation()),
            || call_flow::correlation::summary(store, cid),
        );
    }

    /// Quality dashboard: rebuild the snapshot outside the render pass
    /// (render is read-only under the skip-tick contract). try_read so
    /// a write-saturated capture skips the refresh, not the frame.
    fn sync_dashboard(&mut self) {
        if !matches!(self.current_view, View::QualityDashboard) {
            return;
        }
        let Some(ss) = self.stream_store.try_read() else {
            return;
        };
        let g = ss.generation();
        // First snapshot immediately; churn refreshes at the floor.
        let force = self.dashboard_snapshot.is_none();
        let stale = self.dashboard_generation != Some(g);
        if force || (stale && self.dashboard_floor.ready()) {
            let snap =
                dashboard::DashboardSnapshot::from_streams(&ss, self.declared_one_way_delay_ms);
            self.dashboard_selected = self
                .dashboard_selected
                .min(snap.rows.len().saturating_sub(1));
            self.dashboard_snapshot = Some(snap);
            self.dashboard_generation = Some(g);
            self.dashboard_floor.mark();
        }
    }

    /// The call list's view inputs (filter, time window, search, sort, `d`)
    /// as one [`call_list::DisplayQuery`], so every caller asks the same
    /// question. `capture_now` is left for the callee to read when needed.
    pub(in crate::tui) fn display_query(&self) -> call_list::DisplayQuery<'_> {
        call_list::DisplayQuery {
            filter: self.active_filter.as_ref(),
            after: self.active_time_after,
            before: self.active_time_before,
            search_query: &self.search_query,
            sort_column: self.call_list.sort_column(),
            sort_ascending: self.call_list.sort_ascending(),
            only_open: self.call_list.only_open,
            capture_now: None,
        }
    }

    /// The displayed dialog list (filter + search + sort), rebuilt when a
    /// user input changed, or at the churn floor when only the store did.
    fn sync_displayed_dialogs(&mut self, store: &DialogStore) {
        let inputs_fresh = self.displayed.key.as_ref().is_some_and(|k| {
            k.filter_text == self.active_filter_text
                && k.query == self.search_query
                && k.sort_column == self.call_list.sort_column()
                && k.sort_ascending == self.call_list.sort_ascending()
                && k.only_open == self.call_list.only_open
        });
        let data_fresh = self
            .displayed
            .key
            .as_ref()
            .is_some_and(|k| k.generation == store.generation());
        // Generation churn alone (busy capture) refreshes at most once per
        // CHURN_REBUILD_MIN — between refreshes the cached list serves
        // the frame, so cursor movement never waits on a filter+sort pass.
        // A changed user input (filter/search/sort) always rebuilds now.
        let churn_floored = inputs_fresh && !self.displayed.floor.ready();
        let fresh = inputs_fresh && data_fresh;
        if fresh || churn_floored {
            return;
        }
        // The capture's clock, read once per rebuild and kept with the list:
        // the `d` filter uses it here and the State cells on every frame.
        let capture_now = store.capture_now();
        self.displayed.capture_now = Some(capture_now);
        self.displayed.ids = call_list::displayed_dialogs_open(
            store,
            &call_list::DisplayQuery {
                capture_now: Some(capture_now),
                ..self.display_query()
            },
        )
        .iter()
        .map(|d| d.call_id.clone())
        .collect();
        self.displayed.key = Some(DisplayedKey {
            generation: store.generation(),
            filter_text: self.active_filter_text.clone(),
            query: self.search_query.clone(),
            sort_column: self.call_list.sort_column(),
            sort_ascending: self.call_list.sort_ascending(),
            only_open: self.call_list.only_open,
        });
        self.displayed.floor.mark();
    }

    /// Look at the calls the call list will draw in a table `height` lines
    /// high, for their marks and for the reason on status line 3. A call is
    /// looked at once per churn floor.
    pub(in crate::tui) fn refresh_call_marks(
        &mut self,
        dialogs: &DialogStore,
        streams: &StreamStore,
        height: u16,
    ) {
        if self.call_marks.floor.ready() {
            self.call_marks.by_call.clear();
            self.call_marks.floor.mark();
        }
        let capture = crate::rtp::diagnosis::CaptureMedia::of_store(streams);
        let ids = &self.displayed.ids;
        for id in &ids[self.call_list.window(height, ids.len())] {
            if self.call_marks.by_call.contains_key(id) {
                continue;
            }
            let Some(dialog) = dialogs.get(id) else {
                continue;
            };
            let audio: Vec<_> = streams.streams_for(id).collect();
            let mark = call_list::call_mark(dialog, &audio, capture, &self.alias_thresholds);
            self.call_marks.by_call.insert(id.clone(), mark);
        }
    }

    /// Autoscroll: sticky-bottom. When enabled and the selection already
    /// sits on the last row, newly arrived dialogs pull it to the new
    /// bottom; a selection elsewhere is never yanked.
    fn autoscroll_call_list(&mut self) {
        let displayed_len = self.displayed.ids.len();
        // A narrowed filter/search (or eviction) can strand the
        // selection past the new end; pull it back onto a real row.
        self.call_list.clamp_to(displayed_len);
        // sngrep mode: sngrep's autoscroll — while on, the cursor sits on
        // the newest dialog in the current sort order, wherever it was.
        if self.theme.sngrep {
            if self.call_list.autoscroll {
                match sngrep_mode::autoscroll_row(displayed_len, self.call_list.sort_ascending()) {
                    Some(0) => self.call_list.move_to_top(),
                    Some(_) => self.call_list.move_to_bottom(displayed_len),
                    None => {}
                }
            }
            self.last_rendered_dialog_rows = displayed_len;
            return;
        }
        if self.call_list.autoscroll
            && self.last_rendered_dialog_rows > 0
            && displayed_len > self.last_rendered_dialog_rows
            && self.call_list.selected() + 1 >= self.last_rendered_dialog_rows
        {
            self.call_list.move_to_bottom(displayed_len);
        }
        self.last_rendered_dialog_rows = displayed_len;
    }

    /// The Call-IDs the stream list shows streams of, when it is narrowed
    /// and `a` has not widened it.
    pub(in crate::tui) fn stream_list_effective_scope(&self) -> Option<&[String]> {
        if self.stream_list_show_all {
            None
        } else {
            self.stream_list_scope.as_deref()
        }
    }

    /// The call the stream list is narrowed to, for the status line and the
    /// empty-list text: its Call-ID, or how many calls a merged flow showed.
    pub(in crate::tui) fn stream_list_scope_label(&self) -> Option<String> {
        match self.stream_list_effective_scope()? {
            [one] => Some(one.clone()),
            many => Some(format!("{} calls", many.len())),
        }
    }

    /// Open the stream list narrowed to `scope`; Esc comes back to the view
    /// it was opened from (#482).
    pub(in crate::tui) fn open_stream_list_for(&mut self, scope: Vec<String>) {
        self.stream_list_return_view = Some(self.current_view.clone());
        self.stream_list_scope = Some(scope);
        self.stream_list_show_all = false;
        self.current_view = View::StreamList;
        self.restart_stream_list_rows();
    }

    /// Open the stream list over every stream; Esc goes to the call list.
    pub(in crate::tui) fn open_stream_list_unscoped(&mut self) {
        self.forget_stream_list_scope();
        self.current_view = View::StreamList;
        self.restart_stream_list_rows();
    }

    /// Leave the stream list for the view it was opened from.
    pub(in crate::tui) fn close_stream_list(&mut self) {
        self.current_view = self
            .stream_list_return_view
            .take()
            .unwrap_or(View::CallList);
        self.forget_stream_list_scope();
    }

    /// `a`: switch a narrowed list between its call's streams and every
    /// stream. `false` when the list is not narrowed.
    pub(in crate::tui) fn toggle_stream_list_scope(&mut self) -> bool {
        if self.stream_list_scope.is_none() {
            return false;
        }
        self.stream_list_show_all = !self.stream_list_show_all;
        self.restart_stream_list_rows();
        true
    }

    /// Drop the narrowing and the return view, so a later visit starts
    /// unscoped.
    pub(in crate::tui) fn forget_stream_list_scope(&mut self) {
        self.stream_list_return_view = None;
        self.stream_list_scope = None;
        self.stream_list_show_all = false;
    }

    /// Select the first row and drop the derived rows, so the next sync
    /// rebuilds them and no key acts on the previous list's rows meanwhile.
    fn restart_stream_list_rows(&mut self) {
        self.stream_list.move_to_top();
        self.stream_displayed.key = None;
        self.stream_displayed.keys.clear();
        self.stream_displayed.unattributed = 0;
    }

    /// Stream-list rows (search + filter + sort): derived here at most once
    /// per churn floor. The render and every navigation clamp
    /// previously re-filtered the whole stream store — under a
    /// BLOCKING read — on each keypress.
    fn sync_stream_list(&mut self, store: &DialogStore) {
        if self.current_view != View::StreamList {
            return;
        }
        let Some(ss) = self.stream_store.try_read() else {
            return;
        };
        // The display filter matches through the associated dialog,
        // so dialog churn reshapes the list only when a filter is on.
        let dialog_generation = self.active_filter.as_ref().map(|_| store.generation());
        // The narrowing `r` sets is not part of the key: every change to it
        // goes through `restart_stream_list_rows`, which drops the key, so
        // the next sync rebuilds whatever the churn floor says.
        let scope: Option<Vec<String>> = self.stream_list_effective_scope().map(<[String]>::to_vec);
        let scope = scope.as_deref();
        let sort = self.stream_list.sort();
        let inputs_fresh = self.stream_displayed.key.as_ref().is_some_and(|k| {
            k.filter_text == self.active_filter_text
                && k.query == self.search_query
                && k.sort == sort
        });
        let data_fresh = self.stream_displayed.key.as_ref().is_some_and(|k| {
            k.stream_generation == ss.generation() && k.dialog_generation == dialog_generation
        });
        let churn_floored = inputs_fresh && !self.stream_displayed.floor.ready();
        let fresh = inputs_fresh && data_fresh;
        if fresh || churn_floored {
            return;
        }
        // Narrowed by `r` from a call flow: the streams sipnab linked to the
        // flow's calls, the rule the ladder's codec labels use
        // (`StreamStore::streams_for`).
        let in_scope = |s: &&crate::rtp::stream::RtpStream| {
            scope.is_none_or(|calls| {
                s.associated_dialog
                    .as_deref()
                    .is_some_and(|d| calls.iter().any(|c| c == d))
            })
        };
        self.stream_displayed.unattributed = if scope.is_some() {
            ss.iter().filter(|s| s.associated_dialog.is_none()).count()
        } else {
            0
        };
        let mut rows = stream_list::displayed_streams(
            ss.iter().filter(in_scope),
            Some(store),
            self.active_filter.as_ref(),
            &self.search_query,
            crate::rtp::quality::MosDelay::of_run(self.declared_one_way_delay_ms, &ss),
        );
        stream_list::sort_streams(&mut rows, sort.0, sort.1, &self.quality_bands);
        let keys: Vec<_> = rows.iter().map(|s| s.key.clone()).collect();
        let shown = std::mem::replace(&mut self.stream_displayed.keys, keys);
        // In a list the user sorted, new packets move the rows: the selection
        // moves with its stream. A changed search, filter or order has its
        // own rule for the selection.
        if inputs_fresh
            && sort != (stream_list::StreamSort::Arrival, false)
            && let Some(selected) = shown.get(self.stream_list.selected())
            && let Some(row) = self
                .stream_displayed
                .keys
                .iter()
                .position(|k| k == selected)
        {
            self.stream_list.select(row);
        }
        self.stream_displayed.key = Some(StreamDisplayedKey {
            stream_generation: ss.generation(),
            dialog_generation,
            filter_text: self.active_filter_text.clone(),
            query: self.search_query.clone(),
            sort,
        });
        self.stream_displayed.floor.mark();
    }

    /// The pre-rendered text of the full-store aggregate views, each cached
    /// across ticks and keyed on the store generations it reads.
    fn sync_text_views(&mut self, store: &DialogStore) {
        // Statistics text: a full-store aggregation, previously recomputed
        // on every frame while the view was open.
        if self.current_view == View::Statistics
            && let Some(ss) = self.stream_store.try_read()
        {
            let c = &mut self.stats;
            refresh_text(
                TextCacheParts {
                    key: &mut c.key,
                    text: &mut c.text,
                    floor: &mut c.floor,
                },
                (store.generation(), ss.generation()),
                || render::statistics_text(store, &ss),
            );
        }

        // Talkers ranking: a full-store aggregation like the statistics text,
        // and cached for the same reason. Dialog-derived only, so it needs no
        // stream store and keys on the dialog generation alone.
        if self.current_view == View::Talkers {
            let c = &mut self.talkers;
            refresh_text(
                TextCacheParts {
                    key: &mut c.key,
                    text: &mut c.text,
                    floor: &mut c.floor,
                },
                store.generation(),
                || render::talkers_text(store),
            );
        }

        // Call-volume histogram: a full-store bucketing like the talkers
        // ranking — dialog-derived, so it keys on the dialog generation alone.
        if self.current_view == View::CallVolume {
            let c = &mut self.call_volume;
            refresh_text(
                TextCacheParts {
                    key: &mut c.key,
                    text: &mut c.text,
                    floor: &mut c.floor,
                },
                store.generation(),
                || render::volume_histogram_text(store, render::VOLUME_BUCKET_SECONDS),
            );
        }

        // Carrier metrics table: a full-store aggregation that also grounds MOS
        // off the streams, so it reads both stores and keys on both generations.
        if self.current_view == View::CarrierMetrics
            && let Some(ss) = self.stream_store.try_read()
        {
            let c = &mut self.carrier_metrics;
            refresh_text(
                TextCacheParts {
                    key: &mut c.key,
                    text: &mut c.text,
                    floor: &mut c.floor,
                },
                (store.generation(), ss.generation()),
                || render::carrier_metrics_text(store, &ss),
            );
        }

        self.sync_endpoint(store);
    }

    /// Endpoint rollup: a full-store scan like the carrier metrics, keyed on
    /// both generations PLUS the endpoint identity, because the view is
    /// parameterized.
    fn sync_endpoint(&mut self, store: &DialogStore) {
        // The address is lifted out of the view first so the match borrow is
        // released before `self.endpoint` is written.
        let View::EndpointRollup { ref ip } = self.current_view else {
            return;
        };
        let ip = ip.clone();
        let Some(ss) = self.stream_store.try_read() else {
            return;
        };
        let key = (ip.clone(), store.generation(), ss.generation());
        let c = &mut self.endpoint;
        refresh_text(
            TextCacheParts {
                key: &mut c.key,
                text: &mut c.text,
                floor: &mut c.floor,
            },
            key,
            || match ip.parse::<std::net::IpAddr>() {
                Ok(addr) => {
                    render::endpoint_text(store, &ss, &crate::sip::endpoint::Selector::Ip(addr))
                }
                Err(_) => format!("Endpoint {ip}\n\n  (not a valid address)\n"),
            },
        );
    }

    /// CallFlow ladder cache (WS4.3c): the theme-free layout half is
    /// derived at most once here, keyed on everything that shapes it
    /// ([`LadderKey`]); the render pass only re-styles the cached rows.
    fn sync_ladder(&mut self, store: &DialogStore) {
        let View::CallFlow(ref view_cid) = self.current_view else {
            return;
        };
        let cid = view_cid.clone();

        let media_rev = self.sync_ladder_streams(store, &cid);
        let key = LadderKey {
            call_id: cid.clone(),
            source: self.ladder_source(store, &cid),
            transaction_filter: self.flow.transaction_filter.clone(),
            sdp_mode: self.sdp_display_mode,
            ts_mode: self.timestamp_mode,
            show_rtp: self.flow.show_rtp,
            name_mode: self.name_mode,
            resolver_generation: self.resolver.generation(),
            media_rev,
            fold_expanded: self.flow.fold_expanded.clone(),
            merged_calls: self.flow.merged_calls.clone(),
            sngrep_view: (self.flow.sdp_only, self.flow.only_media, self.flow.split),
        };
        if self.flow.ladder.key.as_ref() == Some(&key) {
            return;
        }
        // Provenance travels with the layout: cleared here, filled
        // by the merged/extended branches that interleave dialogs.
        self.flow.ladder.index_map.clear();
        let (participants, rows) = if !self.flow.merged_calls.is_empty() {
            self.merged_ladder(store)
        } else if self.flow.extended {
            self.extended_ladder(store, &cid)
        } else {
            self.dialog_ladder(store, &cid)
        };
        let (participants, rows) = self.sngrep_ladder(store, &cid, participants, rows);
        self.flow.ladder.participants = participants;
        self.flow.ladder.rows = rows;
        self.flow.ladder.key = Some(self.ladder_key_after_sngrep(key));
        self.flow.ladder.churn.mark();
    }

    /// sngrep mode's ladder views: `D` keeps the messages with SDP (and
    /// turns itself off when the call has none, as sngrep does), `M` keeps
    /// only the media arrows, `s` merges the columns of one host. Rows keep
    /// their `raw_index`, so selection and drill-down resolve as before.
    fn sngrep_ladder(
        &mut self,
        store: &DialogStore,
        cid: &str,
        participants: Vec<call_flow::Participant>,
        rows: Vec<call_flow::LayoutRow>,
    ) -> (Vec<call_flow::Participant>, Vec<call_flow::LayoutRow>) {
        if !self.theme.sngrep {
            return (participants, rows);
        }
        let (sdp_only, only_media) = (self.flow.sdp_only, self.flow.only_media);
        let rows = if sdp_only || only_media {
            let has_sdp = |raw: usize| {
                render::row_message(self, store, cid, raw).is_some_and(|m| m.sdp().is_some())
            };
            let any_sdp = rows.iter().any(|r| {
                matches!(r.kind, call_flow::prepare::RowKind::Message { .. })
                    && r.raw_index.is_some_and(has_sdp)
            });
            let keep =
                sngrep_mode::filter_rows(rows.clone(), sdp_only && any_sdp, only_media, has_sdp);
            if sdp_only && !any_sdp {
                self.flow.sdp_only = false;
            }
            keep
        } else {
            rows
        };
        if !self.flow.split {
            let resolver = self.resolver.clone();
            let mode = self.name_mode;
            sngrep_mode::compress_participants(participants, rows, |host| {
                match host.parse::<std::net::IpAddr>() {
                    Ok(ip) => resolver.label_ip(ip, mode),
                    Err(_) => host.to_string(),
                }
            })
        } else {
            (participants, rows)
        }
    }

    /// The ladder key as it stands after [`Self::sngrep_ladder`], which may
    /// switch `D` off for a call without SDP.
    fn ladder_key_after_sngrep(&self, mut key: LadderKey) -> LadderKey {
        key.sngrep_view = (self.flow.sdp_only, self.flow.only_media, self.flow.split);
        key
    }

    /// The RTP streams of the dialogs the view shows feed the layout while
    /// the RTP display is on (#495). They are rescanned at once when the
    /// view's scope changes (another dialog, the extended or merged view),
    /// and otherwise at most once per churn floor, so packet counts follow
    /// the store although per-packet updates do not move its generation.
    ///
    /// Returns the media revision for the ladder key; `None` when the view
    /// draws no RTP, so stream churn cannot force a relayout.
    fn sync_ladder_streams(&mut self, store: &DialogStore, cid: &str) -> Option<u64> {
        if !self.flow.show_rtp {
            self.flow.ladder.streams_scope = None;
            return None;
        }
        let scope = MediaScope {
            call_id: cid.to_string(),
            extended: self.flow.extended,
            merged_calls: self.flow.merged_calls.clone(),
        };
        let same_scope = self.flow.ladder.streams_scope.as_ref() == Some(&scope);
        if same_scope && !self.flow.ladder.media_churn.ready() {
            return Some(self.flow.ladder.media_rev);
        }
        let call_ids = Self::media_call_ids(store, &scope);
        let Some(ss) = self.stream_store.try_read() else {
            // Contended. Another scope's streams must not be drawn under
            // this one: drop them and retry next tick.
            if !same_scope {
                self.flow.ladder.rtp_streams.clear();
                self.flow.ladder.streams_scope = None;
                self.flow.ladder.media_rev += 1;
            }
            return Some(self.flow.ladder.media_rev);
        };
        let streams = Self::rtp_flow_streams_from(&ss, &call_ids, &self.quality_bands);
        drop(ss);
        self.flow.ladder.media_churn.mark();
        if !same_scope || streams != self.flow.ladder.rtp_streams {
            self.flow.ladder.rtp_streams = streams;
            self.flow.ladder.media_rev += 1;
        }
        self.flow.ladder.streams_scope = Some(scope);
        Some(self.flow.ladder.media_rev)
    }

    /// The Call-IDs whose streams the call flow draws for `scope`: every
    /// merged dialog, or the anchor dialog and, in the extended view, each
    /// leg correlated with it.
    fn media_call_ids(store: &DialogStore, scope: &MediaScope) -> Vec<String> {
        if !scope.merged_calls.is_empty() {
            return scope.merged_calls.clone();
        }
        let mut ids = vec![scope.call_id.clone()];
        if scope.extended {
            ids.extend(
                store
                    .find_correlated(&scope.call_id)
                    .into_iter()
                    .map(|d| d.call_id.clone()),
            );
        }
        ids
    }

    /// What the ladder for `cid` is derived from, for the ladder key.
    fn ladder_source(&self, store: &DialogStore, cid: &str) -> LadderSource {
        if self.flow.extended || !self.flow.merged_calls.is_empty() {
            // Extended legs / merged multi-selection can span the whole
            // store, so store changes must re-derive — but a busy store
            // bumps its generation every tick, which forced a full
            // multi-leg relayout per tick. Adopt a new generation at
            // most once per churn floor; between adoptions the held
            // generation keeps the ladder key (and layout) stable.
            let g_now = store.generation();
            let held = match &self.flow.ladder.key {
                Some(k) if k.call_id == cid => match &k.source {
                    LadderSource::ExtendedStore(g) => Some(*g),
                    LadderSource::Dialog(..) => None,
                },
                _ => None,
            };
            let g = match held {
                Some(h) if h != g_now && !self.flow.ladder.churn.ready() => h,
                _ => g_now,
            };
            return LadderSource::ExtendedStore(g);
        }
        match store.get(cid) {
            Some(d) => LadderSource::Dialog(d.messages.len(), d.updated_at),
            // Dialog gone (evicted/cleared): an empty layout still
            // gets cached so this doesn't rescan every tick.
            None => LadderSource::Dialog(0, chrono::DateTime::<chrono::Utc>::MIN_UTC),
        }
    }

    /// Merged multi-selection flow: every checked dialog's
    /// messages, chronological, with per-row provenance so
    /// drill-down opens the row's OWN dialog.
    fn merged_ladder(
        &mut self,
        store: &DialogStore,
    ) -> (Vec<call_flow::Participant>, Vec<call_flow::LayoutRow>) {
        let mut tagged: Vec<(&crate::sip::SipMessage, (String, usize))> = Vec::new();
        for mcid in &self.flow.merged_calls {
            if let Some(d) = store.get(mcid) {
                tagged.extend(
                    d.messages
                        .iter()
                        .enumerate()
                        .map(|(i, m)| (m, (mcid.clone(), i))),
                );
            }
        }
        self.interleaved_ladder(tagged)
    }

    /// Extended: merge all correlated legs (only on a miss).
    fn extended_ladder(
        &mut self,
        store: &DialogStore,
        cid: &str,
    ) -> (Vec<call_flow::Participant>, Vec<call_flow::LayoutRow>) {
        let Some(d) = store.get(cid) else {
            return (Vec::new(), Vec::new());
        };
        let mut all: Vec<(&crate::sip::SipMessage, (String, usize))> = d
            .messages
            .iter()
            .enumerate()
            .map(|(i, m)| (m, (cid.to_string(), i)))
            .collect();
        let correlated = store.find_correlated(cid);
        for leg in &correlated {
            all.extend(
                leg.messages
                    .iter()
                    .enumerate()
                    .map(|(i, m)| (m, (leg.call_id.clone(), i))),
            );
        }
        self.interleaved_ladder(all)
    }

    /// Lay out messages drawn from several dialogs, each tagged with the
    /// dialog and index it came from, in time order, and keep the tags as
    /// the ladder's row provenance.
    ///
    /// Draws every shown dialog's RTP streams when the RTP display is on, but
    /// no SDP-derived bar and no PDD note: that bar and a post-dial delay
    /// each describe one dialog, and the view spans several.
    fn interleaved_ladder(
        &mut self,
        mut tagged: Vec<(&crate::sip::SipMessage, (String, usize))>,
    ) -> (Vec<call_flow::Participant>, Vec<call_flow::LayoutRow>) {
        // Sort references (the timestamp key is Copy) and clone
        // each message once AFTER the sort, so the sort never shuffles
        // full SipMessages.
        crate::sort::sort_by_dyn(&mut tagged, &mut |(a, _), (b, _)| {
            a.timestamp.cmp(&b.timestamp)
        });
        let (owned, index_map): (Vec<crate::sip::SipMessage>, Vec<(String, usize)>) =
            tagged.into_iter().map(|(m, t)| (m.clone(), t)).unzip();
        self.flow.ladder.index_map = index_map;
        if owned.is_empty() {
            return (Vec::new(), Vec::new());
        }
        // With no captured stream, `show_rtp` would draw the SDP bar of
        // whichever dialog's INVITE came first; leave it off instead.
        let lopts = call_flow::LayoutOptions {
            sdp_mode: self.sdp_display_mode,
            ts_mode: self.timestamp_mode,
            show_rtp: self.flow.show_rtp && !self.flow.ladder.rtp_streams.is_empty(),
            resolver: self.resolver.as_ref(),
            fold: self.flow.fold,
            name_mode: self.name_mode,
            rtp_streams: &self.flow.ladder.rtp_streams,
        };
        call_flow::layout(
            &owned,
            owned[0].timestamp,
            None,
            &lopts,
            &self.flow.fold_expanded,
        )
    }

    /// The single dialog's ladder, narrowed to the anchored transaction
    /// when a transaction filter is active.
    fn dialog_ladder(
        &self,
        store: &DialogStore,
        cid: &str,
    ) -> (Vec<call_flow::Participant>, Vec<call_flow::LayoutRow>) {
        let Some(d) = store.get(cid) else {
            return (Vec::new(), Vec::new());
        };
        // Transaction filter (R5a): when active, show only
        // the anchored transaction's messages. A stale key
        // that matches nothing falls back to the dialog.
        let filtered: Option<Vec<crate::sip::SipMessage>> =
            self.flow.transaction_filter.as_ref().and_then(|key| {
                let v: Vec<crate::sip::SipMessage> = d
                    .messages
                    .iter()
                    .filter(|m| call_flow::transaction_key(m).as_ref() == Some(key))
                    .cloned()
                    .collect();
                (!v.is_empty()).then_some(v)
            });
        let msgs_ref: &[crate::sip::SipMessage] = filtered.as_deref().unwrap_or(&d.messages);
        if msgs_ref.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let lopts = call_flow::LayoutOptions {
            sdp_mode: self.sdp_display_mode,
            ts_mode: self.timestamp_mode,
            show_rtp: self.flow.show_rtp,
            resolver: self.resolver.as_ref(),
            fold: self.flow.fold,
            name_mode: self.name_mode,
            // A transaction filter narrows the ladder to one transaction;
            // the call's streams are not part of it.
            rtp_streams: if self.flow.transaction_filter.is_some() {
                &[]
            } else {
                &self.flow.ladder.rtp_streams
            },
        };
        call_flow::layout(
            msgs_ref,
            msgs_ref[0].timestamp,
            d.timing.pdd_ms(),
            &lopts,
            &self.flow.fold_expanded,
        )
    }

    /// Write back the geometry- and content-dependent values a render pass
    /// computed (clamped scrolls, call-flow row caches). Applied by the
    /// event loop right after `terminal.draw`, which is the same point in
    /// the frame timeline the render pass used to write them directly.
    ///
    /// # Arguments
    ///
    /// * `fb` — the feedback produced by `render_app`; `None` fields left
    ///   by views that didn't render are skipped, so unrelated state is
    ///   never clobbered.
    ///
    /// # Side effects
    ///
    /// Overwrites the scroll offsets (stream detail, flow ladder/detail,
    /// raw message, diff, help, statistics), the call-flow detail pane's
    /// h-scroll headroom, and the call-flow row caches
    /// (`cached_msg_count`, `cached_rtp_bar_indices`,
    /// `cached_raw_indices`) for each `Some` field.
    /// Which source `bpf_filter` was applied to (#190).
    pub(in crate::tui) fn bpf_source(&self) -> BpfSource {
        self.bpf_source
    }

    /// Record what a finished capture-file load means for the BPF slot:
    /// `rescanned` is whether the load ran under a filter (a `B` re-scan).
    /// The source is derived by [`BpfSource::after_load`] from that and from
    /// whether a live capture runs behind this session.
    pub(in crate::tui) fn note_bpf_source_after_load(&mut self, rescanned: bool) {
        self.bpf_source = BpfSource::after_load(self.live_capture, rescanned);
    }

    /// Set whether a live capture runs behind this session.
    pub(in crate::tui) fn set_live_capture(&mut self, live: bool) {
        self.live_capture = live;
    }

    fn apply_render_feedback(&mut self, fb: RenderFeedback) {
        if let Some(v) = fb.stream_detail_scroll {
            self.stream_detail_scroll = v;
        }
        if let Some(v) = fb.flow_scroll {
            self.flow.scroll = v;
        }
        if let Some(v) = fb.flow_detail_scroll {
            self.flow.detail_scroll = v;
        }
        if let Some(v) = fb.flow_detail_hscroll {
            self.flow.detail_hscroll = v;
        }
        // Kept as the render measured it, including 0 ("the message fits"):
        // that is precisely the case the controller has to explain rather
        // than swallow (#188).
        if let Some(v) = fb.flow_detail_max_hscroll {
            self.flow_detail_max_hscroll = Some(v);
        }
        if let Some(v) = fb.sngrep_raw_drawn {
            self.flow.sngrep_raw_drawn = v;
        }
        if let Some((count, bars, raws)) = fb.flow_caches {
            self.flow.cached_msg_count = count;
            self.flow.cached_rtp_bar_indices = bars;
            self.flow.cached_raw_indices = raws;
        }
        if let Some(v) = fb.raw_msg_scroll {
            self.raw_msg_scroll = v;
        }
        if let Some(v) = fb.diff_scroll {
            self.diff_scroll = v;
        }
        if let Some(v) = fb.help_scroll {
            self.help_scroll = v;
        }
        if let Some(v) = fb.stats_scroll {
            self.stats_scroll = v;
        }
        if let Some(v) = fb.talkers_scroll {
            self.talkers_scroll = v;
        }
        if let Some(v) = fb.carrier_metrics_scroll {
            self.carrier_metrics_scroll = v;
        }
        if let Some(v) = fb.compare_scroll {
            self.compare_scroll = v;
        }
        if let Some(v) = fb.endpoint_scroll {
            self.endpoint_scroll = v;
        }
        if let Some(v) = fb.hep_senders_scroll {
            self.hep_senders_scroll = v;
        }
        if let Some(v) = fb.capture_health_scroll {
            self.capture_health_scroll = v;
        }
        if let Some(v) = fb.call_volume_scroll {
            self.call_volume_scroll = v;
        }
        if let Some(v) = fb.sdp_timeline_scroll {
            self.sdp_timeline_scroll = v;
        }
        if let Some(v) = fb.conformance_scroll {
            self.conformance_scroll = v;
        }
        if let Some(v) = fb.tfps_scroll {
            self.tfps_scroll = v;
        }
        if let Some(v) = fb.security_scroll {
            self.security_scroll = v;
        }
        if let Some(v) = fb.relay_stats_scroll {
            self.relay_stats_scroll = v;
        }
        if let Some(v) = fb.bpf_scroll {
            self.bpf_scroll = v;
        }
    }

    /// Return whether packet processing is currently paused.
    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// The RTP streams linked to `call_id`, in first-packet order, for the
    /// Mermaid export of the call flow.
    ///
    /// # Arguments
    ///
    /// * `call_id` — Call-ID of the dialog whose linked streams to list.
    ///
    /// # Returns
    ///
    /// The streams sorted by first packet; empty when none is linked.
    fn rtp_flow_streams(&self, call_id: &str) -> Vec<call_flow::RtpFlowStream> {
        // Blocking read: the only caller is the Mermaid export path, which
        // is not frame-rate-critical — an export must never silently drop
        // RTP streams because the processing thread transiently held the
        // write lock. (The ladder render never calls this; it re-styles
        // the streams cached by `sync_caches`.)
        let store = self.stream_store.read();
        Self::rtp_flow_streams_from(&store, &[call_id.to_string()], &self.quality_bands)
    }

    /// The RTP streams linked to any of `call_ids`, from an
    /// already-acquired stream store, sorted by first packet (then by
    /// sockets, so equal times keep one order). Shared by
    /// [`Self::rtp_flow_streams`] (the blocking export path) and the ladder
    /// cache, which holds a non-blocking read guard and must not re-lock.
    fn rtp_flow_streams_from(
        store: &StreamStore,
        call_ids: &[String],
        bands: &crate::rtp::bands::QualityBands,
    ) -> Vec<call_flow::RtpFlowStream> {
        let mut streams: Vec<call_flow::RtpFlowStream> = call_ids
            .iter()
            .flat_map(|cid| store.streams_for(cid))
            .map(|s| call_flow::RtpFlowStream {
                key: s.key.clone(),
                codec: s.codec.clone(),
                payload_type: s.payload_type,
                first_seen: s.first_seen,
                packet_count: s.packet_count,
                health: stream_list::classify_stream(s, bands),
            })
            .collect();
        crate::sort::sort_by_dyn(&mut streams, &mut |a, b| {
            (a.first_seen, a.key.src, a.key.dst, a.key.ssrc).cmp(&(
                b.first_seen,
                b.key.src,
                b.key.dst,
                b.key.ssrc,
            ))
        });
        streams
    }

    /// Reset every UI-cache churn floor: called on discrete completion
    /// events (background pcap load landing) so the next tick re-derives
    /// everything immediately instead of up to a floor later.
    pub(in crate::tui) fn clear_churn_floors(&mut self) {
        self.displayed.floor.clear();
        self.call_marks.floor.clear();
        self.stream_displayed.floor.clear();
        self.stats.floor.clear();
        self.dashboard_floor.clear();
        self.flow.ladder.churn.clear();
        self.flow.ladder.media_churn.clear();
    }

    /// Compute the poll timeout based on how recently data was updated.
    ///
    /// # Returns
    ///
    /// `ACTIVE_POLL_MS` while the last data update is within
    /// `IDLE_THRESHOLD`, else the slower `IDLE_POLL_MS`.
    fn poll_timeout(&self) -> Duration {
        if self.last_data_update.elapsed() < IDLE_THRESHOLD {
            Duration::from_millis(ACTIVE_POLL_MS)
        } else {
            Duration::from_millis(IDLE_POLL_MS)
        }
    }

    /// Reconcile the adaptive poll cadence with a dialog-store read attempt.
    ///
    /// `count` is the store length from a non-blocking `try_read`, or `None`
    /// when that read failed because a writer holds the lock. Both fresh data
    /// (a changed count) and a failed read under contention mean the capture
    /// is active, so both keep the fast poll cadence; only a successful,
    /// unchanged read is genuinely idle and leaves the timer alone.
    ///
    /// Keeping this a pure function of the `try_read` outcome lets the busy
    /// case be pinned without real timing: a `None` must never be conflated
    /// with "no change / idle", or a sustained busy capture (which starves
    /// the non-blocking read) would sink the UI into the slow idle poll.
    fn reconcile_dialog_count(&mut self, count: Option<usize>) {
        match count {
            Some(count) => {
                if count != self.last_known_dialog_count {
                    self.last_known_dialog_count = count;
                    self.mark_data_updated();
                }
            }
            // try_read failed: a writer holds the lock → the capture is busy.
            // Contention is activity, so stay in the responsive cadence.
            None => self.mark_data_updated(),
        }
    }
}

// ── Render tick ─────────────────────────────────────────────────────

/// One render tick: draw the frame from a consistent read snapshot of
/// both stores, or — when the processing thread holds (or is queued on)
/// either write lock — skip the tick entirely. Returns whether a frame
/// was drawn.
///
/// Skipping must happen BEFORE `Terminal::draw`: ratatui resets the back
/// buffer after every completed frame, so a frame rendered without store
/// access flushes a blank main pane which the next frame repaints — a
/// visible flicker every time the render tick lost the try_read race on
/// a busy capture. An aborted tick flushes nothing, and the previous
/// frame stays on screen.
///
/// After `FORCED_DRAW_AFTER_SKIPS` consecutive skips the tick takes
/// blocking reads instead, so a write-saturated capture degrades to a
/// briefly stale frame, never a frozen UI. Acquisition is always
/// dialog→stream, the same order as every other multi-lock site.
///
/// # Arguments
///
/// * `terminal` — the ratatui terminal to draw into.
/// * `app` — application state; read for rendering, mutated for the
///   skip counter and render feedback.
///
/// # Returns
///
/// `Ok(true)` when a frame was drawn, `Ok(false)` when the tick was
/// skipped on lock contention.
///
/// # Errors
///
/// Propagates the backend's draw error (terminal write failure).
///
/// # Side effects
///
/// Takes read locks on both stores (non-blocking, or blocking once the
/// skip threshold is reached); increments `app.contended_skips` on a
/// skip and resets it on success; flushes a frame to the terminal; and
/// applies the render feedback (scroll clamps, flow row caches) to
/// `app`.
fn draw_frame<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
) -> Result<bool, B::Error> {
    let dialogs = app.dialog_store.clone();
    let streams = app.stream_store.clone();
    let guards = if app.contended_skips >= FORCED_DRAW_AFTER_SKIPS {
        Some((dialogs.read(), streams.read()))
    } else {
        dialogs.try_read().zip(streams.try_read())
    };
    let Some((ds, ss)) = guards else {
        app.contended_skips += 1;
        return Ok(false);
    };
    app.contended_skips = 0;
    let mut fb = RenderFeedback::default();
    terminal.draw(|frame| fb = render_app(frame, app, &ds, &ss))?;
    app.apply_render_feedback(fb);
    Ok(true)
}

// ── Terminal guard ──────────────────────────────────────────────────

/// RAII guard that restores the terminal on drop, even during panics.
struct TerminalGuard;

impl Drop for TerminalGuard {
    /// Restore the terminal: disable mouse capture, re-show the cursor,
    /// leave the alternate screen and drop raw mode (errors ignored —
    /// there is no recovery path during teardown), then tell the crash
    /// hook the terminal is sane so it won't restore twice.
    fn drop(&mut self) {
        // Disabling bracketed paste is harmless when it was never on; it
        // restores it when the run ended with the password popup open.
        crate::crash::restore_terminal();
        // The terminal is sane again; the crash hook must not restore twice.
        crate::crash::set_terminal_raw(false);
    }
}

// ── Public entry point ──────────────────────────────────────────────

/// Run the TUI with an optional shared pause flag.
///
/// When `paused_flag` is `Some`, the flag is shared with the processing
/// thread so that toggling pause in the TUI also pauses packet processing.
/// Takes ownership of the calling thread until the user quits.
///
/// # Arguments
///
/// * `dialog_store` — Shared dialog store, updated by the processing thread.
/// * `stream_store` — Shared stream store, updated by the processing thread.
/// * `paused_flag` — Pause flag shared with the processing thread; `None`
///   keeps pause TUI-local.
/// * `options` — Theme, keymap, visible columns, name wiring and From/To
///   mode resolved from config/CLI.
///
/// # Returns
///
/// `Ok(())` after the user quits and the terminal is restored.
///
/// # Errors
///
/// Returns an error if enabling raw mode, entering the alternate screen,
/// constructing the terminal, drawing a frame, or polling/reading input
/// events fails.
///
/// # Side effects
///
/// * Terminal: enables raw mode, enters the alternate screen, enables
///   mouse capture (F12 toggles it at runtime for native drag-to-select),
///   hides the cursor; arms the crash hook
///   (`crate::crash::set_terminal_raw`) and an RAII guard so all of it is
///   undone on return or panic.
/// * Logs keymap collision warnings via `tracing::warn` and surfaces the
///   first one on the status line.
/// * Runs the event loop each tick: polls background pcap loads, drains
///   worker messages, syncs store-derived caches (store read locks),
///   draws frames, runs deferred saves/audio playback, and drains all
///   queued key/mouse events before the next redraw.
pub fn run_tui_with_pause(
    dialog_store: Arc<RwLock<DialogStore>>,
    stream_store: Arc<RwLock<StreamStore>>,
    paused_flag: Option<Arc<AtomicBool>>,
    options: TuiOptions,
) -> Result<()> {
    // Setup terminal
    terminal::enable_raw_mode()?;
    execute!(
        io::stdout(),
        EnterAlternateScreen,
        crossterm::event::EnableMouseCapture,
        crossterm::terminal::Clear(crossterm::terminal::ClearType::All),
        crossterm::cursor::Hide,
        crossterm::cursor::MoveTo(0, 0)
    )?;
    // Let the crash hook know it must undo raw mode / mouse capture
    // before printing a panic: release builds abort without unwinding,
    // so the Drop guard below never runs there.
    crate::crash::set_terminal_raw(true);

    // Guard ensures terminal is restored even on panic
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(io::stdout());
    // No `terminal.clear()`: the screen is cleared above, and a new Terminal
    // has nothing to reset. ratatui's clear asks the terminal for the cursor
    // position, which crossterm's reader reads, and that reader never returns
    // on a terminal that goes while it reads
    // (TUI-SPINS-IN-CROSSTERM-READ-AFTER-TERMINAL-LOSS).
    let mut terminal = Terminal::new(backend)?;

    // Every resolved option reaches the App through one function, which the
    // snapshot suite calls too — an option that arrives here and is never
    // handed on renders as an empty slot and nothing else, which is how the
    // BPF filter went unwired for the life of the status bar.
    let mut app = options.into_app(dialog_store, stream_store);
    if let Some(flag) = paused_flag {
        app.paused_flag = flag;
    }

    // Dead rebinds (duplicates, or shadowed by a view's built-in key) used
    // to fail silently; warn on stderr and in the status line at startup.
    let keymap_warnings = app.keymap.collisions();
    for warning in &keymap_warnings {
        tracing::warn!("{warning}");
    }
    if let Some(first) = keymap_warnings.first() {
        app.status_error = Some(first.clone());
    }

    // The terminal the loop waits on and reads itself: crossterm's own read
    // never returns once the terminal has hung up (see `terminal_input`).
    let input = terminal_input::TerminalInput::open()?;
    let _resize_wake = terminal_input::ResizeWake::install()?;
    // The loop's errors are terminal reads and writes, and one that fails
    // because the terminal has gone is the same lost terminal, not a failure
    // of the run.
    let outcome = event_loop(&mut terminal, &mut app, &input);
    // The terminal read and the one drawn on can differ (standard output
    // redirected to another terminal), so both are asked.
    let (outcome, hung_up) = terminal_input::settle(outcome, || {
        input.gone().unwrap_or(false)
            || terminal_input::output_gone(rustix::stdio::stdout()).unwrap_or(false)
    });
    if hung_up {
        tracing::warn!("the terminal has gone; stopping");
        crate::signals::request_hangup();
    }
    // Every end of the run, not only a reported hang-up: a stop flag seen
    // before the loop noticed the lost terminal ends the loop with the
    // terminal gone too, and ratatui's own Drop panics on one.
    terminal_input::release(terminal);
    outcome
}

/// The TUI's event loop, until the operator quits, a stop is requested, or
/// the terminal goes away.
///
/// # Returns
///
/// `Ok(true)` when the terminal has gone, `Ok(false)` for any other end.
///
/// # Errors
///
/// Drawing a frame, writing a terminal mode, or reading an event failed.
fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    input: &terminal_input::TerminalInput,
) -> Result<bool> {
    // Terminal-side mouse-capture state, reconciled with the F12 toggle
    // flag after each input drain (the controller layer only flips the
    // flag; all terminal I/O stays here).
    let mut mouse_captured = true;
    let mut pasting = false;
    // Bytes of a sequence that has not ended yet stay here between waits.
    let mut parser = input_parse::Parser::new(terminal::is_raw_mode_enabled()?);

    loop {
        if app.should_quit {
            break;
        }
        // SIGTERM, SIGINT and SIGHUP set this flag, and so does a stop asked
        // for over MCP. The TUI ends through its own exit path, which
        // restores the terminal; the exit status is decided after it returns.
        if crate::signals::shutdown_requested() {
            break;
        }

        // Background work: apply a finished pcap load (or refresh its
        // progress line) and drain detached-worker completion messages.
        controllers::poll_pcap_load(app);
        app.drain_async_messages();
        // Absorb any runtime BPF-filter install outcome the capture loop(s)
        // reported, promoting a confirmed apply or surfacing a rejection.
        app.drain_filter_outcomes();

        // Tick: refresh store-derived caches, render read-only, then
        // persist what the render pass computed (clamps, flow row caches).
        app.sync_caches();
        // ST8: absorb a finished relay-stats ask and kick off a new one when the
        // view's call/mode changed. Separate from sync_caches because the ask
        // mutates `app` while sync_caches holds a store read guard.
        app.drive_relay_stats();
        app.drive_tfps();
        controllers::g729_offer::offer_if_due(app);
        let drew = draw_frame(terminal, app)?;

        // Deferred work runs here, AFTER the frame that painted its
        // "Saving…"/"Decoding…" status — the work itself may block. A
        // contended tick drew no frame, so the status isn't on screen
        // yet: hold the work until one draws (bounded — draw_frame
        // forces a blocking frame after FORCED_DRAW_AFTER_SKIPS skips).
        if drew {
            app.run_pending_save();
            app.run_pending_audio();
            controllers::g729_offer::run_pending_install(app);
        }

        // Poll with adaptive timeout, then drain every queued event before
        // the next redraw — a paste or key burst must not be metered out at
        // one event per frame.
        //
        // The wait and the read are this loop's own, on the terminal, so a
        // terminal that has gone ends the run: the wait reports a hang-up,
        // and a read of 0 or EIO is one too. crossterm never reads the
        // terminal; its read loop never returns on one that has gone. A lost
        // terminal is the hang-up SIGHUP reports, and the run stops the way
        // SIGHUP stops it, exiting 129.
        // A lone ESC held by the parser bounds the wait to its ESC_DELAY,
        // so a lone Esc acts at once and a split arrow key stays an arrow.
        let timeout = parser
            .escape_wait()
            .map_or(app.poll_timeout(), |left| left.min(app.poll_timeout()));
        let found = input.wait(timeout)?;
        let terminal_input::Taken::Events(events) =
            terminal_input::take_input(input, found, &mut parser)?
        else {
            return Ok(true);
        };
        for event in events {
            if app.should_quit {
                break;
            }
            match event {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    handle_key_event(app, key);
                }
                Event::Mouse(m) => {
                    controllers::handle_mouse_event(app, m.kind);
                }
                Event::Paste(text) => controllers::handle_paste(app, &text),
                _ => {}
            }
        }

        // Apply an F12 mouse-capture toggle to the terminal. While capture
        // is off the terminal's native drag-to-select works (wheel
        // scrolling pauses); the restore paths (guard drop + crash hook)
        // stay unconditional — crossterm's DisableMouseCapture just writes
        // the reset sequences, harmless when capture is already off.
        // Bracketed paste only while the password popup is open, so a pasted
        // password arrives as one event and is never read as keystrokes, and
        // every other view keeps the paste behavior it had.
        let wants_paste = app.active_popup == Some(Popup::ArchivePassword);
        if wants_paste != pasting {
            if wants_paste {
                execute!(io::stdout(), crossterm::event::EnableBracketedPaste)?;
            } else {
                execute!(io::stdout(), crossterm::event::DisableBracketedPaste)?;
            }
            pasting = wants_paste;
        }
        if app.mouse_capture_enabled != mouse_captured {
            if app.mouse_capture_enabled {
                execute!(io::stdout(), crossterm::event::EnableMouseCapture)?;
            } else {
                execute!(io::stdout(), crossterm::event::DisableMouseCapture)?;
            }
            mouse_captured = app.mouse_capture_enabled;
        }

        // Feed the adaptive cadence: a changed count is fresh data, and a
        // failed try_read means a writer holds the lock (busy capture) —
        // both keep active polling. Only a successful, unchanged read is
        // idle, so a static pcap still relaxes to the slow poll.
        let current_count = app.dialog_store.try_read().map(|ds| ds.len());
        app.reconcile_dialog_count(current_count);
    }

    Ok(false)
}

/// The queue other threads push status-line messages into: the session drains
/// one message per tick. The clipboard worker and the
/// capture's packet thread (an `--autostop` stop) both report through it.
#[derive(Clone, Default)]
pub struct StatusFeed(Arc<parking_lot::Mutex<Vec<StatusMessage>>>);

impl StatusFeed {
    /// Queue `msg` for the status line.
    pub(crate) fn push(&self, msg: StatusMessage) {
        self.0.lock().push(msg);
    }

    /// What is queued and not yet shown, oldest first.
    #[cfg(test)]
    pub(crate) fn queued(&self) -> Vec<StatusMessage> {
        self.0.lock().clone()
    }
}

/// A status-line message and whether it reports a failure. Carried by
/// messages that cross a thread (the clipboard worker's outcome), where the
/// sender, not the words, knows whether something went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusMessage {
    /// The text to show.
    pub(crate) text: String,
    /// Whether it draws as an error.
    pub(crate) is_error: bool,
}

impl StatusMessage {
    /// A message that reports what happened.
    pub(crate) fn info(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: false,
        }
    }

    /// A message that reports something did not happen.
    pub(crate) fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
        }
    }
}

/// `n` followed by the noun that agrees with it: `1 finding`, `0 findings`.
///
/// The one place the TUI decides singular or plural, so no screen falls back
/// to `destination(s)`. Pure.
pub(crate) fn count_noun(n: usize, singular: &str, plural: &str) -> String {
    format!("{n} {}", if n == 1 { singular } else { plural })
}

/// Unit tests for the App event-loop contracts: cache churn floors,
/// contended-store render ticks, multi-selection flows, filter/search
/// visibility, and the display-mode enum cycles.
/// The three fields every cached aggregate-view text holds.
struct TextCacheParts<'a, K> {
    /// What the text was derived from; `None` before the first build.
    key: &'a mut Option<K>,
    /// The cached text.
    text: &'a mut String,
    /// Floors generation-driven rebuilds.
    floor: &'a mut ChurnFloor,
}

/// Rebuild a cached view text from `build` when nothing is cached yet, or
/// when `now` differs from the cached key and the churn floor allows it.
fn refresh_text<K: PartialEq>(
    cache: TextCacheParts<'_, K>,
    now: K,
    build: impl FnOnce() -> String,
) {
    let force = cache.key.is_none();
    let stale = cache.key.as_ref() != Some(&now);
    if force || (stale && cache.floor.ready()) {
        *cache.text = build();
        *cache.key = Some(now);
        cache.floor.mark();
    }
}

#[cfg(test)]
mod tests {
    use super::render::fkey_bar_items;
    use super::*;
    use crate::csv::escape_field as csv_escape;
    type TestError = Box<dyn std::error::Error>;

    fn stores() -> (Arc<RwLock<DialogStore>>, Arc<RwLock<StreamStore>>) {
        let app = App::new_test();
        (Arc::clone(&app.dialog_store), Arc::clone(&app.stream_store))
    }

    /// `-c` / `--calls-only` reaches the session: it opens with only INVITE
    /// checked in the filter dialog and that filter applied (#474).
    #[test]
    fn calls_only_reaches_the_session_as_an_invite_filter() -> Result<(), TestError> {
        let (d, s) = stores();
        let app = TuiOptions {
            calls_only: true,
            ..TuiOptions::default()
        }
        .into_app(d, s);
        let checked: Vec<&str> = state::FILTER_METHODS
            .iter()
            .zip(app.filter_dialog.methods.iter())
            .filter(|(_, on)| **on)
            .map(|(m, _)| *m)
            .collect();
        assert_eq!(checked, vec!["INVITE"]);
        assert!(app.active_filter.is_some(), "the filter is applied");

        let (d, s) = stores();
        let plain = TuiOptions::default().into_app(d, s);
        assert!(plain.active_filter.is_none(), "no -c, no filter");
        Ok(())
    }

    /// `[display] mouse_capture = false` opens the session with mouse capture
    /// off, so the terminal's own selection works from the start (#484).
    #[test]
    fn mouse_capture_off_reaches_the_session() -> Result<(), TestError> {
        let (d, s) = stores();
        let off = TuiOptions {
            mouse_capture_off: true,
            ..TuiOptions::default()
        }
        .into_app(d, s);
        assert!(!off.mouse_capture_enabled);
        let (d, s) = stores();
        assert!(TuiOptions::default().into_app(d, s).mouse_capture_enabled);
        Ok(())
    }

    /// `[display] view_filter_detail = "full"` opens the session showing the
    /// F7 dialog's expression; the default is the summary.
    #[test]
    fn view_filter_detail_reaches_the_session() -> Result<(), TestError> {
        let (d, s) = stores();
        let full = TuiOptions {
            view_filter_detail: ViewFilterDetail::Full,
            ..TuiOptions::default()
        }
        .into_app(d, s);
        assert_eq!(full.view_filter_detail, ViewFilterDetail::Full);
        let (d, s) = stores();
        assert_eq!(
            TuiOptions::default().into_app(d, s).view_filter_detail,
            ViewFilterDetail::Summary
        );
        Ok(())
    }

    /// The run's alias thresholds reach the session, so `@slow-setup` in the
    /// filter dialog compares against the run's figure, as `--filter` does.
    #[test]
    fn the_runs_alias_thresholds_reach_the_session() -> Result<(), TestError> {
        let (d, s) = stores();
        let tuned = crate::sip::dsl::AliasThresholds {
            pdd_secs: 0.25,
            ..crate::sip::dsl::AliasThresholds::default()
        };
        let app = TuiOptions {
            alias_thresholds: tuned,
            ..TuiOptions::default()
        }
        .into_app(d, s);
        assert_eq!(app.alias_thresholds, tuned);
        Ok(())
    }

    /// The save target a run resolved reaches the session's F10 save.
    #[test]
    fn the_resolved_save_target_reaches_the_session() -> Result<(), TestError> {
        let (d, s) = stores();
        let target = std::path::PathBuf::from("/home/u/.sipnabrc");
        let options = TuiOptions {
            config_save: ConfigSave(Ok(target.clone())),
            ..TuiOptions::default()
        };
        assert_eq!(options.into_app(d, s).column_config_path, Ok(target));
        Ok(())
    }

    /// A real session publishes F2 saves to the process's live table; the
    /// test app (`App::new` alone) does not.
    #[test]
    fn a_session_publishes_saved_names_and_a_test_app_does_not() -> Result<(), TestError> {
        let (d, s) = stores();
        let app = TuiOptions::default().into_app(d, s);
        assert!(app.filter_publisher.is_some(), "a session publishes");
        assert!(
            App::new_test().filter_publisher.is_none(),
            "a test app does not"
        );
        Ok(())
    }

    /// A session built without a save target refuses rather than guessing.
    #[test]
    fn a_session_with_no_save_target_refuses_to_save() -> Result<(), TestError> {
        let (d, s) = stores();
        let app = TuiOptions::default().into_app(d, s);
        assert_eq!(
            app.column_config_path,
            Err("not saved: no config file for this session".to_string())
        );
        Ok(())
    }

    /// A refused names persistence is on the status line when the session
    /// opens: a TUI run logs only errors, so a warning would never be seen.
    #[test]
    fn a_refused_name_persistence_is_on_the_status_line_at_start() -> Result<(), TestError> {
        let (d, s) = stores();
        let options = TuiOptions {
            name_setup: NameSetup {
                persist_refused: Some(
                    "not saved: the settings in use come from /etc/sipnab/sipnab.toml".into(),
                ),
                ..NameSetup::default()
            },
            ..TuiOptions::default()
        };
        assert_eq!(
            options.into_app(d, s).status_error.as_deref(),
            Some("Name edits not saved: the settings in use come from /etc/sipnab/sipnab.toml")
        );
        Ok(())
    }

    /// A config file that hid another is on the status line when the session
    /// opens, for the same reason as a refused save: TUI runs log only errors.
    #[test]
    fn a_shadowed_config_is_on_the_status_line_at_start() -> Result<(), TestError> {
        let (d, s) = stores();
        let options = TuiOptions {
            startup_notice: Some("Reading A. Also present and NOT read: B.".into()),
            ..TuiOptions::default()
        };
        assert_eq!(
            options.into_app(d, s).status_error.as_deref(),
            Some("Reading A. Also present and NOT read: B.")
        );
        Ok(())
    }

    /// FILE-1-TUI-AUTOSTOP: what the capture's packet thread queues on the
    /// feed it was handed reaches the session's status line.
    #[test]
    fn the_status_feed_reaches_the_status_line() -> Result<(), TestError> {
        let (d, s) = stores();
        let feed = StatusFeed::default();
        let mut app = TuiOptions {
            status_feed: Some(feed.clone()),
            ..TuiOptions::default()
        }
        .into_app(d, s);
        assert_eq!(app.status_error, None, "nothing queued, nothing shown");
        feed.push(StatusMessage::info("Autostop: reached"));
        app.drain_async_messages();
        assert_eq!(
            app.status_error.as_deref(),
            Some("Autostop: reached"),
            "the session shows what the packet thread queued"
        );
        assert!(!app.status_is_error(), "drawn as information");
        Ok(())
    }

    /// A config whose `[[vcon.rule]]` this TUI run does not carry out opens
    /// the session with its notice on the status line, beside any other, and
    /// sets the marker status line 1 keeps for the whole session.
    #[test]
    fn an_unrun_vcon_rule_is_announced_and_marked_for_the_session() -> Result<(), TestError> {
        let (d, s) = stores();
        let options = TuiOptions {
            startup_notice: Some("Reading A.".into()),
            vcon_rules_unrun: Some("[[vcon.rule]] 'support' writes nothing here".into()),
            ..TuiOptions::default()
        };
        let app = options.into_app(d, s);
        assert_eq!(
            app.status_error.as_deref(),
            Some("Reading A. | [[vcon.rule]] 'support' writes nothing here"),
            "the notice opens the session beside the config notice"
        );
        assert!(app.vcon_rules_unrun, "the marker is set for the session");
        Ok(())
    }

    /// Both notices at once are both shown, not one overwriting the other.
    #[test]
    fn two_startup_notices_are_both_on_the_status_line() -> Result<(), TestError> {
        let (d, s) = stores();
        let options = TuiOptions {
            startup_notice: Some("Reading A. Also present and NOT read: B.".into()),
            name_setup: NameSetup {
                persist_refused: Some("not saved: X".into()),
                ..NameSetup::default()
            },
            ..TuiOptions::default()
        };
        assert_eq!(
            options.into_app(d, s).status_error.as_deref(),
            Some("Reading A. Also present and NOT read: B. | Name edits not saved: X")
        );
        Ok(())
    }

    /// One of a thing is singular; zero and many are plural. The screens used
    /// `destination(s)` and `talker(s)`, which make the reader do the grammar.
    #[test]
    fn count_noun_agrees_with_its_number() -> Result<(), TestError> {
        assert_eq!(count_noun(1, "finding", "findings"), "1 finding");
        assert_eq!(count_noun(0, "finding", "findings"), "0 findings");
        assert_eq!(count_noun(7, "finding", "findings"), "7 findings");
        assert_eq!(count_noun(1, "dialog", "dialogs"), "1 dialog");
        assert_eq!(count_noun(2, "match", "matches"), "2 matches");
        Ok(())
    }

    /// F1 opens the help overlay, but nothing on a POPULATED call list
    /// said so (only the empty-state message did) — the f-key bar listed
    /// F2..F10 but never F1. Help must be advertised at every width.
    #[test]
    fn fkey_bar_advertises_help_on_call_list_at_all_widths() -> Result<(), TestError> {
        for width in [60u16, 90, 120] {
            let items = fkey_bar_items(&View::CallList, &None, width, false);
            assert!(
                items.contains(&("F1", "Help")),
                "width {width}: F1 Help missing from f-key bar: {items:?}"
            );
        }
        Ok(())
    }

    /// A real App carries the running libpcap's report, from the one
    /// `capture::libpcap::running` that `--version`, MCP and REST read, so the
    /// help view cannot name a different library than they do.
    #[test]
    fn app_carries_the_running_libpcap() -> Result<(), TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let app = App::new(ds, ss, Theme::default(), Keymap::default());
        assert_eq!(
            app.libpcap,
            crate::capture::libpcap::running().summary_line()
        );
        Ok(())
    }

    /// A fresh App starts on the call-list view with the quit flag clear.
    #[test]
    fn app_default_view_is_call_list() -> Result<(), TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let app = App::new(ds, ss, Theme::default(), Keymap::default());
        assert_eq!(app.current_view, View::CallList);
        assert!(!app.should_quit);
        Ok(())
    }

    /// An App with a live reconfigure control wired, plus the sender a "capture
    /// loop" would report install outcomes on.
    fn app_with_reconfigure() -> (
        App,
        Arc<crate::capture::reconfigure::FilterControl>,
        crossbeam_channel::Sender<crate::capture::reconfigure::FilterApplyOutcome>,
    ) {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let mut app = App::new(ds, ss, Theme::default(), Keymap::default());
        let control = Arc::new(crate::capture::reconfigure::FilterControl::new());
        let (otx, orx) = crossbeam_channel::unbounded();
        app.set_reconfigure(Some(Arc::clone(&control)), Some(orx));
        (app, control, otx)
    }

    /// Without a control (a file source, `--multi-device`), a re-apply request
    /// is a no-op — the editor is validate-only there.
    #[test]
    fn request_filter_reapply_is_a_noop_without_a_control() -> Result<(), TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let mut app = App::new(ds, ss, Theme::default(), Keymap::default());
        assert!(!app.can_reapply_filter());
        assert!(!app.request_filter_reapply("udp port 5060".to_string()));
        assert!(app.bpf_pending.is_none());
        Ok(())
    }

    /// A confirmed apply promotes the requested filter to the effective filter,
    /// resets the editor, and clears the pending marker.
    #[test]
    fn a_confirmed_apply_promotes_the_filter() -> Result<(), TestError> {
        use crate::capture::reconfigure::FilterApplyOutcome;
        let (mut app, _control, otx) = app_with_reconfigure();
        assert!(app.can_reapply_filter());
        assert!(app.request_filter_reapply("udp port 5060".to_string()));
        // The capture loop installs generation 1 and reports success.
        otx.send(FilterApplyOutcome::Applied { generation: 1 })?;
        app.drain_filter_outcomes();
        assert_eq!(
            app.bpf_filter, "udp port 5060",
            "the applied filter is now effective"
        );
        assert!(
            app.bpf_pending.is_none(),
            "nothing pending after confirmation"
        );
        assert_eq!(
            app.bpf_editor.input(),
            "",
            "the editor resets for the next edit"
        );
        assert_eq!(
            app.status_error.as_deref(),
            Some("filter changed; applies to new packets")
        );
        Ok(())
    }

    /// A rejected apply leaves the running filter unchanged and reports the
    /// error, so a filter libpcap could not install never takes the capture out.
    #[test]
    fn a_rejected_apply_keeps_the_old_filter() -> Result<(), TestError> {
        use crate::capture::reconfigure::FilterApplyOutcome;
        let (mut app, _control, otx) = app_with_reconfigure();
        app.set_bpf_filter("udp port 5060".to_string(), false);
        app.request_filter_reapply("bad and and".to_string());
        otx.send(FilterApplyOutcome::Rejected {
            generation: 1,
            error: "syntax error".to_string(),
        })?;
        app.drain_filter_outcomes();
        assert_eq!(app.bpf_filter, "udp port 5060", "the old filter stands");
        assert!(app.bpf_pending.is_none());
        assert!(
            app.status_error
                .as_deref()
                .ok_or("status_error is set")?
                .contains("rejected")
        );
        Ok(())
    }

    /// A stale outcome (an older generation, or another socket's late report)
    /// does not disturb a newer pending request.
    #[test]
    fn a_stale_outcome_does_not_clear_a_newer_pending() -> Result<(), TestError> {
        use crate::capture::reconfigure::FilterApplyOutcome;
        let (mut app, control, otx) = app_with_reconfigure();
        control.request("old".to_string()); // generation 1, not tracked by the app
        app.request_filter_reapply("new".to_string()); // generation 2 is what the app awaits
        otx.send(FilterApplyOutcome::Applied { generation: 1 })?;
        app.drain_filter_outcomes();
        assert!(
            app.bpf_pending.is_some(),
            "the generation-2 request still stands"
        );
        assert_ne!(
            app.bpf_filter, "new",
            "the stale outcome did not promote 'new'"
        );
        Ok(())
    }

    /// WS4.3: one frame derives the displayed dialog list AT MOST once,
    /// and an unchanged store + unchanged view inputs mean the next frame
    /// derives it ZERO times (cache hit keyed on the store generation).
    #[test]
    fn call_list_frame_derives_displayed_rows_at_most_once() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![
            make_invite("once-1@test", "1001", "1002", base_ts())?,
            make_invite("once-2@test", "1003", "1004", base_ts())?,
        ]);
        let calls = || call_list::DISPLAYED_DIALOGS_CALLS.with(|c| c.get());
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;

        let before = calls();
        terminal.draw(|f| app.render(f))?;
        let first = calls() - before;
        assert!(
            first <= 1,
            "one frame must derive the displayed list at most once, did {first}x"
        );

        let mid = calls();
        terminal.draw(|f| app.render(f))?;
        assert_eq!(
            calls() - mid,
            0,
            "unchanged data: the next frame must reuse the cached list"
        );
        Ok(())
    }

    /// The capture's clock (`DialogStore::capture_now`, a scan of every
    /// dialog) is read when the displayed list is rebuilt, never per frame:
    /// a frame that reuses the cached list reads it zero times, and the
    /// State cells use the value cached with the list.
    #[test]
    fn call_list_frame_reads_the_capture_clock_only_on_a_rebuild() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![
            make_invite("clock-1@test", "1001", "1002", base_ts())?,
            make_invite("clock-2@test", "1003", "1004", base_ts())?,
        ]);
        let reads = || crate::sip::dialog_store::CAPTURE_NOW_CALLS.with(|c| c.get());
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        let before = reads();
        terminal.draw(|f| app.render(f))?;
        assert!(
            reads() - before <= 1,
            "a frame that rebuilds the list reads the clock at most once, did {}x",
            reads() - before
        );
        let mid = reads();
        terminal.draw(|f| app.render(f))?;
        assert_eq!(reads() - mid, 0, "a cached frame must not read the clock");
        Ok(())
    }

    /// A busy capture bumps the store generation on every ingest, so on a
    /// loaded server EVERY tick — including the one right after each arrow
    /// keypress — re-derived the displayed list (full filter-DSL pass +
    /// sort + call-id clones over the whole store). Cursor movement paid
    /// tens-to-hundreds of ms per keypress. Contract: data churn alone
    /// refreshes the list at most once per DISPLAYED_REBUILD_MIN; between
    /// refreshes the cached list serves the frame.
    #[test]
    fn busy_generation_churn_does_not_rederive_displayed_list_per_tick() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![make_invite(
            "busy-0@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        let calls = || call_list::DISPLAYED_DIALOGS_CALLS.with(|c| c.get());
        app.sync_caches(); // initial derivation

        let ds = app.dialog_store.clone();
        let before = calls();
        for i in 1..=5 {
            ds.write().process_message(make_invite(
                &format!("busy-{i}@test"),
                "1001",
                "1002",
                base_ts(),
            )?);
            app.sync_caches(); // the tick that follows a keypress
        }
        assert_eq!(
            calls() - before,
            0,
            "generation churn within the rebuild floor must serve the \
             cached list, not re-derive it every tick"
        );

        // Once the floor elapses the next tick picks up the churned data.
        app.elapse_churn_floors_for_test();
        let before = calls();
        app.sync_caches();
        assert_eq!(calls() - before, 1, "floor elapsed: refresh expected");
        assert_eq!(
            app.cached_displayed_count, 6,
            "the refresh must pick up dialogs ingested while throttled"
        );
        Ok(())
    }

    /// Explicit user actions must never be throttled: changing the search
    /// query (or filter/sort — same key) re-derives immediately even when
    /// the churn floor has not elapsed.
    #[test]
    fn user_input_changes_bypass_the_displayed_rebuild_floor() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![
            make_invite("bypass-1@test", "1001", "1002", base_ts())?,
            make_invite("bypass-2@test", "2001", "2002", base_ts())?,
        ]);
        let calls = || call_list::DISPLAYED_DIALOGS_CALLS.with(|c| c.get());
        app.sync_caches(); // initial derivation — floor starts now

        app.search_query = "1001".into();
        let before = calls();
        app.sync_caches();
        assert_eq!(
            calls() - before,
            1,
            "a changed user input must re-derive immediately, floor or not"
        );
        assert_eq!(app.cached_displayed_count, 1, "search narrowed the list");
        Ok(())
    }

    /// Insert one synthetic RTP stream (unique SSRC/ports per `i`).
    fn push_rtp_stream(
        ss: &mut crate::rtp::stream_store::StreamStore,
        i: u16,
    ) -> Result<(), TestError> {
        let ts = chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("a valid timestamp")?;
        let parsed = crate::capture::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: ts,
            src_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 20000 + i * 2,
            dst_port: 30000 + i * 2,
            transport: crate::capture::parse::TransportProto::Udp,
            payload: vec![0u8; 172].into(),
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
        let rtp = crate::rtp::parser::RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 1,
            timestamp: 0,
            ssrc: 0xBBBB_0000 + u32::from(i),
            payload_offset: 12,
        };
        ss.process_rtp(&parsed, &rtp, ts);
        Ok(())
    }

    /// Stream list, same contract as the call list: stream-store churn
    /// alone must not re-filter the store per tick, keypresses must
    /// navigate the cached rows (they used to re-filter under a BLOCKING
    /// read per keypress), and a user input change bypasses the floor.
    #[test]
    fn stream_list_churn_and_keypresses_do_not_rederive_displayed() -> Result<(), TestError> {
        use crossterm::event::KeyCode;
        let mut app = App::new_test();
        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            push_rtp_stream(&mut ss, 0)?;
            push_rtp_stream(&mut ss, 1)?;
            push_rtp_stream(&mut ss, 2)?;
        }
        app.current_view = View::StreamList;
        let calls = || stream_list::DISPLAYED_STREAMS_CALLS.with(|c| c.get());
        app.sync_caches(); // initial derivation
        assert_eq!(app.stream_displayed.keys.len(), 3);

        let before = calls();
        for i in 3..6 {
            app.stream_store.clone().write().process_rtp(
                &crate::capture::ParsedPacket {
                    frame_bytes: None,
                    frame: None,
                    timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0)
                        .ok_or("a valid timestamp")?,
                    src_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    dst_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                    src_port: 20000 + i * 2,
                    dst_port: 30000 + i * 2,
                    transport: crate::capture::parse::TransportProto::Udp,
                    payload: vec![0u8; 172].into(),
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
                    timestamp: 0,
                    ssrc: 0xBBBB_0000 + u32::from(i),
                    payload_offset: 12,
                },
                chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("a valid timestamp")?,
            );
            app.handle_key(KeyCode::Down); // navigates + settles a tick
            app.sync_caches();
        }
        assert_eq!(
            calls() - before,
            0,
            "stream churn within the floor (and keypresses) must not \
             re-filter the store"
        );
        assert_eq!(
            app.stream_list.selected(),
            2,
            "keypresses must navigate the cached rows"
        );

        // Floor elapses: next tick picks up the churned streams.
        app.elapse_churn_floors_for_test();
        let before = calls();
        app.sync_caches();
        assert_eq!(calls() - before, 1, "floor elapsed: refresh expected");
        assert_eq!(app.stream_displayed.keys.len(), 6);

        // A user input (search) bypasses the floor immediately.
        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            push_rtp_stream(&mut ss, 7)?;
        }
        app.search_query = "bbbb0000".into();
        let before = calls();
        app.sync_caches();
        assert_eq!(calls() - before, 1, "changed search must re-derive now");
        assert_eq!(
            app.stream_displayed.keys.len(),
            1,
            "search narrowed to SSRC BBBB0000"
        );
        Ok(())
    }

    /// E (Mermaid export) reads codec segments while the processing
    /// thread may hold the stream-store write lock. A `try_read` miss
    /// used to return an EMPTY segment list, silently exporting a
    /// diagram without any RTP segments. The export path is not
    /// frame-rate-critical: it must wait out transient contention and
    /// never drop segments.
    #[test]
    fn rtp_codec_segments_survive_stream_store_write_contention() -> Result<(), TestError> {
        let app = App::new_test();
        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            push_rtp_stream(&mut ss, 0)?;
            ss.link_to_dialog(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                30000,
                "contended@test",
            );
        }
        assert_eq!(
            app.rtp_flow_streams("contended@test").len(),
            1,
            "fixture sanity: one linked PCMU stream uncontended"
        );

        // Simulate the processing thread mid-ingest: hold the write lock
        // on another thread for a bounded window spanning the export's
        // read. The signal guarantees the lock is held when we read.
        let ss = app.stream_store.clone();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || -> Result<(), String> {
            let _w = ss.write();
            locked_tx
                .send(())
                .map_err(|e| format!("signal the lock: {e}"))?;
            std::thread::sleep(std::time::Duration::from_millis(200));
            Ok(())
        });
        locked_rx.recv()?;
        let segs = app.rtp_flow_streams("contended@test");
        writer.join().map_err(|_| "thread panicked")??;
        assert_eq!(
            segs.len(),
            1,
            "export must never silently drop RTP segments on transient \
             stream-store lock contention"
        );
        Ok(())
    }

    /// A completed call with bad audio has the mark, and status line 3 says
    /// what is bad while that call is selected. Packets that go missing move
    /// no generation, so a stream that turns bad gets its mark at the floor.
    #[test]
    fn the_call_list_names_the_bad_audio_of_the_selected_call() -> Result<(), TestError> {
        use controllers::test_support::{app_with_dialogs, test_stream};
        use ratatui::{Terminal, backend::TestBackend};
        let app_with = |lost| -> Result<App, TestError> {
            let mut app = app_with_dialogs()?;
            let mut there = test_stream(1, Some("call-2@test"));
            there.packet_count = 95;
            there.lost_packets = lost;
            let mut back = test_stream(2, Some("call-2@test"));
            back.packet_count = 95;
            (back.key.src, back.key.dst) = (there.key.dst, there.key.src);
            {
                let mut store = app.stream_store.write();
                store.insert_for_test(there);
                store.insert_for_test(back);
            }
            app.elapse_churn_floors_for_test();
            Ok(app)
        };
        let mut terminal = Terminal::new(TestBackend::new(110, 20))?;
        let mut lines = |app: &mut App| -> Result<Vec<String>, TestError> {
            terminal.draw(|frame| app.render(frame))?;
            let buffer = terminal.backend().buffer();
            Ok(buffer
                .content
                .chunks(usize::from(buffer.area.width))
                .map(|row| row.iter().map(|cell| cell.symbol()).collect())
                .collect())
        };
        let marked = |lines: &[String]| -> Vec<bool> {
            lines[4..7].iter().map(|l| l.contains('\u{26a0}')).collect()
        };

        for (lost, bad) in [(0, false), (5, true)] {
            assert_eq!(
                marked(&lines(&mut app_with(lost)?)?),
                [false, bad, false],
                "lost {lost}"
            );
        }

        let mut app = app_with(5)?;
        let first = lines(&mut app)?;
        assert!(
            first[2].trim_end().ends_with("View filter: none"),
            "{:?}",
            first[2]
        );
        app.call_list.move_down(3);
        let second = lines(&mut app)?;
        assert!(
            second[2].contains("View filter: none    \u{26a0} Loss 5.0 %, bad from 5 %"),
            "{:?}",
            second[2]
        );
        Ok(())
    }

    /// Selection resolution (Enter → stream detail, naming) must resolve
    /// from the cached display order, lock-free — index into the cache.
    #[test]
    fn stream_selection_resolves_from_cached_order() -> Result<(), TestError> {
        let mut app = App::new_test();
        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            push_rtp_stream(&mut ss, 0)?;
            push_rtp_stream(&mut ss, 1)?;
        }
        app.current_view = View::StreamList;
        app.sync_caches();
        app.stream_list.move_down(app.stream_displayed.keys.len());
        let key = controllers::get_selected_stream_key(&app).ok_or("selected stream")?;
        assert_eq!(key, app.stream_displayed.keys[1]);
        // Selection past the cached end (evicted rows): no panic, None.
        app.stream_list.move_to_bottom(100);
        assert_eq!(controllers::get_selected_stream_key(&app), None);
        Ok(())
    }

    /// Quality dashboard: stream churn refreshes the snapshot at the
    /// floor, never per tick; the first snapshot after opening the view
    /// is immediate.
    #[test]
    fn dashboard_snapshot_churn_is_floored() -> Result<(), TestError> {
        let mut app = App::new_test();
        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            push_rtp_stream(&mut ss, 0)?;
        }
        app.current_view = View::QualityDashboard;
        app.sync_caches(); // first snapshot: immediate
        let rows = app
            .dashboard_snapshot
            .as_ref()
            .ok_or("snapshot")?
            .rows
            .len();
        assert_eq!(rows, 1);

        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            push_rtp_stream(&mut ss, 1)?;
        }
        app.sync_caches();
        assert_eq!(
            app.dashboard_snapshot
                .as_ref()
                .ok_or("dashboard_snapshot is set")?
                .rows
                .len(),
            1,
            "churn within the floor must keep serving the cached snapshot"
        );

        app.elapse_churn_floors_for_test();
        app.sync_caches();
        assert_eq!(
            app.dashboard_snapshot
                .as_ref()
                .ok_or("dashboard_snapshot is set")?
                .rows
                .len(),
            2,
            "floor elapsed: snapshot must pick up the new stream"
        );
        Ok(())
    }

    /// Statistics view: the aggregate text is derived at the floor, not
    /// per tick (it walks every dialog).
    #[test]
    fn statistics_text_churn_is_floored() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![make_invite(
            "stats-1@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        app.current_view = View::Statistics;
        app.sync_caches();
        assert!(
            app.stats.text.contains("Dialogs:           1"),
            "first derivation is immediate: {}",
            app.stats.text
        );

        app.dialog_store
            .clone()
            .write()
            .process_message(make_invite("stats-2@test", "1003", "1004", base_ts())?);
        app.sync_caches();
        assert!(
            app.stats.text.contains("Dialogs:           1"),
            "churn within the floor must keep the cached text"
        );

        app.elapse_churn_floors_for_test();
        app.sync_caches();
        assert!(
            app.stats.text.contains("Dialogs:           2"),
            "floor elapsed: text must pick up the new dialog: {}",
            app.stats.text
        );
        Ok(())
    }

    /// A merged multi-selection ladder interleaves its dialogs in time
    /// order, whatever order they were checked in, and keeps each row's
    /// provenance in step with it.
    #[test]
    fn a_merged_ladder_is_in_time_order_with_matching_provenance() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let later = base_ts() + chrono::TimeDelta::seconds(10);
        let mut app = App::with_processed_messages(vec![
            make_invite("m-late@test", "1001", "1002", later)?,
            make_invite("m-early@test", "1003", "1004", base_ts())?,
        ]);
        app.current_view = View::CallFlow("m-late@test".to_string());
        app.flow.merged_calls = vec!["m-late@test".to_string(), "m-early@test".to_string()];
        app.sync_caches();
        let cids: Vec<&str> = app
            .flow
            .ladder
            .index_map
            .iter()
            .map(|(c, _)| c.as_str())
            .collect();
        assert_eq!(cids, vec!["m-early@test", "m-late@test"]);
        Ok(())
    }

    /// RTP codec segments feed only a plain ladder with RTP bars on: with the
    /// bars off, none are fetched and the ladder key carries no stream
    /// generation, so stream churn cannot force a relayout.
    #[test]
    fn a_ladder_without_rtp_bars_ignores_the_stream_store() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![make_invite(
            "nobars@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        app.current_view = View::CallFlow("nobars@test".to_string());
        app.flow.show_rtp = false;
        app.sync_caches();
        assert_eq!(app.flow.ladder.streams_scope, None);
        assert_eq!(
            app.flow.ladder.key.as_ref().map(|k| k.media_rev),
            Some(None)
        );
        Ok(())
    }

    /// Send one RTP packet with sequence `seq` from 10.0.0.1:20000 to
    /// 10.0.0.2:30000 (SSRC 0xCAFE) into `ss`.
    fn send_rtp(ss: &mut crate::rtp::stream_store::StreamStore, seq: u16) -> Result<(), TestError> {
        let ts = chrono::DateTime::from_timestamp(1_718_452_801, 0).ok_or("a valid timestamp")?
            + chrono::TimeDelta::milliseconds(20 * i64::from(seq));
        let parsed = crate::capture::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: ts,
            src_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            dst_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 20000,
            dst_port: 30000,
            transport: crate::capture::parse::TransportProto::Udp,
            payload: vec![0u8; 172].into(),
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
        let rtp = crate::rtp::parser::RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: seq,
            timestamp: u32::from(seq) * 160,
            ssrc: 0xCAFE,
            payload_offset: 12,
        };
        ss.process_rtp(&parsed, &rtp, ts);
        Ok(())
    }

    /// The labels of the cached ladder's RTP stream rows.
    fn stream_row_labels(app: &App) -> Vec<String> {
        app.ladder_rtp_rows_for_test()
            .into_iter()
            .map(|(_, _, label)| label)
            .collect()
    }

    /// A stream row's packet count follows the store as packets arrive,
    /// although per-packet updates do not move the store's generation. The
    /// refresh is floored like every other churn-driven relayout (#495).
    #[test]
    fn stream_rows_follow_live_packet_counts() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![make_invite(
            "live@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            send_rtp(&mut ss, 1)?;
            ss.link_to_dialog(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                30000,
                "live@test",
            );
        }
        app.current_view = View::CallFlow("live@test".to_string());
        app.flow.show_rtp = true;
        app.sync_caches();
        assert_eq!(
            stream_row_labels(&app),
            vec!["RTP (PCMU) one-way 1 20000\u{2192}30000".to_string()]
        );

        let generation = {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            let g = ss.generation();
            send_rtp(&mut ss, 2)?;
            send_rtp(&mut ss, 3)?;
            assert_eq!(ss.generation(), g, "per-packet updates keep the generation");
            g
        };
        app.elapse_churn_floors_for_test();
        app.sync_caches();
        assert_eq!(
            stream_row_labels(&app),
            vec!["RTP (PCMU) one-way 3 20000\u{2192}30000".to_string()],
            "the count follows the store at generation {generation}"
        );
        Ok(())
    }

    /// Enter on a stream's row opens THAT stream's detail, not the call's
    /// first stream: with one row per stream, the row names the stream (#495).
    #[test]
    fn enter_on_a_stream_row_opens_that_stream() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite, test_stream};
        let mut app = App::with_processed_messages(vec![make_invite(
            "pick@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        let second = test_stream(2, Some("pick@test"));
        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            ss.insert_for_test(test_stream(1, Some("pick@test")));
            ss.insert_for_test(second.clone());
        }
        app.current_view = View::CallFlow("pick@test".to_string());
        app.flow.show_rtp = true;
        // Rows: the INVITE, then the streams in first-packet order (SSRC 1's
        // source port sorts first at equal times). Row 2 is SSRC 2.
        app.flow.selected = 2;
        let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 30))?;
        terminal.draw(|frame| app.render(frame))?;
        assert_eq!(app.flow.cached_msg_count, 3, "fixture: three rows");
        app.handle_key(KeyCode::Enter);
        assert_eq!(app.current_view, View::StreamDetail(second.key));
        Ok(())
    }

    /// The extended view draws the streams of every leg it shows, not only
    /// the anchor dialog's: two legs with different Call-IDs, joined by
    /// their RFC 7989 Session-ID, each with one stream (#495).
    #[test]
    fn the_extended_view_draws_every_legs_streams() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, raw_sip};
        let leg = |cid: &str, from: std::net::IpAddr, to: std::net::IpAddr| {
            let raw = raw_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    &format!("Call-ID: {cid}"),
                    "CSeq: 1 INVITE",
                    "Session-ID: ab30317f1a784dc48ff824d0d3715d86;remote=00000000000000000000000000000000",
                    "Content-Length: 0",
                ],
            );
            crate::sip::parser::parse_sip(
                &raw,
                base_ts(),
                from,
                to,
                5060,
                5060,
                crate::capture::parse::TransportProto::Udp,
            )
            .map_err(|e| format!("parse INVITE: {e:?}"))
        };
        let ip = |d: u8| std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, d));
        let mut app = App::with_processed_messages(vec![
            leg("leg-a@test", ip(1), ip(2))?,
            leg("leg-b@test", ip(2), ip(3))?,
        ]);
        {
            let ss = app.stream_store.clone();
            let mut ss = ss.write();
            ss.insert_for_test(controllers::test_support::test_stream(
                1,
                Some("leg-a@test"),
            ));
            ss.insert_for_test(controllers::test_support::test_stream(
                2,
                Some("leg-b@test"),
            ));
        }
        app.current_view = View::CallFlow("leg-a@test".to_string());
        app.flow.show_rtp = true;
        app.sync_caches();
        assert_eq!(stream_row_labels(&app).len(), 1, "the plain view: one leg");
        app.flow.extended = true;
        app.sync_caches();
        assert_eq!(
            app.flow
                .ladder
                .index_map
                .iter()
                .filter(|(c, _)| c == "leg-b@test")
                .count(),
            1,
            "fixture: the extended view joins the second leg"
        );
        assert_eq!(
            stream_row_labels(&app).len(),
            2,
            "the extended view: both legs' streams"
        );
        Ok(())
    }

    /// A single dialog's ladder carries the dialog's post-dial delay on its
    /// first 180.
    #[test]
    fn a_dialog_ladder_annotates_its_post_dial_delay() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite, make_response};
        let mut app = App::with_processed_messages(vec![
            make_invite("pdd@test", "1001", "1002", base_ts())?,
            make_response(
                "180 Ringing",
                "pdd@test",
                "INVITE",
                base_ts() + chrono::TimeDelta::milliseconds(250),
            )?,
        ]);
        app.current_view = View::CallFlow("pdd@test".to_string());
        app.sync_caches();
        let notes: Vec<&str> = app
            .flow
            .ladder
            .rows
            .iter()
            .filter_map(|r| r.pdd_note.as_deref())
            .collect();
        assert_eq!(notes, vec!["  PDD: 250ms"]);
        Ok(())
    }

    /// Extended/merged call-flow: a busy store must not force a full
    /// multi-leg relayout every tick — the ladder key holds the adopted
    /// store generation until the churn floor elapses.
    #[test]
    fn extended_ladder_holds_store_generation_under_churn() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![make_invite(
            "ext-1@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        app.current_view = View::CallFlow("ext-1@test".to_string());
        app.flow.extended = true;
        app.sync_caches();
        let g0 = match &app.flow.ladder.key {
            Some(LadderKey {
                source: LadderSource::ExtendedStore(g),
                ..
            }) => *g,
            other => return Err(format!("expected extended ladder key, got {other:?}").into()),
        };

        app.dialog_store
            .clone()
            .write()
            .process_message(make_invite("ext-2@test", "1003", "1004", base_ts())?);
        app.sync_caches();
        match &app.flow.ladder.key {
            Some(LadderKey {
                source: LadderSource::ExtendedStore(g),
                ..
            }) => assert_eq!(
                *g, g0,
                "store churn within the floor must hold the adopted generation"
            ),
            other => return Err(format!("expected extended ladder key, got {other:?}").into()),
        }

        app.elapse_churn_floors_for_test();
        app.sync_caches();
        match &app.flow.ladder.key {
            Some(LadderKey {
                source: LadderSource::ExtendedStore(g),
                ..
            }) => assert!(
                *g > g0,
                "floor elapsed: the new store generation must be adopted"
            ),
            other => return Err(format!("expected extended ladder key, got {other:?}").into()),
        }
        Ok(())
    }

    // ── Contended-store render ticks (busy-capture flicker) ────────
    //
    // ratatui resets the back buffer after every completed frame, so a
    // frame whose main view silently skips rendering (store lock lost to
    // the processing thread) flushes a BLANK pane and the next frame
    // repaints it — a visible flicker every few seconds on a busy box.
    // The contract: a contended tick skips the whole frame (nothing is
    // flushed, previous frame stays on screen), and sustained contention
    // eventually forces a blocking frame instead of starving the UI.

    /// Concatenate every cell symbol of the test backend's buffer into one
    /// string, for substring assertions on the rendered frame.
    fn backend_text(terminal: &Terminal<ratatui::backend::TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    /// A tick under a contended dialog-store write lock skips the frame
    /// and leaves the previous frame on screen (no blank flash).
    #[test]
    fn contended_dialog_write_lock_must_not_blank_the_frame() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![make_invite(
            "flicker@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        app.sync_caches();
        assert!(draw_frame(&mut terminal, &mut app)?);
        let before = terminal.backend().buffer().clone();
        assert!(
            backend_text(&terminal).contains("1001"),
            "sanity: the call row is on screen before contention"
        );

        // The processing thread holds the write lock for this whole tick.
        let ds = app.dialog_store.clone();
        let _writer = ds.write();
        app.sync_caches(); // the real loop runs this every tick too
        let drew = draw_frame(&mut terminal, &mut app)?;
        assert!(!drew, "a tick under a contended store must skip the frame");
        assert_eq!(
            terminal.backend().buffer(),
            &before,
            "a skipped tick must leave the previous frame on screen (no blank flash)"
        );
        Ok(())
    }

    /// A contended stream-store write lock also skips the whole frame —
    /// rendering needs a consistent snapshot of BOTH stores or none.
    #[test]
    fn contended_stream_write_lock_also_skips_the_frame() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![make_invite(
            "flicker-ss@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        app.sync_caches();
        assert!(draw_frame(&mut terminal, &mut app)?);
        let before = terminal.backend().buffer().clone();

        let ss = app.stream_store.clone();
        let _writer = ss.write();
        let drew = draw_frame(&mut terminal, &mut app)?;
        assert!(
            !drew,
            "the frame renders from a consistent snapshot of BOTH stores or not at all"
        );
        assert_eq!(terminal.backend().buffer(), &before);
        Ok(())
    }

    /// Contention on the very first tick (nothing drawn yet) skips
    /// without panicking or flushing anything.
    #[test]
    fn first_tick_under_contention_skips_cleanly() -> Result<(), TestError> {
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::new_test();
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        let ds = app.dialog_store.clone();
        let _writer = ds.write();
        // Nothing drawn yet: skipping must not panic or flush anything.
        assert!(!draw_frame(&mut terminal, &mut app)?);
        Ok(())
    }

    /// Once contention clears the next tick draws again, and the
    /// successful draw resets the skip counter (a stale counter would
    /// force a blocking read and deadlock on the same-thread guard).
    #[test]
    fn tick_after_contention_clears_redraws_and_resets_the_skip_counter() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![make_invite(
            "recover@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        app.sync_caches();
        assert!(draw_frame(&mut terminal, &mut app)?);

        let ds = app.dialog_store.clone();
        {
            let _writer = ds.write();
            assert!(!draw_frame(&mut terminal, &mut app)?);
        }
        // Contention cleared: the next tick draws again.
        assert!(draw_frame(&mut terminal, &mut app)?);
        assert!(backend_text(&terminal).contains("1001"));
        // And the successful draw reset the skip counter: a fresh
        // contended tick skips (a stale counter would block forever here,
        // deadlocking on the same-thread write guard).
        let _writer = ds.write();
        assert!(!draw_frame(&mut terminal, &mut app)?);
        Ok(())
    }

    /// After FORCED_DRAW_AFTER_SKIPS consecutive skipped ticks, the next
    /// tick takes blocking reads and draws — contention never starves
    /// the UI indefinitely.
    #[test]
    fn sustained_contention_forces_a_blocking_frame() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![make_invite(
            "starve@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        app.sync_caches();
        assert!(draw_frame(&mut terminal, &mut app)?);

        let ds = app.dialog_store.clone();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || -> Result<(), String> {
            let guard = ds.write();
            locked_tx
                .send(())
                .map_err(|e| format!("signal the lock: {e}"))?;
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(guard);
            Ok(())
        });
        locked_rx.recv()?;
        for _ in 0..FORCED_DRAW_AFTER_SKIPS {
            assert!(
                !draw_frame(&mut terminal, &mut app)?,
                "ticks under contention skip while below the force threshold"
            );
        }
        // The next tick refuses to starve: it takes blocking reads and
        // draws as soon as the writer releases.
        assert!(draw_frame(&mut terminal, &mut app)?);
        writer.join().map_err(|_| "thread panicked")??;
        Ok(())
    }

    /// WS4.3c: one CallFlow frame lays out the ladder AT MOST once; an
    /// unchanged dialog + unchanged layout inputs mean the next frame lays
    /// out ZERO times (style-only inputs like the color mode re-style the
    /// cached layout); a store mutation re-derives exactly once.
    #[test]
    fn call_flow_frame_lays_out_ladder_at_most_once() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite, make_ok};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![make_invite(
            "flow-1@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        app.current_view = View::CallFlow("flow-1@test".to_string());
        let calls = || call_flow::prepare::LAYOUT_CALLS.with(|c| c.get());
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;

        let before = calls();
        terminal.draw(|f| app.render(f))?;
        let first = calls() - before;
        assert!(
            first <= 1,
            "one frame must lay out the ladder at most once, did {first}x"
        );

        let mid = calls();
        terminal.draw(|f| app.render(f))?;
        assert_eq!(
            calls() - mid,
            0,
            "unchanged data: the next frame must reuse the cached layout"
        );

        // Style-only input change: re-style the cached layout, no re-layout.
        app.color_mode = ColorMode::CallId;
        terminal.draw(|f| app.render(f))?;
        assert_eq!(
            calls() - mid,
            0,
            "a color-mode change is style-only and must not re-layout"
        );

        // A store mutation must re-derive the layout exactly once.
        app.dialog_store.write().process_message(make_ok(
            "flow-1@test",
            base_ts() + chrono::TimeDelta::seconds(1),
        )?);
        terminal.draw(|f| app.render(f))?;
        assert_eq!(
            calls() - mid,
            1,
            "a dialog mutation must re-derive the layout exactly once"
        );
        Ok(())
    }

    /// The status-bar dialog counts must refresh from the store on the
    /// event-loop tick itself — not as a render side effect.
    #[test]
    fn sync_caches_refreshes_dialog_counts_without_rendering() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![
            make_invite("sync-1@test", "1001", "1002", base_ts())?,
            make_invite("sync-2@test", "1003", "1004", base_ts())?,
        ]);
        assert_eq!(app.cached_dialog_count, 0, "no tick has run yet");
        app.sync_caches();
        assert_eq!(app.cached_dialog_count, 2);
        assert_eq!(app.cached_displayed_count, 2);
        Ok(())
    }

    /// The call list's `#` is the dialog's own number, given when it was
    /// first seen: a search that hides the first two rows, or a reversed sort,
    /// shows the third dialog as 3, never as its row position.
    #[test]
    fn the_index_column_is_the_dialog_number_not_the_row() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![
            make_invite("num-1@test", "1001", "1002", base_ts())?,
            make_invite("num-2@test", "1003", "1004", base_ts())?,
            make_invite("num-3@test", "1005", "1006", base_ts())?,
        ]);
        // The number after each row's checkbox, top to bottom.
        let numbers = |app: &mut App| -> Result<Vec<String>, TestError> {
            app.elapse_churn_floors_for_test();
            app.sync_caches();
            let mut terminal = Terminal::new(TestBackend::new(120, 12))?;
            terminal.draw(|f| app.render(f))?;
            Ok((0..12u16)
                .map(|y| {
                    (0..120u16)
                        .map(|x| terminal.backend().buffer()[(x, y)].symbol().to_string())
                        .collect::<String>()
                })
                .filter(|line| line.contains("INVITE"))
                .filter_map(|line| {
                    let (_, rest) = line.split_once(']')?;
                    rest.split_whitespace().next().map(str::to_string)
                })
                .collect())
        };
        assert_eq!(
            numbers(&mut app)?,
            ["1", "2", "3"],
            "every dialog shows its number"
        );
        app.search_query = "1005".to_string();
        assert_eq!(numbers(&mut app)?, ["3"], "a search keeps the number");
        app.search_query.clear();
        app.call_list.reverse_sort();
        assert_eq!(
            numbers(&mut app)?,
            ["3", "2", "1"],
            "a reversed sort keeps it"
        );
        // A number wider than the box is shown whole, never cut short.
        if let Some(d) = app.dialog_store.write().get_mut("num-3@test") {
            d.number = 123_456;
        }
        app.dialog_store.write().retain(|_| true); // a change the tick sees
        app.elapse_churn_floors_for_test();
        app.sync_caches();
        let mut terminal = Terminal::new(TestBackend::new(120, 12))?;
        terminal.draw(|f| app.render(f))?;
        let shown = (0..12u16).any(|y| {
            let line: String = (0..120u16)
                .map(|x| terminal.backend().buffer()[(x, y)].symbol().to_string())
                .collect();
            line.contains(" 123456 ") && line.contains("INVITE")
        });
        assert!(shown, "the six-digit number is shown whole");
        Ok(())
    }

    /// Sticky-bottom autoscroll is tick logic, not render logic: with the
    /// selection on the last row and new dialogs arriving, sync_caches()
    /// must pull the selection to the new bottom.
    #[test]
    fn sync_caches_applies_sticky_bottom_autoscroll() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![make_invite(
            "auto-1@test",
            "1001",
            "1002",
            base_ts(),
        )?]);
        app.call_list.autoscroll = true;
        app.sync_caches(); // selection on row 0 == last row; rows recorded
        assert_eq!(app.last_rendered_dialog_rows, 1);

        // Two more dialogs arrive; the churn floor elapses before the next
        // tick (sticky-bottom follows at the refresh cadence, ≤300 ms).
        for cid in ["auto-2@test", "auto-3@test"] {
            let msg = make_invite(cid, "1005", "1006", base_ts())?;
            app.dialog_store.write().process_message(msg);
        }
        app.elapse_churn_floors_for_test();
        app.sync_caches();
        assert_eq!(app.last_rendered_dialog_rows, 3);
        assert_eq!(
            app.call_list.selected(),
            2,
            "selection must follow the new bottom row"
        );
        Ok(())
    }

    /// sngrep mode, autoscroll as sngrep users know it: off at start;
    /// `A` jumps to the newest dialog at once; while on every new dialog
    /// pulls the cursor from wherever it was; a hand move (arrow, page key,
    /// Home/End, mouse wheel) or the search key turns it off; the `A`
    /// indicator sits in the header's first cell; a descending sort makes
    /// the top row the newest.
    #[test]
    fn sngrep_mode_autoscroll_follows_sngrep() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use crossterm::event::{KeyEvent, KeyModifiers, MouseEventKind};
        use ratatui::{Terminal, backend::TestBackend};
        let press = |app: &mut App, code: KeyCode| {
            controllers::handle_key_event(app, KeyEvent::new(code, KeyModifiers::NONE));
        };
        let arrive = |app: &mut App, cid: &str| -> Result<(), TestError> {
            let msg = make_invite(cid, "1005", "1006", base_ts())?;
            app.dialog_store.write().process_message(msg);
            app.elapse_churn_floors_for_test();
            app.sync_caches();
            Ok(())
        };
        let mut app = App::with_processed_messages(vec![
            make_invite("sa-1@test", "1001", "1002", base_ts())?,
            make_invite("sa-2@test", "1001", "1002", base_ts())?,
            make_invite("sa-3@test", "1001", "1002", base_ts())?,
        ]);
        // As App::new sets it for sngrep mode.
        app.theme.sngrep = true;
        app.call_list.autoscroll = false;
        app.sync_caches();
        assert_eq!(
            app.call_list.selected(),
            0,
            "the cursor starts on the first row"
        );

        // Off: a new dialog leaves the cursor where it is.
        arrive(&mut app, "sa-4@test")?;
        assert_eq!(app.call_list.selected(), 0, "off: cursor stays");

        // 1. A: on, and the cursor is on the newest row at the next tick.
        press(&mut app, KeyCode::Char('A'));
        assert!(app.call_list.autoscroll, "A turns autoscroll on");
        app.sync_caches();
        assert_eq!(app.call_list.selected(), 3, "A jumps to the newest");

        // 4. The header shows sngrep's `A` while on.
        let mut terminal = Terminal::new(TestBackend::new(120, 12))?;
        terminal.draw(|f| app.render(f))?;
        let header_row = (0..12u16)
            .find(|&y| {
                let line: String = (0..120u16)
                    .map(|x| terminal.backend().buffer()[(x, y)].symbol().to_string())
                    .collect();
                line.contains("Method")
            })
            .ok_or("no header row")?;
        assert_eq!(
            terminal.backend().buffer()[(0, header_row)].symbol(),
            "A",
            "the header starts with sngrep's A while autoscroll is on"
        );

        // 2. While on, a new dialog pulls the cursor wherever it was.
        app.call_list.move_to_top(); // not a key: autoscroll stays on
        arrive(&mut app, "sa-5@test")?;
        assert_eq!(app.call_list.selected(), 4, "follows the newest");

        // 3. Every hand move turns it off; A resumes.
        for code in [
            KeyCode::Up,
            KeyCode::Down,
            KeyCode::Char('k'),
            KeyCode::Char('j'),
            KeyCode::PageUp,
            KeyCode::PageDown,
            KeyCode::Home,
            KeyCode::End,
        ] {
            app.call_list.autoscroll = true;
            press(&mut app, code);
            assert!(!app.call_list.autoscroll, "{code:?} must stop autoscroll");
        }
        app.call_list.autoscroll = true;
        controllers::handle_key_event(
            &mut app,
            KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL),
        );
        assert!(!app.call_list.autoscroll, "Ctrl+F must stop autoscroll");
        app.call_list.autoscroll = true;
        controllers::handle_mouse_event(&mut app, MouseEventKind::ScrollUp);
        assert!(
            !app.call_list.autoscroll,
            "the mouse wheel must stop autoscroll"
        );
        app.call_list.autoscroll = true;
        press(&mut app, KeyCode::Char('/'));
        assert!(!app.call_list.autoscroll, "the search must stop autoscroll");
        app.search_active = false;

        // Off: the header loses its `A`, new dialogs leave the cursor.
        app.call_list.move_to_top();
        arrive(&mut app, "sa-6@test")?;
        assert_eq!(
            app.call_list.selected(),
            0,
            "off: a new dialog leaves the cursor"
        );
        terminal.draw(|f| app.render(f))?;
        assert_ne!(
            terminal.backend().buffer()[(0, header_row)].symbol(),
            "A",
            "off: the header loses its A"
        );

        // Descending sort: sngrep's "last" is the top row.
        press(&mut app, KeyCode::Char('z')); // sngrep z = reverse sort
        assert!(!app.call_list.sort_ascending(), "z reverses the sort");
        app.call_list.move_down(app.displayed.ids.len());
        press(&mut app, KeyCode::Char('A'));
        app.sync_caches();
        assert_eq!(app.call_list.selected(), 0, "descending: newest on top");
        Ok(())
    }

    /// sipnab's own mode keeps its autoscroll: on at start, sticky-bottom
    /// (a cursor elsewhere is not yanked), arrows do not turn it off, and
    /// no `A` in the header.
    #[test]
    fn sipnab_mode_autoscroll_unchanged() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use crossterm::event::{KeyEvent, KeyModifiers};
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let fresh = App::new(ds, ss, Theme::default(), Keymap::default());
        assert!(
            fresh.call_list.autoscroll,
            "sipnab mode starts with autoscroll on"
        );
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let mut th = Theme::default();
        enable_sngrep_mode(&mut th);
        let sng = App::new(ds, ss, th, Keymap::default());
        assert!(
            !sng.call_list.autoscroll,
            "sngrep mode starts with autoscroll off"
        );

        let mut app = App::with_processed_messages(vec![
            make_invite("sm-1@test", "1001", "1002", base_ts())?,
            make_invite("sm-2@test", "1001", "1002", base_ts())?,
        ]);
        app.call_list.autoscroll = true;
        app.sync_caches();
        controllers::handle_key_event(&mut app, KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert!(
            app.call_list.autoscroll,
            "arrows keep autoscroll in sipnab mode"
        );
        assert_eq!(
            app.call_list.selected(),
            0,
            "Up on the first row stays there"
        );
        let msg = make_invite("sm-3@test", "1005", "1006", base_ts())?;
        app.dialog_store.write().process_message(msg);
        app.elapse_churn_floors_for_test();
        app.sync_caches();
        assert_eq!(
            app.call_list.selected(),
            0,
            "sticky-bottom never yanks a cursor elsewhere"
        );
        Ok(())
    }

    /// Field crash regression: with the selection on the bottom row of a
    /// short window (saved scroll offset 3), narrowing the search so only
    /// two rows remain displayed panicked the next render pass with
    /// "range start index 3 out of range for slice of length 2"
    /// (call_list.rs visible-window slice). The render must survive and
    /// the tick must clamp the selection back onto a real row.
    #[test]
    fn call_list_render_survives_display_shrink_with_stale_offset() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![
            make_invite("keep-1@test", "1001", "1002", base_ts())?,
            make_invite("keep-2@test", "1003", "1004", base_ts())?,
            make_invite("drop-3@test", "1005", "1006", base_ts())?,
            make_invite("drop-4@test", "1007", "1008", base_ts())?,
        ]);
        // 6-row terminal: 3 status lines + f-key bar + table header leave
        // exactly ONE visible data row, so selecting the bottom row stores
        // scroll offset 3 in the table state.
        let mut terminal = Terminal::new(TestBackend::new(120, 6))?;
        app.sync_caches();
        assert_eq!(app.displayed.ids.len(), 4);
        app.call_list.move_to_bottom(app.displayed.ids.len());
        terminal.draw(|f| app.render(f))?;

        // Narrow the search: only the two "keep" dialogs stay displayed.
        app.search_query = "keep".into();
        app.sync_caches();
        terminal.draw(|f| app.render(f))?; // panicked before the fix

        assert!(
            app.call_list.selected() < 2,
            "selection must be clamped to the shrunken list, got {}",
            app.call_list.selected()
        );
        Ok(())
    }

    /// Same defect class in the stream list: a stale bottom-row selection
    /// plus a search that narrows the displayed streams must not push the
    /// visible-window slice start past the list length.
    #[test]
    fn stream_list_render_survives_display_shrink_with_stale_selection() -> Result<(), TestError> {
        use ratatui::{Terminal, backend::TestBackend};
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        {
            let mut store = ss.write();
            let ts =
                chrono::DateTime::from_timestamp(1_700_000_000, 0).ok_or("a valid timestamp")?;
            for i in 0..4u16 {
                let parsed = crate::capture::ParsedPacket {
                    frame_bytes: None,
                    frame: None,
                    timestamp: ts,
                    src_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    dst_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                    src_port: 20000 + i * 2,
                    dst_port: 30000 + i * 2,
                    transport: crate::capture::parse::TransportProto::Udp,
                    payload: vec![0u8; 172].into(),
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
                let rtp = crate::rtp::parser::RtpHeader {
                    version: 2,
                    padding: false,
                    extension: false,
                    csrc_count: 0,
                    marker: false,
                    payload_type: 0,
                    sequence: 1,
                    timestamp: 0,
                    ssrc: 0xAAAA_0000 + u32::from(i),
                    payload_offset: 12,
                };
                store.process_rtp(&parsed, &rtp, ts);
            }
            // Link only one stream to a dialog: a Call-ID search will keep
            // just this one displayed.
            store.link_to_dialog(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                30000,
                "keep-1@test",
            );
        }
        let mut app = App::new(ds, ss, Theme::default(), Keymap::default());
        app.current_view = View::StreamList;
        let mut terminal = Terminal::new(TestBackend::new(120, 7))?;
        app.stream_list.move_to_bottom(4);
        terminal.draw(|f| app.render(f))?;

        // Narrow the search so a single stream remains displayed.
        app.search_query = "keep-1".into();
        terminal.draw(|f| app.render(f))?; // panicked before the fix
        Ok(())
    }

    /// Enter with multiple rows checked (`[*]`) must open a flow showing ALL
    /// checked dialogs' messages merged chronologically — not just the
    /// cursor (>) row's dialog — and drilling into a row must open the raw
    /// view of THAT row's dialog.
    #[test]
    fn enter_with_multi_selection_shows_all_checked_dialogs() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use crossterm::event::KeyCode;
        use ratatui::{Terminal, backend::TestBackend};
        let mut app = App::with_processed_messages(vec![
            make_invite("a@test", "1001", "1002", base_ts())?,
            make_invite(
                "b@test",
                "1003",
                "1004",
                base_ts() + chrono::TimeDelta::seconds(5),
            )?,
            make_invite(
                "c@test",
                "1005",
                "1006",
                base_ts() + chrono::TimeDelta::seconds(10),
            )?,
        ]);
        let mut terminal = Terminal::new(TestBackend::new(120, 24))?;
        terminal.draw(|f| app.render(f))?;

        // Check rows 0 (a@test) and 2 (c@test), cursor ends on row 2.
        app.handle_key(KeyCode::Char(' '));
        app.handle_key(KeyCode::Down);
        app.handle_key(KeyCode::Down);
        app.handle_key(KeyCode::Char(' '));
        app.handle_key(KeyCode::Enter);
        assert!(matches!(app.current_view, View::CallFlow(_)));
        terminal.draw(|f| app.render(f))?;

        // The ladder must contain message rows from BOTH checked dialogs.
        let row_cids: std::collections::HashSet<&str> = app
            .flow
            .ladder
            .rows
            .iter()
            .filter(|r| matches!(r.kind, call_flow::prepare::RowKind::Message { .. }))
            .map(|r| r.call_id.as_str())
            .collect();
        assert_eq!(
            row_cids,
            ["a@test", "c@test"].into_iter().collect(),
            "flow must merge all checked dialogs, got rows from {row_cids:?}"
        );

        // Row 0 is a@test's INVITE (earliest); Enter must open ITS raw view.
        app.handle_key(KeyCode::Enter);
        match &app.current_view {
            View::RawMessage {
                call_id,
                message_index,
            } => {
                assert_eq!(call_id, "a@test", "raw view must show the row's own dialog");
                assert_eq!(*message_index, 0);
            }
            v => return Err(format!("expected RawMessage view, got {v:?}").into()),
        }
        Ok(())
    }

    /// A single checked row (or none) keeps the classic behavior: Enter
    /// opens the cursor row's dialog flow.
    #[test]
    fn enter_with_single_or_no_selection_opens_cursor_dialog() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use crossterm::event::KeyCode;
        let mut app = App::with_processed_messages(vec![
            make_invite("a@test", "1001", "1002", base_ts())?,
            make_invite(
                "b@test",
                "1003",
                "1004",
                base_ts() + chrono::TimeDelta::seconds(5),
            )?,
        ]);
        app.sync_caches();
        // No checkboxes: cursor row wins.
        app.handle_key(KeyCode::Down);
        app.handle_key(KeyCode::Enter);
        assert_eq!(app.current_view, View::CallFlow("b@test".to_string()));
        app.handle_key(KeyCode::Esc);
        // One checkbox on the cursor row: same as classic single-dialog open.
        app.handle_key(KeyCode::Char(' '));
        app.handle_key(KeyCode::Enter);
        assert_eq!(app.current_view, View::CallFlow("b@test".to_string()));
        Ok(())
    }

    /// Render one frame and return the given buffer row as a string.
    fn rendered_row(app: &mut App, width: u16, height: u16, y: u16) -> Result<String, TestError> {
        use ratatui::{Terminal, backend::TestBackend};
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        terminal.draw(|f| app.render(f))?;
        let buf = terminal.backend().buffer().clone();
        Ok((0..width)
            .map(|x| buf[(x, y)].symbol().to_string())
            .collect())
    }

    /// Field incident regression (the "filter does not work" report): a
    /// search query persisted with Enter keeps narrowing the call list, so
    /// it must stay VISIBLE on the status line after leaving search mode —
    /// otherwise a later filter change appears broken (148 dialogs, match
    /// expression `(method == 'OPTIONS' OR method == 'INVITE')`, yet "4
    /// displayed" because an invisible query "559" was still ANDed in).
    #[test]
    fn persisted_search_query_stays_visible_on_status_line() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite};
        use crossterm::event::KeyCode;
        let mut app = App::with_processed_messages(vec![
            make_invite("x559@test", "1001", "1002", base_ts())?,
            make_invite("other@test", "1003", "1004", base_ts())?,
        ]);
        app.handle_key(KeyCode::F(3));
        for c in "559".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        // Enter commits the query AND opens the highlighted row's flow;
        // Esc returns to the call list with the query still persisted.
        app.handle_key(KeyCode::Enter);
        assert!(!app.search_active);
        assert!(matches!(app.current_view, View::CallFlow(_)));
        app.handle_key(KeyCode::Esc);
        assert_eq!(app.current_view, View::CallList);
        assert_eq!(app.search_query, "559");
        app.sync_caches();
        assert_eq!(
            app.cached_displayed_count, 1,
            "persisted query must narrow the list (that is its point)"
        );
        let line3 = rendered_row(&mut app, 120, 24, 2)?;
        assert!(
            line3.contains("559"),
            "a query that still narrows the list must be visible on the \
             status line, got: {line3:?}"
        );
        Ok(())
    }

    /// F9 (clear filter) must clear EVERYTHING that narrows the call list —
    /// the match expression AND the persisted search query — restoring the
    /// full dialog count. Mirrors the field incident's dialog population
    /// (OPTIONS + INVITE) and its exact match expression.
    #[test]
    fn clear_filter_key_clears_match_expression_and_search() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite, make_request};
        use crossterm::event::KeyCode;
        let mut messages: Vec<crate::sip::SipMessage> = (0..6)
            .map(|i| {
                make_request(
                    "OPTIONS",
                    &format!("opt-{i}@test"),
                    "sipsak",
                    "proxy",
                    base_ts() + chrono::TimeDelta::seconds(i),
                )
            })
            .collect::<Result<_, _>>()?;
        messages.push(make_invite(
            "inv-559@test",
            "1001",
            "1002",
            base_ts() + chrono::TimeDelta::seconds(10),
        )?);
        messages.push(make_invite(
            "inv-2@test",
            "1003",
            "1004",
            base_ts() + chrono::TimeDelta::seconds(11),
        )?);
        let mut app = App::with_processed_messages(messages);

        // The incident's exact match expression: matches ALL 8 dialogs.
        let expr = "(method == 'OPTIONS' OR method == 'INVITE')";
        app.active_filter = Some(crate::sip::dsl::FilterExpr::parse(expr)?);
        app.active_filter_text = expr.to_string();
        app.sync_caches();
        assert_eq!(
            app.cached_displayed_count, 8,
            "the filter alone hides nothing"
        );

        // A persisted search query silently narrows to 1.
        app.handle_key(KeyCode::F(3));
        for c in "559".chars() {
            app.handle_key(KeyCode::Char(c));
        }
        // Enter commits the query and opens the row's flow; Esc back.
        app.handle_key(KeyCode::Enter);
        app.handle_key(KeyCode::Esc);
        app.sync_caches();
        assert_eq!(app.cached_displayed_count, 1);

        // F9 must restore the full list: no invisible narrowing survives.
        app.handle_key(KeyCode::F(9));
        app.sync_caches();
        assert!(app.active_filter.is_none());
        assert_eq!(app.search_query, "", "F9 must also drop the search query");
        assert_eq!(
            app.cached_displayed_count, 8,
            "after clear-filter every dialog must be displayed again"
        );
        Ok(())
    }

    /// Field report: "the PDD shown looks like the length of the call".
    /// Pin the semantics with a call whose PDD (INVITE→180 = 1.5 s) and
    /// length (INVITE→final 200 = 61.5 s) are wildly different: the PDD
    /// column must show the 1.5 s, and the call length must be visible in
    /// its own Duration column — both values available, never conflated.
    #[test]
    fn pdd_column_is_pdd_and_duration_column_is_call_length() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite, make_request, make_response};
        let t0 = base_ts();
        let mut app = App::with_processed_messages(vec![
            make_invite("call-pdd@test", "1001", "1002", t0)?,
            make_response(
                "180 Ringing",
                "call-pdd@test",
                "INVITE",
                t0 + chrono::TimeDelta::milliseconds(1500),
            )?,
            make_response(
                "200 OK",
                "call-pdd@test",
                "INVITE",
                t0 + chrono::TimeDelta::seconds(3),
            )?,
            make_request(
                "BYE",
                "call-pdd@test",
                "1001",
                "1002",
                t0 + chrono::TimeDelta::seconds(61),
            )?,
            make_response(
                "200 OK",
                "call-pdd@test",
                "BYE",
                t0 + chrono::TimeDelta::milliseconds(61_500),
            )?,
        ]);
        app.sync_caches();

        // Ground truth from the store before looking at the rendering.
        {
            let store = app.dialog_store.read();
            let d = store.get("call-pdd@test").ok_or("dialog exists")?;
            assert_eq!(d.timing.pdd_ms(), Some(1500), "PDD is INVITE→180");
            assert_eq!(
                d.duration().num_milliseconds(),
                61_500,
                "call length is first→newest message"
            );
        }

        // Header advertises both columns; the row shows both values.
        let header = rendered_row(&mut app, 160, 10, 3)?;
        assert!(
            header.contains("PDD") && header.contains("Duration"),
            "both PDD and Duration columns must exist, header: {header:?}"
        );
        let row = rendered_row(&mut app, 160, 10, 4)?;
        assert!(
            row.contains("1500ms"),
            "PDD column must show INVITE→180, row: {row:?}"
        );
        assert!(
            row.contains("1m1s"),
            "Duration column must show the call length, row: {row:?}"
        );
        Ok(())
    }

    /// The Duration column runs to a call's newest message, not to the one
    /// read last: the 200 OK to the BYE is read last with a stamp 1.5 s in,
    /// while the BYE, 61 s in, is the newest.
    #[test]
    fn duration_column_runs_to_the_newest_message() -> Result<(), TestError> {
        use controllers::test_support::{base_ts, make_invite, make_request, make_response};
        let t0 = base_ts();
        let mut app = App::with_processed_messages(vec![
            make_invite("call-late@test", "1001", "1002", t0)?,
            make_response(
                "200 OK",
                "call-late@test",
                "INVITE",
                t0 + chrono::TimeDelta::seconds(3),
            )?,
            make_request(
                "BYE",
                "call-late@test",
                "1001",
                "1002",
                t0 + chrono::TimeDelta::seconds(61),
            )?,
            make_response(
                "200 OK",
                "call-late@test",
                "BYE",
                t0 + chrono::TimeDelta::milliseconds(1500),
            )?,
        ]);
        app.sync_caches();
        let row = rendered_row(&mut app, 160, 10, 4)?;
        assert!(row.contains("1m1s"), "row: {row:?}");
        Ok(())
    }

    /// Recent data updates yield the fast active poll timeout; an idle
    /// (backdated) timestamp yields the slow idle timeout.
    #[test]
    fn adaptive_timeout_active_vs_idle() -> Result<(), TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let mut app = App::new(ds, ss, Theme::default(), Keymap::default());

        // Just created — should be active
        assert!(app.poll_timeout() <= Duration::from_millis(ACTIVE_POLL_MS));

        // Simulate idle by backdating the timestamp
        app.last_data_update = Instant::now() - Duration::from_secs(10);
        assert!(app.poll_timeout() >= Duration::from_millis(IDLE_POLL_MS));
        Ok(())
    }

    /// A failed `try_read` (the store's write lock is held by a busy
    /// capture) is activity, not idleness: the adaptive poll cadence must
    /// stay fast. Previously a `None` read was treated like an unchanged
    /// count, downgrading the loop to the slow idle poll under contention.
    #[test]
    fn contended_dialog_read_keeps_active_poll() -> Result<(), TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let mut app = App::new(ds.clone(), ss, Theme::default(), Keymap::default());

        // Backdate so, absent any activity signal, poll_timeout is idle.
        app.last_data_update = Instant::now() - Duration::from_secs(10);
        assert!(app.poll_timeout() >= Duration::from_millis(IDLE_POLL_MS));

        // Hold the write lock so the event loop's non-blocking read fails,
        // exactly as under a sustained busy capture.
        let guard = ds.write();
        let count = ds.try_read().map(|d| d.len());
        assert!(count.is_none(), "held write lock must make try_read fail");
        app.reconcile_dialog_count(count);
        drop(guard);

        assert!(
            app.poll_timeout() <= Duration::from_millis(ACTIVE_POLL_MS),
            "contention must keep the responsive poll cadence"
        );
        Ok(())
    }

    /// A successful, unchanged read is genuinely idle: the cadence is left
    /// alone (no spurious activity signal on a static pcap).
    #[test]
    fn unchanged_dialog_count_stays_idle() -> Result<(), TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let mut app = App::new(ds, ss, Theme::default(), Keymap::default());

        app.last_data_update = Instant::now() - Duration::from_secs(10);
        app.last_known_dialog_count = 0;
        app.reconcile_dialog_count(Some(0));
        assert!(
            app.poll_timeout() >= Duration::from_millis(IDLE_POLL_MS),
            "an unchanged count must not reset the idle timer"
        );

        // A changed count is fresh data → back to active.
        app.reconcile_dialog_count(Some(3));
        assert_eq!(app.last_known_dialog_count, 3);
        assert!(app.poll_timeout() <= Duration::from_millis(ACTIVE_POLL_MS));
        Ok(())
    }

    /// When config sets both `selected` and its legacy alias `highlight`,
    /// `selected` wins.
    #[test]
    fn theme_from_config_selected_overrides_highlight() -> Result<(), TestError> {
        let config = ThemeConfig {
            highlight: Some("red".to_string()),
            selected: Some("blue".to_string()),
            ..Default::default()
        };
        // Exercise config precedence independently of the runner's NO_COLOR.
        let theme = Theme::from_config_with_no_color(&config, false);
        assert_eq!(theme.selected, Color::Blue); // selected wins over highlight
        Ok(())
    }

    /// The legacy `highlight` alias applies to `selected` when no
    /// explicit `selected` color is configured.
    #[test]
    fn theme_from_config_highlight_fallback() -> Result<(), TestError> {
        let config = ThemeConfig {
            highlight: Some("red".to_string()),
            ..Default::default()
        };
        // Exercise the alias independently of the runner's NO_COLOR.
        let theme = Theme::from_config_with_no_color(&config, false);
        assert_eq!(theme.selected, Color::Red); // highlight applies when selected is None
        Ok(())
    }

    /// A configured rebind replaces the default key while unconfigured
    /// actions keep their defaults.
    #[test]
    fn keymap_from_config_overrides_default() -> Result<(), TestError> {
        let config = KeybindingsConfig {
            quit: Some("x".to_string()),
            ..Default::default()
        };
        let keymap = Keymap::from_config(&config);
        assert_eq!(keymap.quit, KeyCode::Char('x'));
        assert_eq!(keymap.help, KeyCode::F(1)); // unchanged default
        Ok(())
    }

    /// `csv_escape` quotes fields containing commas, quotes or newlines
    /// and doubles embedded quotes; plain text passes through.
    #[test]
    fn csv_escape_quotes_commas() -> Result<(), TestError> {
        assert_eq!(csv_escape("hello"), "hello");
        assert_eq!(csv_escape("hello,world"), "\"hello,world\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
        Ok(())
    }

    /// `View` equality compares variants and their payloads (Call-IDs).
    #[test]
    fn view_equality() -> Result<(), TestError> {
        assert_eq!(View::CallList, View::CallList);
        assert_ne!(View::CallList, View::StreamList);
        assert_eq!(
            View::CallFlow("abc".to_string()),
            View::CallFlow("abc".to_string())
        );
        assert_ne!(
            View::CallFlow("abc".to_string()),
            View::CallFlow("def".to_string())
        );
        Ok(())
    }

    // ── SaveFormat round-trips ──────────────────────────────────────

    /// `SaveFormat::next` cycles through all 11 formats back to the start.
    #[test]
    fn save_format_next_full_cycle() -> Result<(), TestError> {
        // 12 formats (Notes, the operator's notes file, is the twelfth) —
        // next() applied 13 times returns to start.
        let mut f = SaveFormat::Pcap;
        for _ in 0..13 {
            f = f.next();
        }
        assert_eq!(f, SaveFormat::Pcap);
        Ok(())
    }

    /// `prev` is the exact inverse of `next` for every format.
    #[test]
    fn save_format_prev_is_inverse_of_next() -> Result<(), TestError> {
        let formats = [
            SaveFormat::Pcap,
            SaveFormat::PcapNg,
            SaveFormat::PcapNgAudio,
            SaveFormat::Txt,
            SaveFormat::Json,
            SaveFormat::Ndjson,
            SaveFormat::Csv,
            SaveFormat::Html,
            SaveFormat::Markdown,
            SaveFormat::Wav,
            SaveFormat::SippXml,
            SaveFormat::RtpJson,
            SaveFormat::Notes,
        ];
        for &f in &formats {
            assert_eq!(f.next().prev(), f, "prev∘next != id for {f:?}");
            assert_eq!(f.prev().next(), f, "next∘prev != id for {f:?}");
        }
        Ok(())
    }

    /// Every format has non-empty extension/label/category/description,
    /// with a few exact values spot-checked.
    #[test]
    fn save_format_extension_label_category_description_nonempty() -> Result<(), TestError> {
        let formats = [
            SaveFormat::Pcap,
            SaveFormat::PcapNg,
            SaveFormat::PcapNgAudio,
            SaveFormat::Txt,
            SaveFormat::Json,
            SaveFormat::Ndjson,
            SaveFormat::Csv,
            SaveFormat::Html,
            SaveFormat::Markdown,
            SaveFormat::Wav,
            SaveFormat::SippXml,
            SaveFormat::RtpJson,
        ];
        for &f in &formats {
            assert!(!f.extension().is_empty());
            assert!(!f.label().is_empty());
            assert!(!f.category().is_empty());
            assert!(!f.description().is_empty());
        }
        assert_eq!(SaveFormat::Pcap.extension(), "pcap");
        assert_eq!(SaveFormat::RtpJson.extension(), "rtp.json");
        assert_eq!(SaveFormat::Pcap.category(), "Packet capture");
        assert_eq!(SaveFormat::Json.category(), "Structured/analytics");
        Ok(())
    }

    // ── Display-mode enum cycles ────────────────────────────────────

    /// SDP display mode cycles None → Summary → Full → None with
    /// matching status-bar labels.
    #[test]
    fn sdp_display_mode_cycle_and_labels() -> Result<(), TestError> {
        assert_eq!(SdpDisplayMode::None.next(), SdpDisplayMode::Summary);
        assert_eq!(SdpDisplayMode::Summary.next(), SdpDisplayMode::Full);
        assert_eq!(SdpDisplayMode::Full.next(), SdpDisplayMode::None);
        assert!(SdpDisplayMode::None.label().contains("SDP"));
        assert!(SdpDisplayMode::Summary.label().contains("Summary"));
        assert!(SdpDisplayMode::Full.label().contains("Full"));
        Ok(())
    }

    /// The fourth SDP form exists only in sngrep mode: out of it the cycle
    /// and the `[display] sdp_display` spellings are the three of
    /// `sdp_display_mode_cycle_and_labels`.
    #[test]
    fn sdp_sngrep_form_only_in_sngrep_mode() -> Result<(), TestError> {
        for mode in [
            SdpDisplayMode::None,
            SdpDisplayMode::Summary,
            SdpDisplayMode::Full,
        ] {
            assert_eq!(
                mode.next_in(false),
                mode.next(),
                "out of the mode {mode:?} cycles as before"
            );
        }
        assert_eq!(
            SdpDisplayMode::Full.next_in(true),
            SdpDisplayMode::Sngrep,
            "in the mode Full is followed by sngrep's form"
        );
        assert_eq!(
            SdpDisplayMode::Sngrep.next_in(true),
            SdpDisplayMode::None,
            "sngrep's form wraps to hidden"
        );
        assert_eq!(
            SdpDisplayMode::parse("sngrep"),
            None,
            "the mode-less parse knows no sngrep"
        );
        assert_eq!(
            SdpDisplayMode::parse_in("sngrep", false),
            None,
            "out of the mode sngrep is not a form"
        );
        assert_eq!(
            SdpDisplayMode::parse_in("sngrep", true),
            Some(SdpDisplayMode::Sngrep),
            "in the mode sngrep is a form"
        );
        assert_eq!(
            SdpDisplayMode::parse_in("full", false),
            Some(SdpDisplayMode::Full),
            "the three forms parse in either mode"
        );
        Ok(())
    }

    /// sngrep mode opens the ladder in its SDP form; sipnab's own mode keeps
    /// SDP hidden.
    #[test]
    fn sdp_mode_default_follows_the_mode() -> Result<(), TestError> {
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let own = App::new(ds.clone(), ss.clone(), Theme::default(), Keymap::default());
        assert_eq!(
            own.sdp_display_mode,
            SdpDisplayMode::None,
            "sipnab's mode starts with SDP hidden"
        );
        let mut theme = Theme::default();
        enable_sngrep_mode(&mut theme);
        let sng = App::new(ds, ss, theme, Keymap::default());
        assert_eq!(
            sng.sdp_display_mode,
            SdpDisplayMode::Sngrep,
            "sngrep mode starts on its SDP form"
        );
        assert_eq!(
            SdpDisplayMode::Sngrep.label(),
            "SDP: sngrep",
            "the status line label"
        );
        Ok(())
    }

    /// Timestamp mode cycles Absolute → DeltaPrev → DeltaFirst → Scaled
    /// → Absolute with "Time:" labels.
    #[test]
    fn timestamp_mode_cycle_and_labels() -> Result<(), TestError> {
        assert_eq!(TimestampMode::Absolute.next(), TimestampMode::DeltaPrev);
        assert_eq!(TimestampMode::DeltaPrev.next(), TimestampMode::DeltaFirst);
        assert_eq!(TimestampMode::DeltaFirst.next(), TimestampMode::Scaled);
        assert_eq!(TimestampMode::Scaled.next(), TimestampMode::Absolute);
        for m in [
            TimestampMode::Absolute,
            TimestampMode::DeltaPrev,
            TimestampMode::DeltaFirst,
            TimestampMode::Scaled,
        ] {
            assert!(m.label().contains("Time"));
        }
        Ok(())
    }

    /// Color mode cycles Method → CallId → CSeq → Method with "Color:"
    /// labels.
    #[test]
    fn color_mode_cycle_and_labels() -> Result<(), TestError> {
        assert_eq!(ColorMode::Method.next(), ColorMode::CallId);
        assert_eq!(ColorMode::CallId.next(), ColorMode::CSeq);
        assert_eq!(ColorMode::CSeq.next(), ColorMode::Method);
        for m in [ColorMode::Method, ColorMode::CallId, ColorMode::CSeq] {
            assert!(m.label().contains("Color"));
        }
        Ok(())
    }

    // ── FilterDialogState navigation & build ────────────────────────

    /// `text_field`/`text_field_mut` map indices 0-4 to the five filter
    /// fields; out-of-range indices yield ""/None.
    #[test]
    fn filter_dialog_text_field_accessors() -> Result<(), TestError> {
        let mut st = FilterDialogState {
            sip_from: "a".to_string(),
            sip_to: "b".to_string(),
            source: "c".to_string(),
            destination: "d".to_string(),
            payload: "e".to_string(),
            ..Default::default()
        };
        assert_eq!(st.text_field(0), "a");
        assert_eq!(st.text_field(1), "b");
        assert_eq!(st.text_field(2), "c");
        assert_eq!(st.text_field(3), "d");
        assert_eq!(st.text_field(4), "e");
        assert_eq!(st.text_field(99), "");
        // mutable accessor
        if let Some(s) = st.text_field_mut(0) {
            s.push('z');
        }
        assert_eq!(st.text_field(0), "az");
        assert!(st.text_field_mut(99).is_none());
        Ok(())
    }

    /// Tab focus wraps from the first element to the last and back.
    #[test]
    fn filter_dialog_focus_wraps_both_directions() -> Result<(), TestError> {
        let mut st = FilterDialogState::default();
        assert_eq!(st.focused_field(), 0);
        st.focus_prev(); // wrap to last
        assert_eq!(st.focused_field(), FILTER_ITEM_COUNT - 1);
        st.focus_next(); // wrap back to 0
        assert_eq!(st.focused_field(), 0);
        Ok(())
    }

    /// Focus indices classify correctly as text field, "All" master
    /// checkbox (not a method slot), method checkbox, or button.
    #[test]
    fn filter_dialog_focus_classification() -> Result<(), TestError> {
        let mut st = FilterDialogState {
            focused_field: 0,
            ..Default::default()
        };
        // text fields 0..5
        assert!(st.is_text_field_focused());
        assert!(!st.is_checkbox_focused());
        assert!(st.checkbox_index().is_none());
        // "All" master checkbox sits right after the text fields, above the
        // method grid — a checkbox, but not a method slot.
        st.focused_field = ALL_METHODS_IDX;
        assert!(st.is_checkbox_focused());
        assert!(st.checkbox_index().is_none());
        // first METHOD checkbox (REGISTER)
        st.focused_field = METHOD_CHECKBOX_BASE;
        assert!(st.is_checkbox_focused());
        assert_eq!(st.checkbox_index(), Some(0));
        // button region
        st.focused_field = FILTER_BUTTON_IDX;
        assert!(!st.is_text_field_focused());
        assert!(!st.is_checkbox_focused());
        Ok(())
    }

    /// Arrow navigation moves through the 2-column method grid and exits
    /// upward via the "All" row to the last text field.
    #[test]
    fn filter_dialog_checkbox_grid_navigation() -> Result<(), TestError> {
        let mut st = FilterDialogState {
            focused_field: METHOD_CHECKBOX_BASE,
            ..Default::default()
        };
        // Focus first method checkbox (index 0).
        st.checkbox_right(); // 0 -> 1
        assert_eq!(st.checkbox_index(), Some(1));
        st.checkbox_left(); // 1 -> 0
        assert_eq!(st.checkbox_index(), Some(0));
        st.checkbox_down(); // 0 -> 2
        assert_eq!(st.checkbox_index(), Some(2));
        st.checkbox_up(); // 2 -> 0
        assert_eq!(st.checkbox_index(), Some(0));
        // Up from the top method row → the "All" row above the grid.
        st.checkbox_up();
        assert_eq!(st.focused_field(), ALL_METHODS_IDX);
        // Up from "All" → the last text field.
        st.checkbox_up();
        assert!(st.is_text_field_focused());
        assert_eq!(st.focused_field(), FILTER_TEXT_FIELD_COUNT - 1);
        Ok(())
    }

    /// Down walks the left column, continues into the right column, then
    /// reaches the buttons — vertical navigation covers every checkbox.
    #[test]
    fn filter_dialog_checkbox_down_traverses_both_columns_then_buttons() -> Result<(), TestError> {
        // Down walks the LEFT column to its bottom, then continues into the
        // RIGHT column, then to the buttons — so the right column is reachable
        // by vertical navigation.
        let mut st = FilterDialogState {
            focused_field: METHOD_CHECKBOX_BASE + 8, // INFO (left col bottom, idx 8)
            ..Default::default()
        };
        st.checkbox_down(); // -> top of RIGHT column (OPTIONS, idx 1)
        assert_eq!(st.checkbox_index(), Some(1));
        st.checkbox_down(); // idx 1 -> 3
        st.checkbox_down(); // 3 -> 5
        st.checkbox_down(); // 5 -> 7
        st.checkbox_down(); // 7 -> 9 (UPDATE, right col bottom)
        assert_eq!(st.checkbox_index(), Some(9));
        st.checkbox_down(); // bottom of RIGHT column -> buttons
        assert_eq!(st.focused_field(), FILTER_BUTTON_IDX);

        // The "All" row sits ABOVE the grid: Down enters at REGISTER, Up
        // leaves to it from the top-left method.
        let mut st = FilterDialogState {
            focused_field: ALL_METHODS_IDX,
            ..Default::default()
        };
        st.checkbox_down();
        assert_eq!(st.checkbox_index(), Some(0), "All -> REGISTER");
        st.checkbox_up();
        assert_eq!(st.focused_field(), ALL_METHODS_IDX, "REGISTER -> All");

        // Up reverses: from OPTIONS (idx 1) back to INFO (idx 8).
        let mut st = FilterDialogState {
            focused_field: METHOD_CHECKBOX_BASE + 1,
            ..Default::default()
        };
        st.checkbox_up();
        assert_eq!(st.checkbox_index(), Some(8));
        Ok(())
    }

    /// Default state: all methods checked, no narrowing, no expression.
    #[test]
    fn filter_dialog_default_all_methods_checked() -> Result<(), TestError> {
        // SIP messages must be checked by default → no narrowing → no expression.
        let st = FilterDialogState::default();
        assert!(
            st.methods.iter().all(|&v| v),
            "all methods should default to checked"
        );
        assert!(st.any_method_checked());
        assert!(
            st.is_empty(),
            "all-checked + empty text == no active filter"
        );
        assert!(st.build_filter_expression().is_none());
        Ok(())
    }

    /// `clear()` re-checks every method (show all) and empties the state.
    #[test]
    fn filter_dialog_clear_resets_to_all_checked() -> Result<(), TestError> {
        let mut st = FilterDialogState {
            methods: [false; 10],
            sip_from: "x".to_string(),
            ..Default::default()
        };
        st.clear();
        assert!(
            st.methods.iter().all(|&v| v),
            "clear() must re-check all methods (show all)"
        );
        assert!(st.is_empty());
        Ok(())
    }

    /// `any_method_checked` follows the checkbox array (none checked
    /// means "show nothing").
    #[test]
    fn filter_dialog_any_method_checked_tracks_state() -> Result<(), TestError> {
        let mut st = FilterDialogState::default();
        assert!(st.any_method_checked());
        st.methods = [false; 10];
        assert!(
            !st.any_method_checked(),
            "no methods checked → show nothing"
        );
        st.methods[3] = true;
        assert!(st.any_method_checked());
        Ok(())
    }

    /// Unchecking one method builds an OR expression over the other nine
    /// (excluding it), and text fields AND-join with the method clause.
    #[test]
    fn filter_dialog_uncheck_one_excludes_that_method() -> Result<(), TestError> {
        // From the all-checked default, unchecking INVITE (index 2) must produce
        // a method filter over the OTHER nine and exclude INVITE.
        let mut st = FilterDialogState {
            focused_field: METHOD_CHECKBOX_BASE + 2, // INVITE
            ..Default::default()
        };
        st.toggle_checkbox();
        assert!(!st.methods[2], "INVITE now unchecked");
        let expr = st
            .build_filter_expression()
            .ok_or("partial selection → expression")?;
        assert!(
            !expr.contains("'INVITE'"),
            "unchecked INVITE must be excluded: {expr}"
        );
        assert!(expr.contains("method == 'REGISTER'"));
        assert!(expr.contains(" OR "));

        // Text fields AND-join with the method clause.
        st.sip_from = "1001".to_string();
        st.source = "10.0.0.1".to_string();
        let expr = st
            .build_filter_expression()
            .ok_or("build_filter_expression gives a value")?;
        assert!(expr.contains("from.user") && expr.contains("src.ip") && expr.contains(" AND "));
        Ok(())
    }

    /// The Named field references `[filters]` entries: each word becomes
    /// `@name` (a leading `@` is accepted), the words AND together, and the
    /// result ANDs with the other fields like any of them.
    #[test]
    fn filter_dialog_named_field_references_named_filters() -> Result<(), TestError> {
        let st = FilterDialogState {
            named: "sales @west".to_string(),
            ..Default::default()
        };
        assert_eq!(st.text_field(8), "sales @west");
        assert_eq!(
            st.build_filter_expression().as_deref(),
            Some("@sales AND @west")
        );
        let st = FilterDialogState {
            named: "sales".to_string(),
            sip_from: "1001".to_string(),
            ..Default::default()
        };
        let expr = st
            .build_filter_expression()
            .ok_or("a named filter is a filter")?;
        assert!(
            expr.contains("@sales")
                && expr.contains("from.user =~ '1001'")
                && expr.contains(" AND "),
            "{expr}"
        );
        Ok(())
    }

    /// All methods checked plus empty text fields builds no expression.
    #[test]
    fn filter_dialog_all_methods_checked_yields_no_method_filter() -> Result<(), TestError> {
        let st = FilterDialogState {
            methods: [true; 10],
            ..Default::default()
        };
        // All checked → method filter omitted; with no text fields → None.
        assert!(st.build_filter_expression().is_none());
        Ok(())
    }

    /// `clear()` also resets focus and cursor position, not just fields.
    #[test]
    fn filter_dialog_clear_resets_everything() -> Result<(), TestError> {
        let mut st = FilterDialogState {
            sip_from: "x".to_string(),
            sip_to: "y".to_string(),
            ..Default::default()
        };
        st.methods[0] = true;
        st.focused_field = 7;
        st.cursor_pos = 3;
        st.clear();
        assert!(st.is_empty());
        assert_eq!(st.focused_field(), 0);
        assert_eq!(st.cursor_pos, 0);
        Ok(())
    }

    /// `sync_cursor` places the cursor at the end of the focused field.
    #[test]
    fn filter_dialog_sync_cursor_to_field_end() -> Result<(), TestError> {
        let mut st = FilterDialogState {
            sip_to: "hello".to_string(),
            focused_field: 1, // SIP To
            cursor_pos: 0,
            ..Default::default()
        };
        st.sync_cursor();
        assert_eq!(st.cursor_pos, 5);
        Ok(())
    }

    /// A one-message INVITE dialog carrying `extra` headers, for the
    /// Header-field tests.
    fn header_test_dialog(
        call_id: &str,
        extra: &[&str],
    ) -> Result<crate::sip::dialog::SipDialog, TestError> {
        let mut headers = vec![
            "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKtui",
            "From: <sip:1001@example.com>;tag=t1",
            "To: <sip:2002@example.com>",
        ];
        let cid = format!("Call-ID: {call_id}");
        headers.push(&cid);
        headers.push("CSeq: 1 INVITE");
        headers.extend_from_slice(extra);
        headers.push("Content-Length: 0");
        let raw = crate::test_utils::build_sip_message(
            "INVITE sip:2002@example.com SIP/2.0",
            &headers,
            b"",
        );
        let ip: std::net::IpAddr = "192.0.2.1"
            .parse()
            .map_err(|e| format!("an address: {e:?}"))?;
        let msg = crate::sip::parser::parse_sip(
            &raw,
            chrono::Utc::now(),
            ip,
            ip,
            5060,
            5060,
            crate::net::TransportProto::Udp,
        )
        .map_err(|e| format!("the test INVITE parses: {e:?}"))?;
        Ok(crate::sip::dialog::SipDialog::new(&msg).ok_or("an INVITE opens a dialog")?)
    }

    /// Whether the dialog's built expression selects `dialog`.
    fn dialog_selects(
        st: &FilterDialogState,
        dialog: &crate::sip::dialog::SipDialog,
    ) -> Result<bool, TestError> {
        let expr = st.build_filter_expression().ok_or("a header term")?;
        Ok(FilterExpr::parse(&expr)
            .map_err(|e| format!("the dialog built {expr:?}, which must parse: {e}"))?
            .matches_dialog(
                dialog,
                &[],
                crate::rtp::diagnosis::CaptureMedia::Absent,
                crate::rtp::quality::MosDelay::unknown(),
            ))
    }

    /// The Header field takes `Name: text` and selects the calls carrying that
    /// header with that text in its value — literally, like every other text
    /// field here, so a `.` is a dot and not "any character".
    #[test]
    fn filter_dialog_header_field_matches_name_and_literal_text() -> Result<(), TestError> {
        let st = FilterDialogState {
            header: "x-trunk: north.east".to_string(),
            ..Default::default()
        };
        let hit = header_test_dialog("h1@test", &["X-Trunk: north.east-7"])?;
        let regex_only = header_test_dialog("h2@test", &["X-Trunk: northXeast"])?;
        let other_header = header_test_dialog("h3@test", &["Foo-Bar: north.east"])?;
        let none = header_test_dialog("h4@test", &[])?;
        assert!(
            dialog_selects(&st, &hit)?,
            "name any case, text as a substring"
        );
        assert!(!dialog_selects(&st, &regex_only)?, "the text is literal");
        assert!(
            !dialog_selects(&st, &other_header)?,
            "only the named header"
        );
        assert!(!dialog_selects(&st, &none)?);
        Ok(())
    }

    /// A bare name, or a name and colon with no text, selects the calls that
    /// carry the header at all.
    #[test]
    fn filter_dialog_header_field_bare_name_means_present() -> Result<(), TestError> {
        let with = header_test_dialog("p1@test", &["P-Asserted-Identity: <sip:a@example.com>"])?;
        let without = header_test_dialog("p2@test", &[])?;
        for typed in [
            "P-Asserted-Identity",
            "p-asserted-identity:",
            " P-Asserted-Identity :  ",
        ] {
            let st = FilterDialogState {
                header: typed.to_string(),
                ..Default::default()
            };
            assert!(dialog_selects(&st, &with)?, "{typed:?} selects the carrier");
            assert!(!dialog_selects(&st, &without)?, "{typed:?} skips the rest");
        }
        Ok(())
    }

    /// A compact name typed in the Header field reads its long form.
    #[test]
    fn filter_dialog_header_field_honors_compact_names() -> Result<(), TestError> {
        let st = FilterDialogState {
            header: "k: 100rel".to_string(),
            ..Default::default()
        };
        assert!(dialog_selects(
            &st,
            &header_test_dialog("k1@test", &["Supported: 100rel"])?
        )?);
        Ok(())
    }

    /// A name that is not a header name is a parse error the dialog shows, not
    /// a filter that silently matches nothing.
    #[test]
    fn filter_dialog_header_field_rejects_a_non_token_name() -> Result<(), TestError> {
        let st = FilterDialogState {
            header: "two words: x".to_string(),
            ..Default::default()
        };
        let expr = st.build_filter_expression().ok_or("a header term")?;
        let err = FilterExpr::parse(&expr)
            .err()
            .ok_or("not a token")?
            .to_string();
        assert!(err.contains("header name"), "{err}");
        Ok(())
    }

    /// The Header field is text field 5, after Payload, and the time bounds
    /// follow it; `clear()` and `is_empty()` both know it.
    #[test]
    fn filter_dialog_header_field_is_a_text_field() -> Result<(), TestError> {
        let mut st = FilterDialogState {
            payload: "p".to_string(),
            header: "h".to_string(),
            time_after: "a".to_string(),
            time_before: "b".to_string(),
            ..Default::default()
        };
        assert_eq!(st.text_field(4), "p");
        assert_eq!(st.text_field(5), "h");
        assert_eq!(st.text_field(6), "a");
        assert_eq!(st.text_field(7), "b");
        assert_eq!(FILTER_TEXT_FIELD_COUNT, 10, "Expression is the tenth");
        if let Some(s) = st.text_field_mut(5) {
            s.push('x');
        }
        assert_eq!(st.header, "hx");
        st.time_after.clear();
        st.time_before.clear();
        st.payload.clear();
        assert!(!st.is_empty(), "a typed header is a filter");
        st.clear();
        assert!(st.header.is_empty());
        assert!(st.is_empty());
        Ok(())
    }

    // ── FromToMode ───────────────────────────────────────────────────

    /// Default mode shows the user, falls back to host, then "-".
    #[test]
    fn from_to_mode_default_prefers_user_then_host() -> Result<(), TestError> {
        let m = FromToMode::Default;
        assert_eq!(m.format(Some("1001"), Some("h:5060")), "1001");
        assert_eq!(m.format(None, Some("h:5060")), "h:5060");
        assert_eq!(m.format(None, None), "-");
        Ok(())
    }

    /// HostPort mode shows only the host and ignores the user entirely.
    #[test]
    fn from_to_mode_host_port_only() -> Result<(), TestError> {
        let m = FromToMode::HostPort;
        assert_eq!(m.format(Some("1001"), Some("h:5060")), "h:5060");
        assert_eq!(
            m.format(Some("1001"), None),
            "-",
            "host mode ignores the user"
        );
        Ok(())
    }

    /// User mode shows only the user, with "-" when absent (legacy).
    #[test]
    fn from_to_mode_user_only_is_legacy_behavior() -> Result<(), TestError> {
        let m = FromToMode::User;
        assert_eq!(m.format(Some("1001"), Some("h")), "1001");
        assert_eq!(
            m.format(None, Some("h")),
            "-",
            "user mode shows '-' when no user"
        );
        Ok(())
    }

    /// UserHostPort mode combines `user@host`, degrading to whichever
    /// part exists.
    #[test]
    fn from_to_mode_user_host_combines() -> Result<(), TestError> {
        let m = FromToMode::UserHostPort;
        assert_eq!(m.format(Some("1001"), Some("h:5060")), "1001@h:5060");
        assert_eq!(m.format(Some("1001"), None), "1001");
        assert_eq!(m.format(None, Some("h:5060")), "h:5060");
        assert_eq!(m.format(None, None), "-");
        Ok(())
    }

    /// The `u`-key cycle visits all four modes and returns to Default.
    #[test]
    fn from_to_mode_cycle_is_four_states() -> Result<(), TestError> {
        let m = FromToMode::default();
        assert_eq!(m, FromToMode::Default);
        assert_eq!(m.next(), FromToMode::HostPort);
        assert_eq!(m.next().next(), FromToMode::User);
        assert_eq!(m.next().next().next(), FromToMode::UserHostPort);
        assert_eq!(
            m.next().next().next().next(),
            FromToMode::Default,
            "cycles back to Default"
        );
        Ok(())
    }

    /// `parse` round-trips every `as_config_str` value and rejects
    /// unknown/empty strings with None.
    #[test]
    fn from_to_mode_parse_roundtrip_and_invalid() -> Result<(), TestError> {
        for m in [
            FromToMode::Default,
            FromToMode::HostPort,
            FromToMode::User,
            FromToMode::UserHostPort,
        ] {
            assert_eq!(FromToMode::parse(m.as_config_str()), Some(m));
        }
        assert_eq!(FromToMode::parse("bogus"), None);
        assert_eq!(FromToMode::parse(""), None);
        Ok(())
    }

    // ── App state setters ───────────────────────────────────────────

    /// The capture-mode and BPF-filter setters store the given strings.
    #[test]
    fn app_set_capture_mode_and_bpf_filter() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_capture_mode("Offline (cap.pcap)".to_string());
        assert_eq!(app.capture_mode, "Offline (cap.pcap)");
        app.set_bpf_filter("udp port 5060".to_string(), false);
        assert_eq!(app.bpf_filter, "udp port 5060");
        assert!(
            !app.bpf_filter_generated,
            "an operator filter is not generated"
        );
        app.set_bpf_filter("auto".to_string(), true);
        assert!(
            app.bpf_filter_generated,
            "the generated default is marked so the status line can summarize it"
        );
        Ok(())
    }

    /// `mark_data_updated` flips an idle App back to active polling.
    #[test]
    fn app_mark_data_updated_resets_to_active() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.last_data_update = Instant::now() - Duration::from_secs(10);
        assert!(app.poll_timeout() >= Duration::from_millis(IDLE_POLL_MS));
        app.mark_data_updated();
        assert!(app.poll_timeout() <= Duration::from_millis(ACTIVE_POLL_MS));
        Ok(())
    }

    /// `is_paused` mirrors the TUI-local paused flag.
    #[test]
    fn app_is_paused_reflects_flag() -> Result<(), TestError> {
        let mut app = App::new_test();
        assert!(!app.is_paused());
        app.paused = true;
        assert!(app.is_paused());
        Ok(())
    }
}

/// The relay sessions view asks only while it is open, on its cadence.
#[cfg(test)]
mod relay_sessions_drive_tests {
    use super::*;
    use crate::relay::reconcile::ReadOnlyRelay;
    use crate::relay::types::{ControlReply, Enumeration};
    use crate::security::transmit_guard::TransmitPermit;
    use std::sync::Mutex;

    type TestError = Box<dyn std::error::Error>;

    /// A relay that answers every `list` with one call and records each ask.
    #[derive(Default)]
    struct Counting {
        asked: Mutex<Vec<String>>,
    }

    impl ReadOnlyRelay for Counting {
        fn list(&self, _: &TransmitPermit, _: u32) -> anyhow::Result<ControlReply> {
            self.asked
                .lock()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .push("list".to_string());
            Ok(ControlReply::Calls(Enumeration {
                call_ids: vec!["a@example.invalid".to_string()],
                truncated: false,
            }))
        }
        fn query(&self, _: &TransmitPermit, c: &str) -> anyhow::Result<ControlReply> {
            self.asked
                .lock()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .push(format!("query {c}"));
            anyhow::bail!("no such call")
        }
        fn statistics(&self, _: &TransmitPermit) -> anyhow::Result<ControlReply> {
            anyhow::bail!("never asked")
        }
        fn describe(&self) -> String {
            "counting".to_string()
        }
    }

    fn app_with(relay: &Arc<Counting>) -> Result<App, TestError> {
        let mut app = App::new_test();
        let live = crate::capture::CaptureSource::Live {
            device: "eth0".to_string(),
        };
        app.relay_query = relay_stats::RelayQueryState::Ready(relay_stats::TuiRelayAccess {
            relay: Arc::clone(relay) as Arc<dyn ReadOnlyRelay + Send + Sync>,
            permit: TransmitPermit::for_source(&live).ok_or("a live source grants a permit")?,
            addr: "192.0.2.10:22222".parse()?,
            routing: None,
            holdings_max: None,
        });
        Ok(app)
    }

    /// Wait for the snapshot in flight and take it.
    fn land(app: &mut App) -> Result<(), TestError> {
        let rx = app.relay_sessions.rx.take().ok_or("a snapshot in flight")?;
        let snapshot = rx.recv_timeout(std::time::Duration::from_secs(10))?;
        let (tx, again) = std::sync::mpsc::channel();
        tx.send(snapshot)?;
        app.relay_sessions.rx = Some(again);
        app.relay_sessions.absorb(std::time::Instant::now());
        Ok(())
    }

    /// Closed, the view asks nothing. Opened, it takes one snapshot, and the
    /// next tick inside the interval takes none.
    #[test]
    fn the_view_asks_only_while_open_and_on_its_cadence() -> Result<(), TestError> {
        let relay = Arc::new(Counting::default());
        let mut app = app_with(&relay)?;
        app.drive_relay_stats();
        assert!(!app.relay_sessions.pending(), "the call list asks nothing");
        app.current_view = View::RelayStats {
            call_id: None,
            mode: RelayStatsMode::Counters,
        };
        app.current_view = View::RelayStats {
            call_id: None,
            mode: RelayStatsMode::Sessions,
        };
        app.drive_relay_stats();
        assert!(app.relay_sessions.pending(), "opening takes a snapshot");
        let first = app.relay_sessions.asked_at;
        land(&mut app)?;
        app.drive_relay_stats();
        assert_eq!(
            app.relay_sessions.asked_at, first,
            "no second snapshot inside the interval"
        );
        assert!(
            !app.relay_sessions.pending(),
            "Closed, the view asks nothing"
        );
        assert_eq!(
            *relay.asked.lock().map_err(|e| e.to_string())?,
            ["list"],
            "one list, and no query: nothing was selected or scanned"
        );
        Ok(())
    }

    /// The scan key's request is taken by the next tick, once: that snapshot
    /// queries the held calls.
    #[test]
    fn a_scan_request_is_taken_by_the_next_tick_once() -> Result<(), TestError> {
        let relay = Arc::new(Counting::default());
        let mut app = app_with(&relay)?;
        app.current_view = View::RelayStats {
            call_id: None,
            mode: RelayStatsMode::Sessions,
        };
        app.drive_relay_stats();
        land(&mut app)?;
        app.relay_sessions.scan_requested = true;
        app.drive_relay_stats();
        assert!(!app.relay_sessions.scan_requested, "the request was taken");
        land(&mut app)?;
        let asked = relay.asked.lock().map_err(|e| e.to_string())?.clone();
        assert_eq!(
            asked,
            ["list", "list", "query a@example.invalid"],
            "the scan asked about the held call once"
        );
        Ok(())
    }

    /// An app whose dialog store holds a call last seen on the engine at
    /// 40000-49999, with an engine rule that reaches `b` there.
    fn routed_app(a: &Arc<Counting>, b: &Arc<Counting>) -> Result<App, TestError> {
        use crate::relay::engines::{Connect, EngineMap, EngineRouting, EngineRow, EngineRule};
        let mut app = app_with(a)?;
        app.dialog_store = Arc::new(RwLock::new(crate::relay::engines::store_with_call(
            "m-1@example.invalid",
            &[(true, "203.0.113.5", 40010), (false, "203.0.113.5", 40012)],
        )?));
        let rows = vec![
            "203.0.113.5 30000-39999 192.0.2.10:22222".parse::<EngineRow>()?,
            "203.0.113.5 40000-49999 192.0.2.6:2223".parse::<EngineRow>()?,
        ];
        let b = Arc::clone(b);
        let connect: Connect =
            Arc::new(move |_| Arc::clone(&b) as Arc<dyn ReadOnlyRelay + Send + Sync>);
        if let relay_stats::RelayQueryState::Ready(access) = &mut app.relay_query {
            access.routing = Some(Arc::new(EngineRouting::new(
                EngineRule::Map(EngineMap::new(rows)?),
                "192.0.2.10:22222".parse()?,
                false,
                connect,
            )));
        }
        Ok(app)
    }

    /// The call views read the call's SDP from the app's dialog store and
    /// ask the engine it names: the counters view and the sessions call view.
    #[test]
    fn the_call_views_ask_the_engine_the_dialog_stores_sdp_names() -> Result<(), TestError> {
        let a = Arc::new(Counting::default());
        let b = Arc::new(Counting::default());
        let mut app = routed_app(&a, &b)?;
        app.current_view = View::RelayStats {
            call_id: Some("m-1@example.invalid".to_string()),
            mode: RelayStatsMode::Counters,
        };
        app.drive_relay_stats();
        let reply = app
            .relay_stats
            .rx
            .take()
            .ok_or("an ask in flight")?
            .recv_timeout(std::time::Duration::from_secs(10))?;
        assert!(reply.text.contains("192.0.2.6:2223"), "{}", reply.text);
        app.current_view = View::RelayStats {
            call_id: Some("m-1@example.invalid".to_string()),
            mode: RelayStatsMode::SessionCall,
        };
        app.drive_relay_stats();
        land(&mut app)?;
        assert_eq!(
            *b.asked.lock().map_err(|e| e.to_string())?,
            ["list", "query m-1@example.invalid"],
            "the engine the SDP names is listed and queried"
        );
        assert_eq!(
            *a.asked.lock().map_err(|e| e.to_string())?,
            ["list"],
            "the default engine is only listed"
        );
        Ok(())
    }
}

/// The sessions view's scan cap and its `K` capture join (RELAY-S0): the cap
/// from `--relay-holdings-max` by the one rule, and a capture count scoped to
/// the asked call.
#[cfg(test)]
mod relay_s0_tests {
    use super::*;
    use crate::relay::reconcile::ReadOnlyRelay;
    use crate::relay::types::{
        CallView, ControlReply, Enumeration, RelayStream, RelayStreamFacts, RelayTag,
        StreamCounters,
    };
    use crate::security::transmit_guard::TransmitPermit;
    use std::sync::Mutex;

    type TestError = Box<dyn std::error::Error>;

    const CALL: &str = "a@example.invalid";

    /// A relay that lists `held` calls whatever the limit, records each
    /// `list` limit and query, and answers every query with one call whose
    /// caller socket is 192.0.2.11:30000, 300 packets in.
    struct Holding {
        held: usize,
        asked: Mutex<Vec<String>>,
    }

    impl Holding {
        fn new(held: usize) -> Arc<Self> {
            Arc::new(Self {
                held,
                asked: Mutex::new(Vec::new()),
            })
        }

        fn asked(&self) -> Result<Vec<String>, TestError> {
            Ok(self.asked.lock().map_err(|e| e.to_string())?.clone())
        }
    }

    impl ReadOnlyRelay for Holding {
        fn list(&self, _: &TransmitPermit, limit: u32) -> anyhow::Result<ControlReply> {
            self.asked
                .lock()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .push(format!("list {limit}"));
            let mut call_ids = vec![CALL.to_string()];
            call_ids.extend((1..self.held).map(|n| format!("held-{n:02}@example.invalid")));
            Ok(ControlReply::Calls(Enumeration {
                call_ids,
                truncated: false,
            }))
        }
        fn query(&self, _: &TransmitPermit, c: &str) -> anyhow::Result<ControlReply> {
            self.asked
                .lock()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .push(format!("query {c}"));
            Ok(ControlReply::Call(CallView {
                incarnation: None,
                call_id: c.to_string(),
                tags: vec![RelayTag {
                    tag: "caller-tag-1".to_string(),
                    in_dialogue_with: Vec::new(),
                    media_subscriptions: Vec::new(),
                    codec: None,
                    streams: vec![RelayStream {
                        local_address: "192.0.2.11".to_string(),
                        local_port: 30000,
                        endpoint: None,
                        advertised_endpoint: None,
                        is_rtcp: false,
                        ssrcs: Vec::new(),
                        facts: RelayStreamFacts {
                            ingress: StreamCounters {
                                packets: Some(300),
                                ..StreamCounters::default()
                            },
                            ..RelayStreamFacts::default()
                        },
                    }],
                }],
            }))
        }
        fn statistics(&self, _: &TransmitPermit) -> anyhow::Result<ControlReply> {
            anyhow::bail!("never asked")
        }
        fn describe(&self) -> String {
            "holding".to_string()
        }
    }

    fn app_with(relay: &Arc<Holding>, holdings_max: Option<u32>) -> Result<App, TestError> {
        let mut app = App::new_test();
        let live = crate::capture::CaptureSource::Live {
            device: "eth0".to_string(),
        };
        app.relay_query = relay_stats::RelayQueryState::Ready(relay_stats::TuiRelayAccess {
            relay: Arc::clone(relay) as Arc<dyn ReadOnlyRelay + Send + Sync>,
            permit: TransmitPermit::for_source(&live).ok_or("a live source grants a permit")?,
            addr: "192.0.2.10:22222".parse()?,
            routing: None,
            holdings_max,
        });
        Ok(app)
    }

    /// Wait for the snapshot in flight and take it.
    fn land(app: &mut App) -> Result<(), TestError> {
        let rx = app.relay_sessions.rx.take().ok_or("a snapshot in flight")?;
        let snapshot = rx.recv_timeout(std::time::Duration::from_secs(10))?;
        let (tx, again) = std::sync::mpsc::channel();
        tx.send(snapshot)?;
        app.relay_sessions.rx = Some(again);
        app.relay_sessions.absorb(std::time::Instant::now());
        Ok(())
    }

    /// Open the sessions list, then scan once, and return the relay's asks.
    fn scan(relay: &Arc<Holding>, holdings_max: Option<u32>) -> Result<App, TestError> {
        let mut app = app_with(relay, holdings_max)?;
        app.current_view = View::RelayStats {
            call_id: None,
            mode: RelayStatsMode::Sessions,
        };
        app.relay_sessions.scan_requested = true;
        app.drive_relay_stats();
        land(&mut app)?;
        app.drive_relay_stats();
        Ok(app)
    }

    /// One stream to the relay socket with `packets` packets, linked to
    /// `call`.
    fn to_socket(
        ssrc: u32,
        src: &str,
        packets: u64,
        call: Option<&str>,
    ) -> Result<crate::rtp::stream::RtpStream, TestError> {
        let header = crate::rtp::parser::RtpHeader {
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
        let mut s = crate::rtp::stream::RtpStream::new(
            crate::rtp::stream::StreamKey::new(ssrc, src.parse()?, "192.0.2.11:30000".parse()?),
            &header,
            chrono::DateTime::UNIX_EPOCH,
        );
        s.packet_count = packets;
        s.associated_dialog = call.map(str::to_string);
        Ok(s)
    }

    /// Open `K` for the call and return the view's text.
    fn compare_text(app: &mut App) -> Result<String, TestError> {
        app.current_view = View::RelayStats {
            call_id: Some(CALL.to_string()),
            mode: RelayStatsMode::SessionCompare,
        };
        app.drive_relay_stats();
        land(app)?;
        app.drive_relay_stats();
        Ok(app.relay_stats.text.clone())
    }

    /// Without the flag a TUI scan takes the default of 32.
    #[test]
    fn a_tui_scan_without_the_flag_takes_the_default() -> Result<(), TestError> {
        let relay = Holding::new(40);
        let _app = scan(&relay, None)?;
        let asked = relay.asked()?;
        assert_eq!(
            asked.first().map(String::as_str),
            Some("list 32"),
            "{asked:?}"
        );
        assert_eq!(
            asked.iter().filter(|a| a.starts_with("query")).count(),
            32,
            "Without the flag a TUI scan takes the default of 32"
        );
        Ok(())
    }

    /// `--relay-holdings-max` sets the TUI scan's cap.
    #[test]
    fn a_tui_scan_takes_the_operators_cap() -> Result<(), TestError> {
        let relay = Holding::new(5);
        let _app = scan(&relay, Some(2))?;
        let asked = relay.asked()?;
        assert_eq!(
            asked.first().map(String::as_str),
            Some("list 2"),
            "{asked:?}"
        );
        assert_eq!(
            asked.iter().filter(|a| a.starts_with("query")).count(),
            2,
            "a relay that lists more than the cap is queried up to the cap: {asked:?}"
        );
        Ok(())
    }

    /// A flag above the ceiling is lowered to 1024, and the view says so.
    #[test]
    fn a_tui_cap_above_the_ceiling_is_clamped_and_the_view_says_so() -> Result<(), TestError> {
        let relay = Holding::new(1);
        let app = scan(&relay, Some(5000))?;
        let asked = relay.asked()?;
        assert_eq!(
            asked.first().map(String::as_str),
            Some("list 1024"),
            "{asked:?}"
        );
        assert!(
            app.relay_stats.text.contains("the ceiling is 1024"),
            "{}",
            app.relay_stats.text
        );
        Ok(())
    }

    /// `K` counts only the asked call's packets on a relay port another call
    /// used before it.
    #[test]
    fn k_counts_only_the_asked_calls_packets_on_a_reused_port() -> Result<(), TestError> {
        let relay = Holding::new(1);
        let mut app = app_with(&relay, None)?;
        {
            let mut ss = app.stream_store.write();
            ss.insert_for_test(to_socket(
                1,
                "198.51.100.5:4000",
                3000,
                Some("b@example.invalid"),
            )?);
            ss.insert_for_test(to_socket(2, "198.51.100.6:4000", 299, Some(CALL))?);
        }
        let text = compare_text(&mut app)?;
        assert!(
            text.contains("in:  relay_reported 300  sipnab_measured 299\n"),
            "{text}"
        );
        Ok(())
    }

    /// `K` reads "not captured" when only another call used the socket.
    #[test]
    fn k_reads_not_captured_when_only_another_call_used_the_port() -> Result<(), TestError> {
        let relay = Holding::new(1);
        let mut app = app_with(&relay, None)?;
        app.stream_store.write().insert_for_test(to_socket(
            1,
            "198.51.100.5:4000",
            3000,
            Some("b@example.invalid"),
        )?);
        let text = compare_text(&mut app)?;
        assert!(
            text.contains("in:  relay_reported 300  sipnab_measured not captured\n"),
            "{text}"
        );
        Ok(())
    }

    /// `K` shows a stream linked to no dialog apart, labeled.
    #[test]
    fn k_shows_an_unlinked_stream_apart() -> Result<(), TestError> {
        let relay = Holding::new(1);
        let mut app = app_with(&relay, None)?;
        {
            let mut ss = app.stream_store.write();
            ss.insert_for_test(to_socket(1, "198.51.100.5:4000", 290, Some(CALL))?);
            ss.insert_for_test(to_socket(2, "198.51.100.7:4000", 30, None)?);
        }
        let text = compare_text(&mut app)?;
        assert!(
            text.contains(
                "in:  relay_reported 300  sipnab_measured 290  not linked to a dialog 30\n"
            ),
            "{text}"
        );
        Ok(())
    }
}
