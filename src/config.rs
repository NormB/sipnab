// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! TOML configuration file loading with cascading search paths.
//!
//! Supports TOML configuration with cascading file search:
//! explicit path > `$SIPNAB_CONFIG` > `~/.config/sipnab/sipnab.toml` >
//! `~/.sipnabrc` > `/etc/sipnab/sipnab.toml`.
//!
//! Unknown keys produce a warning (not a hard error) to allow forward
//! compatibility when configs are shared across versions.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Sections whose keys are the operator's own names rather than a fixed set:
/// `[filters]`, a table of named filter expressions. They have no
/// `KNOWN_KEYS` entry, so no name in them is warned about as unknown.
const FREE_FORM_SECTIONS: &[&str] = &["filters"];

/// Known valid keys per config section.
///
/// Maps a section name (`""` for the root level, listing the section names
/// themselves) to that section's accepted key names. Built once on first
/// use and cached for the process lifetime; used only by unknown-key
/// detection.
static KNOWN_KEYS: LazyLock<HashMap<&'static str, &'static [&'static str]>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    m.insert(
        "",
        [
            "capture",
            "display",
            "filter",
            // [filters] holds operator-chosen names, so it has no key list of
            // its own; the names are checked by NamedFilters::resolve.
            "filters",
            "pbx",
            "vcon",
            "sip",
            "security",
            "diagnosis",
            "limits",
            "privilege",
            "theme",
            "keybindings",
            "names",
            "crash",
            "media",
            "quality",
            "tfps",
            "actions",
            "action_limits",
            "journal",
            "mcp",
            "api",
            "metrics",
            "hep",
            "vcon_forward",
            "vcon_fetch",
            "vcon_input",
            "g729",
            "relay",
            "fleet",
            "tls",
            "signatures",
        ]
        .as_slice(),
    );
    // [signatures] says which signature algorithms count, for the vCons
    // sipnab reads and signs and the statements it registers.
    // docs/vcon-sign-encrypt.md, "Which signature algorithms count".
    m.insert("signatures", ["algorithms"].as_slice());
    // [tls] chooses the TLS profile of every TLS client and listener.
    // docs/tls-cnsa2.md.
    m.insert("tls", ["profile", "allow_classical_tls"].as_slice());
    // [fleet] makes this run a fleet member that reports its heartbeat to a
    // fleet center (`sipnab fleet serve`). docs/fleet.md.
    m.insert(
        "fleet",
        [
            "report_url",
            "report_token_file",
            "report_ca_file",
            "report_client_cert_file",
            "report_client_key_file",
            "spool_dir",
            "heartbeat_secs",
            "spool_max_files",
            "call_push",
            "exception_max_per_sec",
            "spool_key_file",
            "rollup_secs",
            "center_file",
            "mcp_tools",
            "advertise_url",
            "drill_history",
            "history_hours",
            "drill_max_mib",
            "answer_asks",
            "allow_http",
        ]
        .as_slice(),
    );
    // [relay] says which media-relay engines sipnab may ask about a call,
    // chosen from the call's SDP. docs/relay-engines.md.
    m.insert("relay", ["engines", "ng_engines"].as_slice());
    // [g729] says where the G.729 codebook tables are and whether a run may
    // download them on first need. docs/g729.md.
    m.insert("g729", ["tables", "auto_install"].as_slice());
    // [actions] enables what changes another system, one key per target, each
    // a list of surfaces. `the_actions_keys_are_the_action_targets` pins these
    // to `ActionTarget::ALL`, so a new target cannot miss this list.
    m.insert("actions", ["tfps"].as_slice());
    // [action_limits] tightens or loosens the limits every action passes;
    // none of them can be turned off.
    m.insert(
        "action_limits",
        [
            "per_minute",
            "per_caller_per_minute",
            "address_cooldown_secs",
            "default_ban_secs",
            "max_ban_secs",
        ]
        .as_slice(),
    );
    // [journal] says where sipnab records the actions it takes.
    m.insert("journal", ["dir"].as_slice());
    // [tfps] says where optional peer software is, and nothing else: no
    // threshold, no behavior. Two keys, both paths.
    m.insert("tfps", ["ctl", "db"].as_slice());
    // [quality] holds the boundaries the COLOR COLUMN paints from, which is a
    // third question again: not "is this traffic hostile" ([security]), not
    // "how much may this run hold" ([limits]), and not "report this call as
    // faulty" ([diagnosis]). A number here decides only what an operator's eye
    // is drawn to while triaging, and the right values belong to the network
    // being watched — 30 ms of jitter is already a fault on a LAN PBX and 1 %
    // loss is a Tuesday on an international trunk.
    m.insert(
        "quality",
        [
            "jitter_warn_ms",
            "jitter_bad_ms",
            "loss_warn_pct",
            "loss_bad_pct",
            "mos_warn",
            "mos_bad",
            "rtt_warn_ms",
            "rtt_bad_ms",
        ]
        .as_slice(),
    );
    // [media] describes the PATH being observed, which is neither a capture
    // setting nor a display one. Today it holds the one figure a passive tap
    // cannot measure for itself.
    m.insert(
        "media",
        ["one_way_delay_ms", "codec_ie", "listening_context"].as_slice(),
    );
    m.insert(
        "crash",
        ["reports", "backtrace", "report_dir", "core"].as_slice(),
    );
    m.insert(
        "capture",
        [
            "device",
            "node_name",
            "portrange",
            "ws_ports",
            "snaplen",
            "buffer",
            "buffer_budget_mb",
            "no_rtp",
            "recording_law_acknowledged",
            "promisc",
            "hep_parse",
            "bpf_filter",
            "drop_methods",
            "only_methods",
        ]
        .as_slice(),
    );
    m.insert(
        "display",
        [
            "color",
            "payload_limit",
            "delta_time",
            "visible_columns",
            "from_to",
            "sngrep_mode",
            "mouse_capture",
            "view_filter_detail",
            "fold",
            "autoscroll",
            "sdp_display",
            "color_mode",
            "extended_flow",
            "csv_columns",
        ]
        .as_slice(),
    );
    m.insert("filter", ["from", "to", "expression"].as_slice());
    m.insert("pbx", ["addresses"].as_slice());
    m.insert(
        "vcon",
        [
            "rule",
            "enrich",
            "encrypt_to",
            "sign_key",
            "sign_cert",
            "compress",
            "uuid_domain",
            "syntax",
        ]
        .as_slice(),
    );
    m.insert(
        "sip",
        [
            "xcid_headers",
            "leg_correlation_window_ms",
            "active_idle_window_secs",
            "th_callid_secret_file",
            "th_callid_secret",
            "th_callid_prefix",
            "th_mapping_max",
            "th_mapping_ttl_secs",
        ]
        .as_slice(),
    );
    m.insert(
        "security",
        [
            "kill_scanner",
            "kill_scanner_detect_only",
            "kill_response",
            "fraud_detect",
            "fraud_destination",
            "alert",
            "alert_exec",
            "exec_pass_env",
            "reg_flood_threshold",
            "reg_flood_window_secs",
            "reg_flood_transaction_timeout_ms",
            "kill_rate_limit",
            "business_hours",
            "fraud_short_call_secs",
            "fraud_wangiri_calls",
            "fraud_sequential_calls",
            "fraud_volume_multiplier",
            "fraud_volume_min_calls",
            "fraud_volume_window_secs",
            "fraud_wangiri_window_secs",
            "scanner_behavioral_probes",
            "scanner_enumeration_targets",
            "scanner_rejected_probes",
            "scanner_unanswered_probes",
            "scanner_window_secs",
            "scanner_established_factor",
            "scanner_answer_grace_ms",
            "findings_history",
            "hep_hmac_window_secs",
        ]
        .as_slice(),
    );
    // [diagnosis] holds the numbers the DIAGNOSERS compare against, which is
    // not the same question as [security]'s "is this traffic hostile" or
    // [limits]'s "how much may this run hold". A threshold here decides
    // whether a healthy-looking call is reported as faulty, so it belongs to
    // the network being watched rather than to the machine watching it.
    m.insert(
        "diagnosis",
        [
            "post_dial_delay_secs",
            "ack_timeout_secs",
            "no_final_response_secs",
            "duration_asymmetry_pct",
            "duration_asymmetry_secs",
            "late_media_ms",
            "cn_suppression_ratio",
        ]
        .as_slice(),
    );
    m.insert(
        "limits",
        [
            "dialog_limit",
            "max_streams",
            "max_reassembly",
            "reassembly_ttl_secs",
            "hep_rate_limit",
            "max_header_line",
            "max_headers_per_message",
            "max_messages_per_dialog",
            "idle_compact_after_secs",
            "keep_messages_per_idle_dialog",
            "max_audio_frames",
            "max_audio_bytes",
            "mcp_max_rows",
            "mcp_max_body_bytes",
            "mcp_max_response_bytes",
            "mcp_max_wait_seconds",
            "mcp_max_findings",
            "mcp_sweep_max_files",
            "mcp_sweep_deadline_ms",
            "mcp_sweep_max_running",
            "mcp_sweep_max_held_results",
            "mcp_sweep_result_retention_secs",
            "lint_max_per_rule",
            "exec_queue_depth",
            "max_lost_sequences",
            "quality_interval_secs",
            "max_groups",
            "max_grouped_messages",
            "max_metadata_file_bytes",
            "max_gunzip_bytes",
            "max_tcp_buffer",
            "api_max_rows",
            "api_rate_limit_per_peer",
            "max_tracked_peers",
            "max_capture_sources",
            "metrics_max_conn",
        ]
        .as_slice(),
    );
    m.insert(
        "mcp",
        [
            "tools",
            "output_schemas",
            "bundles",
            "tls_cert",
            "tls_key",
            "tls_client_ca",
            "tls_client_auth",
            "plain_http",
            "insecure_plain_http_on_network",
        ]
        .as_slice(),
    );
    m.insert(
        "api",
        [
            "allowed_hosts",
            "console",
            "tls_cert",
            "tls_key",
            "tls_client_ca",
            "tls_client_auth",
            "plain_http",
            "insecure_plain_http_on_network",
        ]
        .as_slice(),
    );
    // [metrics] and [hep] hold the listeners' TLS files, the settings a
    // deployment fixes once rather than types on every run.
    m.insert(
        "metrics",
        [
            "allowed_hosts",
            "tls_cert",
            "tls_key",
            "plain_http",
            "insecure_plain_http_on_network",
        ]
        .as_slice(),
    );
    m.insert(
        "hep",
        [
            "tls_ca",
            "tls_extra_ca",
            "tls_cert",
            "tls_key",
            "send_queue_mib",
            "send_timeout_secs",
            "listen",
            "allow",
        ]
        .as_slice(),
    );
    m.insert("privilege", ["user", "no_priv_drop", "chroot"].as_slice());
    // [vcon_forward] holds the vCon forwarder's standing settings, one key per
    // forwarder flag that is not per-run intent or a secret.
    m.insert(
        "vcon_forward",
        [
            "kind",
            "url",
            "replace_url",
            "auth_file",
            "ca",
            "extra_ca",
            "client_cert",
            "client_key",
            "done",
            "failed",
            "interval",
            "timeout",
            "backoff_first",
            "backoff_cap",
            "max_response_head",
            "max_error_body",
            "scitt_url",
            "scitt_auth_file",
            "scitt_ca",
            "scitt_sign_key",
            "scitt_sign_cert",
            "scitt_issuer",
            "content_type",
            "allow_http",
        ]
        .as_slice(),
    );
    // [vcon_fetch] holds the vCon fetcher's standing settings, one key per
    // fetcher flag that does not name this run's input, output or intent.
    m.insert(
        "vcon_fetch",
        [
            "kind",
            "url",
            "auth_file",
            "ca",
            "extra_ca",
            "client_cert",
            "client_key",
            "decrypt_key",
            "signer_ca",
            "signer_sha256",
            "timeout",
            "max_response_head",
            "max_size",
            "allow_http",
        ]
        .as_slice(),
    );
    // [vcon_input] holds how the vCon readers (`-I`, the MCP and REST vCon
    // tools) open a signed or encrypted container.
    m.insert(
        "vcon_input",
        [
            "key",
            "signer_ca",
            "signer_sha256",
            "x5u_ca",
            "supported_critical",
        ]
        .as_slice(),
    );
    m.insert(
        "names",
        [
            "enabled",
            "reverse_dns",
            "hosts_file",
            "manual",
            "persist_to_config",
            "dns_cache_entries",
        ]
        .as_slice(),
    );
    m.insert(
        "theme",
        [
            "background",
            "foreground",
            "highlight",
            "header",
            "selected",
            "accent",
            "good",
            "warning",
            "bad",
            "muted",
            "border",
            "status_bg",
        ]
        .as_slice(),
    );
    m.insert(
        "keybindings",
        [
            "quit",
            "help",
            "filter",
            "save",
            "search",
            "settings",
            "pause",
            "autoscroll",
            "extended_flow",
            "clear_calls",
            "column_selector",
            "filter_detail",
        ]
        .as_slice(),
    );
    m
});

/// Accessor for the process-wide [`KNOWN_KEYS`] table; used only by
/// unknown-key detection.
pub(crate) fn known_keys() -> &'static HashMap<&'static str, &'static [&'static str]> {
    &KNOWN_KEYS
}

/// A config key that has a new name.
///
/// A file written before the rename still sets the old name. Without this
/// row the old name would be an unknown key: the file loads, sipnab warns
/// `Unknown config key` and ignores the setting. With it, sipnab reads the
/// old key's value as the new key's and warns once, naming the new key, so
/// the operator can rename it in the file. `--dump-config` prints the keys
/// as sipnab read them, so it shows the new name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyAlias {
    /// The old name, `section.key` (or `section` for a whole section).
    pub old: &'static str,
    /// The name sipnab reads it as, in the same form; a key `KNOWN_KEYS`
    /// lists.
    pub new: &'static str,
    /// A value the key takes, as TOML, for the test that loads the old name
    /// (for a section, the lines of its body).
    pub example: &'static str,
}

/// Every renamed config key, oldest rename first. A rename adds a row here
/// in the same change. No key has been renamed yet.
pub const KEY_ALIASES: &[KeyAlias] = &[];

/// The value at `path` (`section` or `section.key`) of a parsed file, taken
/// out of it.
fn take_key(value: &mut toml::Value, path: &str) -> Option<toml::Value> {
    let table = value.as_table_mut()?;
    match path.split_once('.') {
        None => table.remove(path),
        Some((section, key)) => {
            let inner = table.get_mut(section)?.as_table_mut()?;
            let taken = inner.remove(key);
            if inner.is_empty() && taken.is_some() {
                table.remove(section);
            }
            taken
        }
    }
}

/// Whether a parsed file sets `path` (`section` or `section.key`).
fn has_key(value: &toml::Value, path: &str) -> bool {
    match path.split_once('.') {
        None => value.get(path).is_some(),
        Some((section, key)) => value.get(section).and_then(|s| s.get(key)).is_some(),
    }
}

/// Read each old key name of `aliases` that `value` sets as its new name:
/// move its value to the new name, or drop it when the file sets the new
/// name too. Returns one warning per old name met.
fn migrate_aliases(value: &mut toml::Value, aliases: &[KeyAlias]) -> Vec<String> {
    let mut warnings = Vec::new();
    for alias in aliases {
        if !has_key(value, alias.old) {
            continue;
        }
        let new_set = has_key(value, alias.new);
        let Some(old) = take_key(value, alias.old) else {
            continue;
        };
        if new_set {
            warnings.push(format!(
                "Config key {} is ignored: it is the old name of {}, which the file sets too",
                alias.old, alias.new
            ));
            continue;
        }
        let Some(table) = value.as_table_mut() else {
            continue;
        };
        match alias.new.split_once('.') {
            None => {
                table.insert(alias.new.to_string(), old);
            }
            Some((section, key)) => {
                let entry = table
                    .entry(section.to_string())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                if let Some(inner) = entry.as_table_mut() {
                    inner.insert(key.to_string(), old);
                }
            }
        }
        warnings.push(format!(
            "Config key {} is deprecated: sipnab reads it as {}; rename it in the file",
            alias.old, alias.new
        ));
    }
    warnings
}

/// Walk a parsed TOML value and collect every key not in the known set
/// (`key` for root-level, `section.key` within a section).
///
/// Returns an empty vector when `value` is not a table or every key is
/// known. Keys inside an unknown section are not walked (the section
/// itself is already reported). Pure — no logging.
fn collect_unknown_keys(value: &toml::Value) -> Vec<String> {
    let known = known_keys();
    let mut unknown = Vec::new();

    let table = match value.as_table() {
        Some(t) => t,
        None => return unknown,
    };

    let Some(root_keys) = known.get("") else {
        return unknown;
    };
    for key in table.keys() {
        if !root_keys.contains(&key.as_str()) {
            unknown.push(key.clone());
        }
    }

    for (section, val) in table {
        if FREE_FORM_SECTIONS.contains(&section.as_str()) {
            continue;
        }
        if let Some(section_table) = val.as_table()
            && let Some(valid_keys) = known.get(section.as_str())
        {
            for key in section_table.keys() {
                if !valid_keys.contains(&key.as_str()) {
                    unknown.push(format!("{section}.{key}"));
                }
            }
        }
    }
    unknown
}

/// Walk a parsed TOML value and warn about any keys not in the known set.
///
/// # Side effects
/// Emits one `tracing::warn!` line per unknown key; returns nothing.
fn warn_unknown_keys(value: &toml::Value) {
    for key in collect_unknown_keys(value) {
        tracing::warn!("Unknown config key: {key}");
    }
}

/// Top-level configuration (lenient — ignores unknown fields).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
pub struct Config {
    /// Packet capture settings.
    #[serde(default)]
    pub capture: CaptureConfig,
    /// Display and TUI settings.
    #[serde(default)]
    pub display: DisplayConfig,
    /// Filter presets.
    #[serde(default)]
    pub filter: FilterConfig,
    /// Named filters: `name = "expression"`, referenced as `@name` wherever
    /// a filter expression is accepted. Resolved once at startup by
    /// [`crate::sip::named_filters::NamedFilters::resolve`].
    #[serde(default)]
    pub filters: std::collections::BTreeMap<String, String>,
    /// The PBX this host captures beside -- see [`PbxConfig`].
    #[serde(default)]
    pub pbx: PbxConfig,
    /// vCon export rules -- see [`VconConfig`].
    #[serde(default)]
    pub vcon: VconConfig,
    /// SIP protocol handling (dialog correlation, ...).
    #[serde(default)]
    pub sip: SipConfig,
    /// Security detection settings.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Thresholds the signaling and media diagnosers compare against.
    #[serde(default)]
    pub diagnosis: DiagnosisConfig,
    /// Properties of the observed media path — see [`MediaConfig`].
    #[serde(default)]
    pub media: MediaConfig,
    /// Boundaries the quality color column paints from — see
    /// [`QualityConfig`].
    #[serde(default)]
    pub quality: QualityConfig,

    /// Resource limits.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Privilege dropping settings.
    #[serde(default)]
    pub privilege: PrivilegeConfig,
    /// TUI theme colors.
    #[serde(default)]
    pub theme: ThemeConfig,
    /// TUI key bindings.
    #[serde(default)]
    pub keybindings: KeybindingsConfig,
    /// Address name-resolution settings.
    #[serde(default)]
    pub names: NamesConfig,
    /// Crash handling (panic reports, backtraces, core dumps).
    #[serde(default)]
    pub crash: CrashConfig,
    /// Where the TFPS peer is, when one runs on this host — see
    /// [`TfpsConfig`].
    #[serde(default)]
    pub tfps: TfpsConfig,
    /// Actions that change another system, enabled per target and surface:
    /// `tfps = ["rest", "mcp"]`. Empty by default, which is the secure
    /// default: sipnab changes no external system unless enabled here or with
    /// `--allow-action`.
    #[serde(default)]
    pub actions: ActionsConfig,
    /// The limits every action passes -- see [`ActionLimitsConfig`].
    #[serde(default)]
    pub action_limits: ActionLimitsConfig,
    /// Where the actions journal lives -- see [`JournalConfig`].
    #[serde(default)]
    pub journal: JournalConfig,
    /// The MCP server's tool surface -- see [`McpConfig`].
    #[serde(default)]
    pub mcp: McpConfig,
    /// The REST API's `Host` allowlist and TLS files -- see [`ApiConfig`].
    #[serde(default)]
    pub api: ApiConfig,
    /// The metrics endpoint's TLS files -- see [`MetricsConfig`].
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// The HEP sender's trust and the HEP listener's TLS files -- see
    /// [`HepConfig`].
    #[serde(default)]
    pub hep: HepConfig,
    /// The vCon forwarder's settings -- see [`VconForwardConfig`].
    #[serde(default)]
    pub vcon_forward: VconForwardConfig,
    /// The vCon fetcher's settings -- see [`VconFetchConfig`].
    #[serde(default)]
    pub vcon_fetch: VconFetchConfig,
    /// How the vCon readers open a signed or encrypted container -- see
    /// [`VconInputConfig`].
    #[serde(default)]
    pub vcon_input: VconInputConfig,
    /// Where the G.729 codebook tables are -- see [`G729Config`].
    #[serde(default)]
    pub g729: G729Config,
    /// Which relay engine to ask about a call -- see [`RelayConfig`].
    #[serde(default)]
    pub relay: RelayConfig,
    /// Where this run reports its heartbeat as a fleet member -- see
    /// [`FleetConfig`].
    #[serde(default)]
    pub fleet: FleetConfig,
    /// The TLS profile of every TLS client and listener -- see
    /// [`TlsConfig`].
    #[serde(default)]
    pub tls: TlsConfig,
    /// The signature algorithms that count -- see [`SignaturesConfig`].
    #[serde(default)]
    pub signatures: SignaturesConfig,
}

/// `[fleet]`: report this run's heartbeat to a fleet center
/// (`sipnab fleet serve`, docs/fleet.md).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct FleetConfig {
    /// The center's URL, `https://HOST:PORT`.
    /// `--fleet-report-url` overrides it. Unset, the run reports nothing.
    pub report_url: Option<String>,
    /// Take `http://` in `report_url` and `advertise_url`, to this machine
    /// only (default: false). `--allow-http` turns it on.
    pub allow_http: Option<bool>,
    /// A file holding this member's `fleet-report` token, readable by this
    /// user only. `--fleet-report-token-file` overrides it.
    pub report_token_file: Option<PathBuf>,
    /// A PEM CA file to trust for the center instead of the host's bundle.
    /// `--fleet-report-ca-file` overrides it.
    pub report_ca_file: Option<PathBuf>,
    /// The PEM client certificate this member presents to a center that asks
    /// for one; needs `report_client_key_file`.
    /// `--fleet-report-client-cert-file` overrides it.
    pub report_client_cert_file: Option<PathBuf>,
    /// The PEM private key of `report_client_cert_file`.
    /// `--fleet-report-client-key-file` overrides it.
    pub report_client_key_file: Option<PathBuf>,
    /// The directory heartbeats wait in until the center takes them.
    /// `--fleet-spool-dir` overrides it.
    pub spool_dir: Option<PathBuf>,
    /// Seconds between heartbeats, 1 to 3600. Default 30.
    pub heartbeat_secs: Option<u64>,
    /// The most heartbeats the spool keeps while the center is away; the
    /// oldest go first. Default 2880, a day at the default interval.
    pub spool_max_files: Option<u64>,
    /// Which ended calls the member pushes to the center: `exceptions`
    /// (calls that failed, were degraded or raised a finding), `all` or
    /// `none`. Default `exceptions` when `spool_key_file` is set, else
    /// `none`.
    pub call_push: Option<String>,
    /// The most exception records pushed a second, 1 to 10000. Default 10.
    pub exception_max_per_sec: Option<u32>,
    /// The key file call records are sealed under while they wait in the
    /// spool, readable by this user only (`sipnab fleet keygen`). Call
    /// records are pushed only when it is set.
    pub spool_key_file: Option<PathBuf>,
    /// Seconds of one rollup interval, 0 to 3600; 0 sends no rollup.
    /// Default 60.
    pub rollup_secs: Option<u64>,
    /// A center file (a hosts file with one `[[host]]`, the center) the MCP
    /// tools `fleet_traffic` and `fleet_alerts` ask, when `mcp_tools` is
    /// on.
    pub center_file: Option<PathBuf>,
    /// Let the MCP tools `fleet_traffic` and `fleet_alerts` ask the center
    /// of `center_file`. Off by default: with it on, every MCP token of
    /// scope `read` reads the fleet's traffic and alerts through the token
    /// in the center file.
    pub mcp_tools: bool,
    /// The URL of this member's REST API the center pulls drill-downs from,
    /// `https://HOST:PORT`, sent in each
    /// heartbeat. Unset, the center cannot pull from this member.
    pub advertise_url: Option<String>,
    /// Answer drill-downs from the capture files this run writes with `-O`
    /// and `--split` too, and prune those files to `history_hours`
    /// (default: false). The files hold signaling in clear.
    pub drill_history: Option<bool>,
    /// Hours of capture files the fleet history keeps, 1 to 168; older files
    /// of the `-O` base are deleted whichever run wrote them. Default 24.
    pub history_hours: Option<u32>,
    /// MiB of capture files one drill-down reads at most, 1 to 4096.
    /// Default 64.
    pub drill_max_mib: Option<u64>,
    /// Check in at the center for relayed drill-down asks and answer them
    /// on this member's own connection, so a center that cannot reach this
    /// member can still ask it (default: false).
    pub answer_asks: Option<bool>,
}

impl FleetConfig {
    /// The center file the MCP fleet tools ask: `center_file` when
    /// `mcp_tools` is on, else none.
    #[must_use]
    pub fn mcp_center_file(&self) -> Option<&std::path::Path> {
        self.center_file.as_deref().filter(|_| self.mcp_tools)
    }
}

/// `[relay]`: the engines sipnab may ask about a call, chosen from the call's
/// SDP (docs/relay-engines.md).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct RelayConfig {
    /// Engine rows, each `MEDIA-ADDRESS LOW-HIGH CONTROL-ADDRESS:PORT`.
    /// `--rtpengine-engine` adds to them.
    pub engines: Vec<String>,
    /// ng engine rows, each `[HOMER-ID] LISTEN-NG-ADDRESS[:PORT]`: the engines
    /// sipnab may ask about a call whose engine it learned from ng control
    /// traffic. `--rtpengine-ng-engine` adds to them.
    pub ng_engines: Vec<String>,
}

/// `[g729]`: the G.729 decoder's codebook tables, which sipnab does not ship
/// and `sipnab g729 install` installs on each host (docs/g729.md).
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct G729Config {
    /// The table file. `--g729-tables` overrides it. Unset, the file is
    /// `g729-tables.bin` beside the user's config file.
    pub tables: Option<PathBuf>,
    /// Allow the terminal UI to download the tables from itu.int, without
    /// asking, the first time a G.729 stream needs them (default: false).
    /// The CLI, REST, MCP and vCon paths never download.
    pub auto_install: Option<bool>,
}

/// `[api]`: settings for the REST API that belong in a file rather than on
/// every command line.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct ApiConfig {
    /// `Host` header values the REST API accepts beyond `localhost`,
    /// `127.0.0.1`, `::1` and the bound address, against DNS rebinding.
    /// `"*"` disables the check. `--api-allowed-host` replaces the list.
    pub allowed_hosts: Option<Vec<String>>,
    /// Serve the web console at `/console/` on the REST API listener
    /// (default: false). The console is static files that call `/v1/` with
    /// the bearer token pasted into the page. `--api-console` overrides it.
    /// `true` means "serve the console whenever the API is on": a run with
    /// no `--api` does not use it, as it does not use the other `[api]` keys.
    pub console: Option<bool>,
    /// PEM certificate chain the REST API serves HTTPS with. Needs
    /// `tls_key`. `--api-tls-cert` replaces it.
    pub tls_cert: Option<String>,
    /// PEM private key for `tls_cert`. `--api-tls-key` replaces it.
    pub tls_key: Option<String>,
    /// CA certificates (PEM) a client certificate must chain to. Needs
    /// `tls_cert` and `tls_key`. `--api-tls-client-ca` replaces it.
    pub tls_client_ca: Option<String>,
    /// When the REST API asks for a client certificate: `off`, `optional`
    /// or `required`. Absent: `required` with `tls_client_ca`, else `off`.
    /// `--api-tls-client-auth` replaces it.
    pub tls_client_auth: Option<ClientAuthMode>,
    /// Serve plain HTTP on an address that is not loopback, without a
    /// certificate: only for a TLS proxy in front, as in a container
    /// (default: false). `--api-insecure-plain-http-on-network` turns it on.
    pub insecure_plain_http_on_network: Option<bool>,
    /// Serve plain HTTP on a loopback address, without a certificate
    /// (default: false). `--api-plain-http` turns it on.
    pub plain_http: Option<bool>,
}

/// When a listener that serves HTTPS asks the client for a certificate
/// (`--api-tls-client-auth`, `--mcp-tls-client-auth`).
///
/// A certificate is never what grants access: the bearer token and its scope
/// still decide what a request may do. A client certificate decides which
/// clients may complete a TLS handshake at all, and names the verified client
/// in the logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuthMode {
    /// No certificate is asked for. The default without a client CA.
    #[default]
    Off,
    /// A certificate is asked for and verified when the client sends one; a
    /// client that sends none still completes the handshake.
    Optional,
    /// A handshake without a certificate from the client CA is refused. The
    /// default with a client CA.
    Required,
}

/// Which name in a fleet member's verified client certificate its token's
/// id must be (`sipnab fleet serve --tls-bind-token-to-cert`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertBinding {
    /// The last `/`-separated part of a URI subject alternative name, such
    /// as `edge-a` in `spiffe://example.org/fleet/edge-a`.
    SanUri,
    /// A DNS subject alternative name, compared without regard to case.
    SanDns,
    /// The subject's common name (`CN`).
    Cn,
}

impl CertBinding {
    /// Every binding, in the order `--help` lists them.
    pub const ALL: [Self; 3] = [Self::SanUri, Self::SanDns, Self::Cn];

    /// The name the flag takes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SanUri => "san-uri",
            Self::SanDns => "san-dns",
            Self::Cn => "cn",
        }
    }
}

impl ClientAuthMode {
    /// Every mode, in the order `--help` lists them.
    pub const ALL: [Self; 3] = [Self::Off, Self::Optional, Self::Required];

    /// The name the flag and the config key take.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }

    /// The mode a listener runs with: `mode` when one was set, else
    /// `required` when a client CA is named and `off` when none is.
    ///
    /// Naming a CA and nothing else asks for the strict mode, because an
    /// operator who names a CA expects the listener to check it.
    #[must_use]
    pub const fn effective(mode: Option<Self>, has_ca: bool) -> Self {
        match (mode, has_ca) {
            (Some(mode), _) => mode,
            (None, true) => Self::Required,
            (None, false) => Self::Off,
        }
    }
}

/// A listener's client-certificate settings, each resolved from its flag or
/// its config key: the CA file and the mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientCertAuth {
    /// The client CA file (`--api-tls-client-ca`, `[api] tls_client_ca`).
    pub ca: Option<String>,
    /// The mode as set, `None` when it was not
    /// (`--api-tls-client-auth`, `[api] tls_client_auth`).
    pub mode: Option<ClientAuthMode>,
}

impl ClientCertAuth {
    /// The mode the listener runs with; see [`ClientAuthMode::effective`].
    #[must_use]
    pub const fn effective_mode(&self) -> ClientAuthMode {
        ClientAuthMode::effective(self.mode, self.ca.is_some())
    }
}

/// `[metrics]`: the metrics endpoint's TLS files. The endpoint itself is
/// still started by `--metrics`; these keys say how it serves when it is.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct MetricsConfig {
    /// `Host` header values the metrics endpoint accepts beyond `localhost`,
    /// `127.0.0.1`, `::1` and the bound address, against DNS rebinding.
    /// `"*"` disables the check. `--metrics-allowed-host` replaces the list.
    pub allowed_hosts: Option<Vec<String>>,
    /// PEM certificate chain the metrics endpoint serves HTTPS with. Needs
    /// `tls_key`. `--metrics-tls-cert` replaces it.
    pub tls_cert: Option<String>,
    /// PEM private key for `tls_cert`. `--metrics-tls-key` replaces it.
    pub tls_key: Option<String>,
    /// Serve plain HTTP on an address that is not loopback, without a
    /// certificate: only for a TLS proxy in front, as in a container
    /// (default: false). `--metrics-insecure-plain-http-on-network` turns it
    /// on.
    pub insecure_plain_http_on_network: Option<bool>,
    /// Serve plain HTTP on a loopback address, without a certificate
    /// (default: false). `--metrics-plain-http` turns it on.
    pub plain_http: Option<bool>,
}

/// `[tls]`: the TLS profile every TLS client and listener of this run uses.
/// `--tls-profile` replaces it.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct TlsConfig {
    /// `hybrid` (the default), `approved` or `cnsa2`; see [`TlsProfile`].
    pub profile: Option<TlsProfile>,
    /// Whether a TLS peer without a post-quantum key exchange (ML-KEM, FIPS
    /// 203) will do, and TLS 1.2; unset is true. False is TLS 1.3 alone, with
    /// X25519MLKEM768 or SecP256r1MLKEM768.
    /// `--allow-classical-tls` and `--no-classical-tls` replace it.
    pub allow_classical_tls: Option<bool>,
}

impl TlsConfig {
    /// Whether the file allows a classical key exchange, for a command
    /// without the flags.
    #[must_use]
    pub fn allows_classical(&self) -> bool {
        self.allow_classical_tls.unwrap_or(true)
    }
}

/// `[signatures]`: the signature algorithms that count, for what sipnab
/// verifies and for what it signs. `--signature-algorithms` replaces it.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct SignaturesConfig {
    /// The algorithms allowed, by their JOSE names; unset allows every one of
    /// [`SignatureAlgorithm::ALL`].
    pub algorithms: Option<Vec<SignatureAlgorithm>>,
}

impl SignaturesConfig {
    /// Refuse an empty list, which would refuse every signature.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        if self.algorithms.as_ref().is_some_and(Vec::is_empty) {
            return Err(crate::Error::ConfigInvalid(
                "[signatures] algorithms is empty, which allows no signature: name at least \
                 one algorithm, or leave the key out to allow all"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// A signature algorithm sipnab signs and verifies with, by its JOSE name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256
    /// ([RFC 7518 section 3.3](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3)).
    #[serde(rename = "RS256")]
    Rs256,
    /// ECDSA on P-256 with SHA-256
    /// ([RFC 7518 section 3.4](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4)).
    #[serde(rename = "ES256")]
    Es256,
    /// ML-DSA-44 of FIPS 204, by the names of
    /// [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    /// ML-DSA-65 of FIPS 204.
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// ML-DSA-87 of FIPS 204.
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl SignatureAlgorithm {
    /// Every algorithm, in the order `--help` lists them.
    pub const ALL: [Self; 5] = [
        Self::Rs256,
        Self::Es256,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
    ];

    /// Its JOSE `alg`, the name the flag and the config key take.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// The algorithm whose JOSE `alg` is `name`, compared exactly.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// Whether it is post-quantum: ML-DSA of FIPS 204.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }
}

impl std::fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Which algorithms sipnab's TLS endpoints offer and accept
/// (`--tls-profile`, `[tls] profile`). docs/post-quantum-tls.md and
/// docs/tls-cnsa2.md.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsProfile {
    /// TLS 1.3 and 1.2; key exchange X25519MLKEM768 first, then
    /// SecP256r1MLKEM768, X25519, secp256r1 and secp384r1; every certificate
    /// type rustls verifies.
    #[default]
    Hybrid,
    /// `hybrid` without the two algorithms no NIST standard approves, plain
    /// X25519 and ChaCha20-Poly1305: X25519MLKEM768, SecP256r1MLKEM768,
    /// secp256r1 and secp384r1 with AES-GCM; TLS 1.3 and 1.2. The coming default.
    Approved,
    /// The CNSA 2.0 profile (draft-becker-cnsa2-tls-profile-06): TLS 1.3,
    /// TLS_AES_256_GCM_SHA384, ML-KEM-1024 and ML-DSA-87 only; any peer,
    /// certificate or key that does not meet it is refused.
    Cnsa2,
}

impl TlsProfile {
    /// Every profile, in the order `--help` lists them.
    pub const ALL: [Self; 3] = [Self::Hybrid, Self::Approved, Self::Cnsa2];

    /// The name the flag and the config key take.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::Approved => "approved",
            Self::Cnsa2 => "cnsa2",
        }
    }

    /// The profile a run uses: the flag's value, else the config key's, else
    /// [`Self::Hybrid`].
    #[must_use]
    pub const fn effective(flag: Option<Self>, key: Option<Self>) -> Self {
        match (flag, key) {
            (Some(profile), _) | (None, Some(profile)) => profile,
            (None, None) => Self::Hybrid,
        }
    }
}

impl std::fmt::Display for TlsProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// `[hep]`: TLS for the HEP sender and listener. The transports are still
/// chosen on the command line; these keys say what TLS uses when it is.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct HepConfig {
    /// CA (PEM) the collector's certificate is verified against, REPLACING
    /// the host's CA bundle. Exclusive with `tls_extra_ca`. A
    /// `--hep-tls-ca` or `--hep-tls-extra-ca` flag replaces both keys.
    pub tls_ca: Option<PathBuf>,
    /// CA (PEM) trusted IN ADDITION to the host's CA bundle. Exclusive with
    /// `tls_ca`.
    pub tls_extra_ca: Option<PathBuf>,
    /// PEM certificate chain a TLS HEP listener presents. `--hep-tls-cert`
    /// replaces it.
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for `tls_cert`. `--hep-tls-key` replaces it.
    pub tls_key: Option<PathBuf>,
    /// MiB of packets the HEP sender queues while its collector is
    /// unreachable, 1 to 4096 (default 64). `--hep-send-queue` replaces it.
    pub send_queue_mib: Option<u64>,
    /// Seconds one HEP sender TCP dial or stalled write may take, 1 to 300
    /// (default 3). `--hep-send-timeout` replaces it.
    pub send_timeout_secs: Option<u64>,
    /// Address the HEP listener binds, as `IP:PORT`. `--hep-listen` replaces
    /// it. Setting it starts the listener in every run that does not read
    /// capture files (`-I`), as `--hep-listen` on the command line would.
    pub listen: Option<String>,
    /// Source addresses the HEP listener admits, each an address or a CIDR
    /// range. `--hep-allow`, given at least once, replaces the whole list.
    pub allow: Vec<String>,
}

impl HepConfig {
    /// Reject `[hep]` values its flags refuse.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key, when `send_queue_mib`
    /// is outside 1-4096 or `send_timeout_secs` is outside 1-300: the ranges
    /// `--hep-send-queue` and `--hep-send-timeout` accept, so the file is not
    /// the lenient way in.
    pub fn validate(&self) -> Result<(), crate::Error> {
        for (key, value, max) in [
            ("send_queue_mib", self.send_queue_mib, 4096),
            ("send_timeout_secs", self.send_timeout_secs, 300),
        ] {
            if let Some(v) = value
                && !(1..=max).contains(&v)
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[hep] {key} must be 1-{max}, got {v}"
                )));
            }
        }
        // An address or a range with nothing in it is a typing error, and it
        // is named here: left for the listener to refuse, an empty `listen`
        // would read as "no listener" and an empty `allow` entry as no entry.
        if self.listen.as_deref().is_some_and(|a| a.trim().is_empty()) {
            return Err(crate::Error::ConfigInvalid(
                "[hep] listen must be an address such as 127.0.0.1:9060, not an empty string"
                    .to_string(),
            ));
        }
        if self.allow.iter().any(|entry| entry.trim().is_empty()) {
            return Err(crate::Error::ConfigInvalid(
                "[hep] allow must hold addresses or CIDR ranges; one entry is an empty string"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// `[vcon_forward]`: the settings of the vCon forwarder
/// (`sipnab --vcon-forward <SPOOL_DIR>`), each the value of the flag of the
/// same name, which overrides it.
///
/// The spool itself and `--vcon-forward-once` stay on the command line: the
/// first names this run's input and the second is per-run intent. The
/// credential's value has no key, because a secret does not belong in
/// sipnab.toml: `auth_file` names the file that holds it.
///
/// The URL, the replace URL and the credential are checked when the
/// forwarder starts, by the rules the flags follow; every other key is checked
/// whenever the file is loaded.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct VconForwardConfig {
    /// The kind of store, one of [`FORWARD_KINDS`]: what the forwarder
    /// supplies when a setting is not given. `--vcon-forward-kind` overrides
    /// it.
    pub kind: Option<String>,
    /// Where each container is POSTed, or, with a `kind` other than
    /// `generic` and no path, the store's base URL. `--vcon-forward-url`
    /// overrides it.
    pub url: Option<String>,
    /// The URL template a `409` is PUT to, `{uuid}` filled in.
    /// `--vcon-forward-replace-url` overrides it.
    pub replace_url: Option<String>,
    /// Take `http://` in `url`, `replace_url` and `scitt_url`, to this
    /// machine only (default: false). `--allow-http` turns it on.
    pub allow_http: Option<bool>,
    /// The file holding the one `Header-Name: value` line that authenticates
    /// the forwarder. `--vcon-forward-auth-file` overrides it;
    /// `--vcon-forward-auth` (or `SIPNAB_VCON_FORWARD_AUTH`) beside it is
    /// refused.
    pub auth_file: Option<PathBuf>,
    /// The only CA file trusted for an `https://` store.
    /// `--vcon-forward-ca` overrides it.
    pub ca: Option<PathBuf>,
    /// A CA file trusted for an `https://` store in addition to the host's
    /// CA bundle; refused beside `ca`. `--vcon-forward-extra-ca` overrides
    /// it.
    pub extra_ca: Option<PathBuf>,
    /// The PEM client certificate presented to an `https://` store that asks
    /// for one; needs `client_key`. `--vcon-forward-client-cert` overrides it.
    pub client_cert: Option<PathBuf>,
    /// The PEM private key of `client_cert`. `--vcon-forward-client-key`
    /// overrides it.
    pub client_key: Option<PathBuf>,
    /// Where a delivered container goes. `--vcon-forward-done` overrides it.
    pub done: Option<PathBuf>,
    /// Where a refused container goes. `--vcon-forward-failed` overrides it.
    pub failed: Option<PathBuf>,
    /// Seconds between passes over the spool. See [`FORWARD_INTERVAL`].
    pub interval: Option<u64>,
    /// Seconds to wait to connect and for each read and write. See
    /// [`FORWARD_TIMEOUT`].
    pub timeout: Option<u64>,
    /// Seconds before the first retry. See [`FORWARD_BACKOFF_FIRST`].
    pub backoff_first: Option<u64>,
    /// The longest wait between retries, in seconds. See
    /// [`FORWARD_BACKOFF_CAP`].
    pub backoff_cap: Option<u64>,
    /// The most bytes of a store's status line and headers read. See
    /// [`FORWARD_MAX_RESPONSE_HEAD`].
    pub max_response_head: Option<u64>,
    /// The most bytes of a store's refusal kept in a failure record. See
    /// [`FORWARD_MAX_ERROR_BODY`].
    pub max_error_body: Option<u64>,
    /// The SCITT transparency service that lifecycle statements are
    /// registered with, by SCRAPI (`<url>/entries`); a `202`'s `Location`
    /// is polled for the receipt within `timeout`, on this URL's origin only.
    /// Unset, nothing is registered. `--vcon-forward-scitt-url` overrides it.
    pub scitt_url: Option<String>,
    /// The file holding the one `Header-Name: value` line that authenticates
    /// to the transparency service. `--vcon-forward-scitt-auth-file`
    /// overrides it.
    pub scitt_auth_file: Option<PathBuf>,
    /// The only CA file trusted for an `https://` transparency service.
    /// `--vcon-forward-scitt-ca` overrides it.
    pub scitt_ca: Option<PathBuf>,
    /// The PEM private key the statements are signed with: ML-DSA, RSA
    /// (RS256) or EC P-256 (ES256), readable by its owner only.
    /// `--vcon-forward-scitt-sign-key` overrides it.
    pub scitt_sign_key: Option<PathBuf>,
    /// The PEM certificate chain of `scitt_sign_key`, leaf first; unset, a
    /// statement names the key by its thumbprint.
    /// `--vcon-forward-scitt-sign-cert` overrides it.
    pub scitt_sign_cert: Option<PathBuf>,
    /// The statements' issuer (CWT claim `iss`), a URI.
    /// `--vcon-forward-scitt-issuer` overrides it.
    pub scitt_issuer: Option<String>,
    /// The `Content-Type` of a JSON container, one of
    /// [`FORWARD_CONTENT_TYPES`]; `application/json` when unset. A gzip
    /// format container always goes as `application/vcon+gzip`.
    /// `--vcon-forward-content-type` overrides it.
    pub content_type: Option<String>,
}

/// A whole-number forwarder setting, declared once: its key, its flag, the
/// values both accept and the value when neither is given. The flag's parser
/// ([`ForwardNumber::parse`]) and the key's check
/// ([`VconForwardConfig::validate`]) are the same rule, [`ForwardNumber::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardNumber {
    /// The section that holds the key: `vcon_forward` or `vcon_fetch`.
    pub section: &'static str,
    /// The key in [`Self::section`].
    pub key: &'static str,
    /// The flag, with its dashes.
    pub flag: &'static str,
    /// The smallest value accepted.
    pub min: u64,
    /// The largest value accepted.
    pub max: u64,
    /// The value when neither the flag nor the key is given.
    pub default: u64,
}

impl ForwardNumber {
    /// `value`, when it is from [`Self::min`] to [`Self::max`].
    ///
    /// # Errors
    /// The range, for the caller to prefix with the setting's name.
    pub fn check(&self, value: u64) -> Result<u64, String> {
        if (self.min..=self.max).contains(&value) {
            Ok(value)
        } else {
            Err(format!(
                "{value} is out of range: give a whole number from {} to {}",
                self.min, self.max
            ))
        }
    }

    /// The flag's value parser: a decimal whole number that passes
    /// [`Self::check`].
    ///
    /// # Errors
    /// Not a whole number, or out of range.
    pub fn parse(&self, text: &str) -> Result<u64, String> {
        let value = text.parse::<u64>().map_err(|_| {
            format!(
                "not a whole number: give one from {} to {}",
                self.min, self.max
            )
        })?;
        self.check(value)
    }

    /// The value in force, and where it came from: the flag, else the key,
    /// else [`Self::default`]. The second half names the source for a
    /// message: the flag, `[<section>] <key>`, or `the default`.
    #[must_use]
    pub fn pick(&self, flag: Option<u64>, key: Option<u64>) -> (u64, String) {
        match (flag, key) {
            (Some(v), _) => (v, self.flag.to_string()),
            (None, Some(v)) => (v, format!("[{}] {}", self.section, self.key)),
            (None, None) => (self.default, "the default".to_string()),
        }
    }
}

/// Seconds between passes over the spool.
pub const FORWARD_INTERVAL: ForwardNumber = ForwardNumber {
    section: "vcon_forward",
    key: "interval",
    flag: "--vcon-forward-interval",
    min: 1,
    max: 3600,
    default: 5,
};

/// Seconds the forwarder waits to connect, and for each read and write,
/// before the store counts as unreachable.
pub const FORWARD_TIMEOUT: ForwardNumber = ForwardNumber {
    section: "vcon_forward",
    key: "timeout",
    flag: "--vcon-forward-timeout",
    min: 1,
    max: 600,
    default: 30,
};

/// The largest value a seconds or bytes setting below accepts: `u32::MAX`.
/// The type's own limit, not a policy: it keeps every delay and every byte
/// count representable on any target sipnab builds for.
const FORWARD_U32_MAX: u64 = u32::MAX as u64;

/// Seconds a container waits after its first failed try. Each failed try
/// after it doubles the wait, up to [`FORWARD_BACKOFF_CAP`].
pub const FORWARD_BACKOFF_FIRST: ForwardNumber = ForwardNumber {
    section: "vcon_forward",
    key: "backoff_first",
    flag: "--vcon-forward-backoff-first",
    min: 1,
    max: FORWARD_U32_MAX,
    default: 2,
};

/// The longest a container waits between tries, in seconds.
pub const FORWARD_BACKOFF_CAP: ForwardNumber = ForwardNumber {
    section: "vcon_forward",
    key: "backoff_cap",
    flag: "--vcon-forward-backoff-cap",
    min: 1,
    max: FORWARD_U32_MAX,
    default: 300,
};

/// The most bytes of a store's status line and headers the forwarder reads.
/// An answer with more is treated as no answer, and the container is retried.
pub const FORWARD_MAX_RESPONSE_HEAD: ForwardNumber = ForwardNumber {
    section: "vcon_forward",
    key: "max_response_head",
    flag: "--vcon-forward-max-response-head",
    min: 1,
    max: FORWARD_U32_MAX,
    default: 64 * 1024,
};

/// The most bytes of a store's answer to a refused container that its
/// `<name>.error.json` record keeps.
pub const FORWARD_MAX_ERROR_BODY: ForwardNumber = ForwardNumber {
    section: "vcon_forward",
    key: "max_error_body",
    flag: "--vcon-forward-max-error-body",
    min: 1,
    max: FORWARD_U32_MAX,
    default: 8 * 1024,
};

/// Every whole-number forwarder setting.
pub const FORWARD_NUMBERS: [ForwardNumber; 6] = [
    FORWARD_INTERVAL,
    FORWARD_TIMEOUT,
    FORWARD_BACKOFF_FIRST,
    FORWARD_BACKOFF_CAP,
    FORWARD_MAX_RESPONSE_HEAD,
    FORWARD_MAX_ERROR_BODY,
];

/// The names `--vcon-forward-kind` and `[vcon_forward] kind` accept, in the
/// order of the forwarder's kind table. `generic` supplies nothing: every
/// setting is given explicitly, as before kinds existed.
pub const FORWARD_KINDS: &[&str] = &["generic", "vcon-store", "conserver"];

/// The media types `--vcon-forward-content-type` and
/// `[vcon_forward] content_type` accept for a JSON container, the default
/// first. `application/vcon` is the type draft-ietf-vcon-vcon-core-05
/// section 7.1 registers. A gzip format container always goes as
/// `application/vcon+gzip` (section 5.4).
pub const FORWARD_CONTENT_TYPES: &[&str] = &[
    "application/json",
    "application/vcon+json",
    "application/vcon",
];

/// `value` when it is one of [`FORWARD_CONTENT_TYPES`].
///
/// # Errors
///
/// Any other value, naming the accepted ones.
pub fn forward_content_type(value: &str) -> Result<&str, String> {
    if FORWARD_CONTENT_TYPES.contains(&value) {
        Ok(value)
    } else {
        Err(format!(
            "{value:?} is not one of {}",
            FORWARD_CONTENT_TYPES.join(", ")
        ))
    }
}

/// The names `--vcon-fetch-kind` and `[vcon_fetch] kind` accept, in the
/// order of the store kind table: the forwarder's kinds, and `vcon-mcp`,
/// which the fetcher reads from and the forwarder does not deliver to.
pub const FETCH_KINDS: &[&str] = &["generic", "vcon-store", "conserver", "vcon-mcp"];

/// Seconds the fetcher waits to connect, and for each read and write, before
/// it gives up on a container.
pub const FETCH_TIMEOUT: ForwardNumber = ForwardNumber {
    section: "vcon_fetch",
    key: "timeout",
    flag: "--vcon-fetch-timeout",
    min: 1,
    max: 600,
    default: 30,
};

/// The most bytes of a store's status line and headers the fetcher reads.
pub const FETCH_MAX_RESPONSE_HEAD: ForwardNumber = ForwardNumber {
    section: "vcon_fetch",
    key: "max_response_head",
    flag: "--vcon-fetch-max-response-head",
    min: 1,
    max: FORWARD_U32_MAX,
    default: 64 * 1024,
};

/// The largest answer body the fetcher reads for one container, in bytes;
/// a larger one is refused and nothing is written. 64 MiB holds a container
/// with an hour of inline G.711 audio (about 29 MB of samples, 39 MB in
/// base64url) with room to spare.
pub const FETCH_MAX_SIZE: ForwardNumber = ForwardNumber {
    section: "vcon_fetch",
    key: "max_size",
    flag: "--vcon-fetch-max-size",
    min: 1,
    max: FORWARD_U32_MAX,
    default: 64 * 1024 * 1024,
};

/// Every whole-number fetcher setting.
pub const FETCH_NUMBERS: [ForwardNumber; 3] =
    [FETCH_TIMEOUT, FETCH_MAX_RESPONSE_HEAD, FETCH_MAX_SIZE];

/// Why a first retry delay and a cap cannot both hold, or `None` when they
/// can: the first delay may not be longer than the longest. Each value comes
/// with where it came from, as [`ForwardNumber::pick`] names it.
#[must_use]
pub fn forward_backoff_problem(first: (u64, &str), cap: (u64, &str)) -> Option<String> {
    (first.0 > cap.0).then(|| {
        format!(
            "the first retry delay, {} s from {}, is longer than the longest, {} s from {}; \
             give a first delay no longer than the cap",
            first.0, first.1, cap.0, cap.1
        )
    })
}

impl VconForwardConfig {
    /// Refuse a value its flag would refuse.
    ///
    /// Each whole-number key is held to its [`ForwardNumber`] range, `kind`
    /// to [`FORWARD_KINDS`], and the back-off pair to
    /// [`forward_backoff_problem`] with the default standing in for a key
    /// that is not set. The URLs and the credential are checked when the
    /// forwarder starts, where the flags are.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        for (number, value) in self.numbers() {
            if let Some(v) = value {
                number.check(v).map_err(|e| {
                    crate::Error::ConfigInvalid(format!("[vcon_forward] {}: {e}", number.key))
                })?;
            }
        }
        if let Some(name) = &self.kind
            && !FORWARD_KINDS.contains(&name.as_str())
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[vcon_forward] kind: {name:?} is not one of {}",
                FORWARD_KINDS.join(", ")
            )));
        }
        if let Some(value) = &self.content_type {
            forward_content_type(value).map_err(|e| {
                crate::Error::ConfigInvalid(format!("[vcon_forward] content_type: {e}"))
            })?;
        }
        let first = FORWARD_BACKOFF_FIRST.pick(None, self.backoff_first);
        let cap = FORWARD_BACKOFF_CAP.pick(None, self.backoff_cap);
        match forward_backoff_problem((first.0, &first.1), (cap.0, &cap.1)) {
            Some(problem) => Err(crate::Error::ConfigInvalid(problem)),
            None => Ok(()),
        }
    }

    /// Each whole-number key beside the setting it is.
    #[must_use]
    pub fn numbers(&self) -> [(ForwardNumber, Option<u64>); 6] {
        [
            (FORWARD_INTERVAL, self.interval),
            (FORWARD_TIMEOUT, self.timeout),
            (FORWARD_BACKOFF_FIRST, self.backoff_first),
            (FORWARD_BACKOFF_CAP, self.backoff_cap),
            (FORWARD_MAX_RESPONSE_HEAD, self.max_response_head),
            (FORWARD_MAX_ERROR_BODY, self.max_error_body),
        ]
    }
}

/// The `signer_ca` value (`[vcon_fetch] signer_ca`, `--vcon-fetch-signer-ca`)
/// that names the host's CA bundle instead of a file. Defined here, where
/// every build has it, so the secret-file table and the fetcher read one
/// value.
pub const SIGNER_CA_SYSTEM: &str = "system";

/// `[vcon_fetch]`: the settings of the vCon fetcher
/// (`sipnab --vcon-fetch <UUID>...`), each the value of the flag of the same
/// name, which overrides it.
///
/// The uuids, the output directory and `--vcon-fetch-overwrite` stay on the
/// command line: they name this run's input and output, and its intent. The
/// credential has no key of its own: `auth_file` names the file that holds it.
///
/// The URL and the credential are checked when the fetcher starts, by the
/// rules the flags follow; every other key is checked whenever the file is
/// loaded.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct VconFetchConfig {
    /// The kind of store, one of [`FETCH_KINDS`]. `--vcon-fetch-kind`
    /// overrides it.
    pub kind: Option<String>,
    /// The store's base URL, or a URL template holding `{uuid}`.
    /// `--vcon-fetch-url` overrides it.
    pub url: Option<String>,
    /// Take `http://` in `url`, to this machine only (default: false).
    /// `--allow-http` turns it on.
    pub allow_http: Option<bool>,
    /// The file holding the credential. `--vcon-fetch-auth-file` overrides
    /// it.
    pub auth_file: Option<PathBuf>,
    /// The only CA file trusted for an `https://` store. `--vcon-fetch-ca`
    /// overrides it.
    pub ca: Option<PathBuf>,
    /// A CA file trusted for an `https://` store in addition to the host's
    /// CA bundle; refused beside `ca`. `--vcon-fetch-extra-ca` overrides it.
    pub extra_ca: Option<PathBuf>,
    /// The PEM client certificate presented to an `https://` store that asks
    /// for one; needs `client_key`. `--vcon-fetch-client-cert` overrides it.
    pub client_cert: Option<PathBuf>,
    /// The PEM private key of `client_cert`. `--vcon-fetch-client-key`
    /// overrides it.
    pub client_key: Option<PathBuf>,
    /// The RSA private key that decrypts an encrypted container; readable by
    /// its owner only. `--vcon-fetch-decrypt-key` overrides it.
    pub decrypt_key: Option<PathBuf>,
    /// The CA (PEM) a signed or decrypted container's signing certificate
    /// must chain to, or `system` for the host's CA bundle. `--vcon-fetch-signer-ca`
    /// overrides it.
    pub signer_ca: Option<PathBuf>,
    /// The SHA-256 fingerprint the signing certificate must have, hex, with
    /// or without colons. `--vcon-fetch-signer-sha256` overrides it.
    pub signer_sha256: Option<String>,
    /// Seconds to wait to connect and for each read and write. See
    /// [`FETCH_TIMEOUT`].
    pub timeout: Option<u64>,
    /// The most bytes of a store's status line and headers read. See
    /// [`FETCH_MAX_RESPONSE_HEAD`].
    pub max_response_head: Option<u64>,
    /// The largest container read, in bytes. See [`FETCH_MAX_SIZE`].
    pub max_size: Option<u64>,
}

impl VconFetchConfig {
    /// Refuse a value its flag would refuse: each whole-number key held to
    /// its [`ForwardNumber`] range, and `kind` to [`FETCH_KINDS`]. The URL
    /// and the credential are checked when the fetcher starts, where the
    /// flags are.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        for (number, value) in self.numbers() {
            if let Some(v) = value {
                number.check(v).map_err(|e| {
                    crate::Error::ConfigInvalid(format!("[vcon_fetch] {}: {e}", number.key))
                })?;
            }
        }
        if let Some(text) = &self.signer_sha256 {
            parse_sha256_fingerprint(text).map_err(|e| {
                crate::Error::ConfigInvalid(format!("[vcon_fetch] signer_sha256: {e}"))
            })?;
        }
        if let Some(name) = &self.kind
            && !FETCH_KINDS.contains(&name.as_str())
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[vcon_fetch] kind: {name:?} is not one of {}",
                FETCH_KINDS.join(", ")
            )));
        }
        Ok(())
    }

    /// Each whole-number key beside the setting it is.
    #[must_use]
    pub fn numbers(&self) -> [(ForwardNumber, Option<u64>); 3] {
        [
            (FETCH_TIMEOUT, self.timeout),
            (FETCH_MAX_RESPONSE_HEAD, self.max_response_head),
            (FETCH_MAX_SIZE, self.max_size),
        ]
    }
}

/// `[vcon_input]`: how the vCon readers open a signed or encrypted
/// container (draft-ietf-vcon-vcon-core-05 sections 6.2 and 5.3). The
/// readers are `-I`, the MCP `analyze_vcon` and `validate_vcon` tools, and
/// `POST /v1/vcon/analyze` and `POST /v1/vcon/validate`. Each key is the
/// value of the flag of the same meaning, which overrides it.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct VconInputConfig {
    /// The PEM RSA private key that decrypts an encrypted container;
    /// readable by its owner only. `--vcon-key` overrides it.
    pub key: Option<PathBuf>,
    /// The CA (PEM) a signed container's signing certificate must chain to,
    /// or `system` for the host's CA bundle. `--vcon-signer-ca` overrides
    /// it.
    pub signer_ca: Option<PathBuf>,
    /// The SHA-256 fingerprint a signed container's signing certificate
    /// must have, hex, with or without colons. `--vcon-signer-sha256`
    /// overrides it.
    pub signer_sha256: Option<String>,
    /// The CA (PEM) an `x5u` URL's HTTPS server must chain to, or `system`
    /// for the host's CA bundle. Set, a signature that names its chain only
    /// by `x5u` has the chain fetched. `--vcon-x5u-ca` overrides it.
    pub x5u_ca: Option<PathBuf>,
    /// Extension names the readers take in a container's `critical`, beside
    /// the ones sipnab implements: the operator says that whatever reads
    /// sipnab's results supports them (draft-ietf-vcon-vcon-core-05 section
    /// 4.1.4), as vcon-server's `supported_critical` does for a store. Empty
    /// by default, so a container that lists any other extension in
    /// `critical` is refused. File only.
    pub supported_critical: Vec<String>,
}

impl VconInputConfig {
    /// Refuse a fingerprint its flag would refuse.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        if let Some(text) = &self.signer_sha256 {
            parse_sha256_fingerprint(text).map_err(|e| {
                crate::Error::ConfigInvalid(format!("[vcon_input] signer_sha256: {e}"))
            })?;
        }
        Ok(())
    }
}

/// A TLS client's trust, as `(replace-with CA, add-to-host CA)`, from its
/// pair of flags and its pair of keys.
///
/// ONE setting rather than two keys: when the command line names either
/// flag, the flags replace both keys. Resolved key by key, a file's
/// replacing CA and a flag's adding CA would make a pair that means "only
/// this file" and "the host's roots too" at once. The HEP sender, the vCon
/// forwarder and the vCon fetcher each resolve their trust here.
#[must_use]
pub fn trust_pair(
    flags: (Option<&PathBuf>, Option<&PathBuf>),
    keys: (Option<&PathBuf>, Option<&PathBuf>),
) -> (Option<PathBuf>, Option<PathBuf>) {
    let pick = if flags.0.is_some() || flags.1.is_some() {
        flags
    } else {
        keys
    };
    (pick.0.cloned(), pick.1.cloned())
}

/// The refusal of a config file that sets both of a TLS client's CA keys in
/// `[section]`: `ca_key` trusts only its file, `extra_key` its file and the
/// host's bundle.
#[must_use]
pub fn trust_keys_conflict(section: &str, ca_key: &str, extra_key: &str) -> String {
    format!(
        "[{section}] {ca_key} and [{section}] {extra_key} cannot both be set: {ca_key} trusts \
         only its file, {extra_key} trusts its file in addition to the host's CA bundle"
    )
}

/// A SHA-256 certificate fingerprint written as hex: 64 hex digits, either
/// plain or in pairs separated by colons (as `openssl x509 -fingerprint
/// -sha256` prints it), upper or lower case.
///
/// # Errors
///
/// Any other text, saying what was expected.
pub fn parse_sha256_fingerprint(text: &str) -> Result<[u8; 32], String> {
    const WANT: &str = "a SHA-256 fingerprint is 64 hex digits, plain or in colon-separated pairs";
    let text = text.trim();
    let digits: String = if text.contains(':') {
        let pairs: Vec<&str> = text.split(':').collect();
        if pairs.len() != 32 || pairs.iter().any(|p| p.len() != 2) {
            return Err(format!("{text:?}: {WANT}"));
        }
        pairs.concat()
    } else {
        text.to_owned()
    };
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{text:?}: {WANT}"));
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(digits.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| format!("{text:?}: {WANT}"))?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| format!("{text:?}: {WANT}"))?;
    }
    Ok(out)
}

/// `[mcp]`: which tools the MCP server registers, and whether it advertises
/// output schemas.
///
/// `tools` and `bundles` names are checked when sipnab starts, against the
/// built-in bundles and tool names, and an unknown one refuses the run.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct McpConfig {
    /// Bundles, tool names and `[mcp.bundles]` names to register. Absent:
    /// `full`. `--mcp-tools` replaces the list.
    pub tools: Option<Vec<String>>,
    /// Send each tool's output schema on `tools/list`. Absent: off.
    /// `--mcp-output-schemas` overrides it.
    pub output_schemas: Option<bool>,
    /// `[mcp.bundles]`: a name for a list of tool and built-in bundle names,
    /// usable in `tools` and `--mcp-tools`.
    pub bundles: std::collections::BTreeMap<String, Vec<String>>,
    /// PEM certificate chain MCP over HTTP serves HTTPS with. Needs
    /// `tls_key`. `--mcp-tls-cert` replaces it.
    pub tls_cert: Option<String>,
    /// PEM private key for `tls_cert`. `--mcp-tls-key` replaces it.
    pub tls_key: Option<String>,
    /// CA certificates (PEM) a client certificate must chain to. Needs
    /// `tls_cert` and `tls_key`. `--mcp-tls-client-ca` replaces it.
    pub tls_client_ca: Option<String>,
    /// When MCP over HTTP asks for a client certificate: `off`, `optional`
    /// or `required`. Absent: `required` with `tls_client_ca`, else `off`.
    /// `--mcp-tls-client-auth` replaces it.
    pub tls_client_auth: Option<ClientAuthMode>,
    /// Serve plain HTTP on an address that is not loopback, without a
    /// certificate: only for a TLS proxy in front, as in a container
    /// (default: false). `--mcp-insecure-plain-http-on-network` turns it on.
    pub insecure_plain_http_on_network: Option<bool>,
    /// Serve plain HTTP on a loopback address, without a certificate
    /// (default: false). `--mcp-plain-http` turns it on.
    pub plain_http: Option<bool>,
}

/// `[actions]`: what may change another system, per target, as a list of the
/// surfaces allowed to ask. Empty by default, which is the secure default.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct ActionsConfig {
    /// Surfaces that may ask TFPS to ban and unban: `["rest"]`,
    /// `["mcp"]`, or both.
    pub tfps: Vec<String>,
}

impl ActionsConfig {
    /// Each target's surface list, keyed by the target's spelling.
    #[must_use]
    pub fn entries(&self) -> Vec<(&'static str, &[String])> {
        vec![("tfps", self.tfps.as_slice())]
    }
}

/// `[action_limits]`: how many actions sipnab takes and how long a ban
/// lasts. Each key absent keeps the shipped value; none can be `0`, because
/// `0` would turn the limit off.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct ActionLimitsConfig {
    /// Actions per minute across the server (shipped: 10).
    pub per_minute: Option<u64>,
    /// Actions per minute from one caller (shipped: 5).
    pub per_caller_per_minute: Option<u64>,
    /// Seconds an address rests after an action on it (shipped: 60).
    pub address_cooldown_secs: Option<u64>,
    /// Lifetime of a ban whose caller gave none, seconds (shipped: 3600).
    pub default_ban_secs: Option<u64>,
    /// Longest ban sipnab asks for, seconds (shipped: 604800, 7 days).
    pub max_ban_secs: Option<u64>,
}

/// `[journal]`: where sipnab records the actions it takes on other systems,
/// so a restart knows what it did. Required whenever an action is enabled.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct JournalConfig {
    /// The journal directory (default `/var/lib/sipnab/journal`).
    pub dir: Option<PathBuf>,
}

/// Where the toll-fraud prevention system (TFPS) is, when one runs here.
///
/// TFPS is optional peer software: it condemns sources and enforces that
/// decision in the firewall. sipnab reads its state, and asks it to ban or
/// unban only when `[actions]` or `--allow-action` enables that. This section
/// only says where its `tfps_ctl` program and database are, for the `tfps_*`
/// MCP tools and the `/v1/tfps/` REST routes. Absent, sipnab looks for
/// `tfps_ctl` on `PATH` when a TFPS tool is called and does nothing about
/// TFPS at any other time.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct TfpsConfig {
    /// Path to `tfps_ctl`. `--tfps-ctl` overrides it.
    pub ctl: Option<PathBuf>,
    /// TFPS's database, passed to every `tfps_ctl` call as `--db=<path>`.
    pub db: Option<PathBuf>,
}

/// SIP protocol handling configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct SipConfig {
    /// Header names used for B2BUA leg correlation (`sip.xcid`).
    /// Empty when unset: sipnab picks no `X-` name for you (RFC 6648), and the
    /// header strategy is off until you name your estate's headers, e.g.
    /// `["X-Call-ID", "X-CID"]`.
    pub xcid_headers: Option<Vec<String>>,
    /// How far apart, in milliseconds, two legs of one call may be created and
    /// still correlate on timing alone (default: 2000).
    ///
    /// The B2BUA timing heuristic's whole content, and the only strategy left
    /// once a B2BUA has rewritten every identifier. `--leg-correlation-window`
    /// overrides this.
    pub leg_correlation_window_ms: Option<u64>,
    /// Seconds a dialog may go untouched and still count toward the
    /// active-dialog and active-call gauges (default: 3600).
    ///
    /// The shipped hour is twice RFC 4028's default `Session-Expires`, which
    /// grounds it for a trunk carrying session timers. It does not describe a
    /// contact center, where a caller parked on hold past an hour is a channel
    /// in use that the gauge stops counting. Widening it also widens the
    /// opposite error — a call whose BYE was lost is counted for longer — so
    /// this is the trade an operator makes for their own traffic.
    /// `--active-idle-window` overrides this.
    pub active_idle_window_secs: Option<u64>,
    /// File holding the OpenSIPS `th_callid_passwd`, so the two legs of a call
    /// through `topology_hiding("C")` can be joined by decoding the hidden
    /// Call-ID. World-readable files are refused. Needs a `tls` build. The
    /// secret itself is never a config value.
    pub th_callid_secret_file: Option<std::path::PathBuf>,
    /// The only value accepted is `"opensips-default"`: decode with OpenSIPS's
    /// published default secret, which hides nothing. Any other value is
    /// refused (a secret belongs in `th_callid_secret_file`) and is never
    /// printed back.
    pub th_callid_secret: Option<ThCallidSecretName>,
    /// OpenSIPS `th_callid_prefix` (default `DLGCH_`).
    pub th_callid_prefix: Option<String>,
    /// Most OpenSIPS `E_SIPNAB_TH_MAP` mappings held at once (default
    /// [`crate::sip::th_mapping::DEFAULT_MAX_MAPPINGS`]). Past it, a new
    /// mapping is refused and counted.
    pub th_mapping_max: Option<usize>,
    /// Seconds a mapping is kept after the store last held either of its
    /// legs (default [`crate::sip::th_mapping::DEFAULT_TTL_SECS`]).
    pub th_mapping_ttl_secs: Option<u64>,
}

/// The value of `[sip] th_callid_secret`. Only `"opensips-default"` is valid;
/// anything else may be a real secret typed in the wrong place, so `Debug` and
/// `Serialize` never show it.
#[derive(Clone, Default, PartialEq, Deserialize)]
#[serde(transparent)]
pub struct ThCallidSecretName(String);

impl ThCallidSecretName {
    /// The one accepted value.
    pub const OPENSIPS_DEFAULT: &'static str = "opensips-default";

    /// Whether this is the opt-in for OpenSIPS's published default secret.
    #[must_use]
    pub fn is_opensips_default(&self) -> bool {
        self.0 == Self::OPENSIPS_DEFAULT
    }

    /// What may be shown: the opt-in itself, or a placeholder.
    fn shown(&self) -> &str {
        if self.is_opensips_default() {
            Self::OPENSIPS_DEFAULT
        } else {
            "<refused value, not shown>"
        }
    }
}

impl std::fmt::Debug for ThCallidSecretName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.shown())
    }
}

impl Serialize for ThCallidSecretName {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.shown())
    }
}

impl SipConfig {
    /// Reject SIP values a run cannot honor.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key, when
    /// `leg_correlation_window_ms` or `active_idle_window_secs` is `0`.
    pub fn validate(&self) -> Result<(), crate::Error> {
        // Zero is refused rather than read as "off": a zero window still
        // correlates every pair of legs created in the same millisecond, so it
        // silences the heuristic almost but not quite, which is the worst of
        // both answers. To ignore the guess, read the strategy it is reported
        // under.
        if let Some(0) = self.leg_correlation_window_ms {
            return Err(crate::Error::ConfigInvalid(
                "[sip] leg_correlation_window_ms must be > 0 (0 still correlates \
                 legs created in the same millisecond; to ignore the guess, read \
                 the strategy each correlation is reported under)"
                    .into(),
            ));
        }
        // Zero would report every gauge as 0 the instant a dialog's own
        // message stopped being the newest, which is not "no window" but a
        // permanently empty active-call figure — and an empty gauge reads as a
        // quiet trunk, not as a setting.
        if let Some(0) = self.active_idle_window_secs {
            return Err(crate::Error::ConfigInvalid(
                "[sip] active_idle_window_secs must be > 0 (0 leaves the \
                 active-dialog and active-call gauges permanently at zero, \
                 which reads as a quiet trunk rather than as a setting)"
                    .into(),
            ));
        }
        if self.th_mapping_max == Some(0) {
            return Err(crate::Error::ConfigInvalid(
                "[sip] th_mapping_max must be > 0 (0 would refuse every E_SIPNAB_TH_MAP \
                 mapping; to receive none, leave the sender out of --hep-allow)"
                    .into(),
            ));
        }
        if self.th_mapping_ttl_secs == Some(0) {
            return Err(crate::Error::ConfigInvalid(
                "[sip] th_mapping_ttl_secs must be > 0 (0 would expire a mapping before \
                 the SIP it names could arrive)"
                    .into(),
            ));
        }
        self.validate_th_callid()
    }

    /// The `th_callid_*` rules: file or opt-in, not both; the opt-in is the
    /// only literal; a prefix is never empty; and a build without `tls` refuses
    /// them rather than ignoring a secret the operator configured.
    fn validate_th_callid(&self) -> Result<(), crate::Error> {
        let any = self.th_callid_secret_file.is_some()
            || self.th_callid_secret.is_some()
            || self.th_callid_prefix.is_some();
        if !any {
            return Ok(());
        }
        if cfg!(not(feature = "tls")) {
            return Err(crate::Error::ConfigInvalid(
                "[sip] th_callid_* needs a sipnab built with the tls feature".into(),
            ));
        }
        if self.th_callid_secret_file.is_some() && self.th_callid_secret.is_some() {
            return Err(crate::Error::ConfigInvalid(
                "[sip] th_callid_secret_file and th_callid_secret: set one, not both".into(),
            ));
        }
        if let Some(name) = &self.th_callid_secret
            && !name.is_opensips_default()
        {
            return Err(crate::Error::ConfigInvalid(
                "[sip] th_callid_secret accepts only \"opensips-default\"; put a real \
                 secret in a file named by th_callid_secret_file (the value given is \
                 not shown)"
                    .into(),
            ));
        }
        if self.th_callid_prefix.is_some()
            && self.th_callid_secret_file.is_none()
            && self.th_callid_secret.is_none()
        {
            return Err(crate::Error::ConfigInvalid(
                "[sip] th_callid_prefix needs th_callid_secret_file or th_callid_secret".into(),
            ));
        }
        if self
            .th_callid_secret_file
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err(crate::Error::ConfigInvalid(
                "[sip] th_callid_secret_file must not be empty".into(),
            ));
        }
        if self.th_callid_prefix.as_deref() == Some("") {
            return Err(crate::Error::ConfigInvalid(
                "[sip] th_callid_prefix must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Packet capture configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct CaptureConfig {
    /// Default network interface.
    pub device: Option<String>,
    /// Name this box reports as, in `capture_identity.node` on every MCP and
    /// REST answer about the loaded capture.
    ///
    /// Defaults to the system hostname. `--node-name` overrides this, so a
    /// deployed config can name the box while a one-off command relabels it.
    /// Clipped to 64 characters.
    pub node_name: Option<String>,
    /// SIP port range.
    pub portrange: Option<String>,
    /// Ports carrying SIP-over-WebSocket (RFC 7118), as one inclusive
    /// `"START-END"` range in the same grammar as [`Self::portrange`].
    ///
    /// Unset means the shipped set — 80, 443, 8080 and 8443 — which is the
    /// browser's view of the web and not the deployment's. Kamailio, OpenSIPS
    /// and Janus all ship WSS on other ports, and behind a reverse proxy the
    /// port sipnab sees is whichever one the proxy forwards to. On such a
    /// deployment the whole WebRTC signaling leg is invisible, so sipnab now
    /// tallies the SIP-over-WebSocket it declined to unwrap and reports the
    /// ports it was on. `--ws-portrange` overrides this.
    pub ws_ports: Option<String>,
    /// Snapshot length.
    pub snaplen: Option<u32>,
    /// Kernel buffer size (MiB).
    pub buffer: Option<u32>,
    /// Memory budget (MiB) for the in-flight packet queue between capture and
    /// processing (default 64). Grows under load up to this budget, shrinks when
    /// idle. `--buffer-budget` overrides this.
    pub buffer_budget_mb: Option<u32>,
    /// Disable RTP capture by default.
    pub no_rtp: Option<bool>,
    /// `true` acknowledges the notice that capturing or recording calls is
    /// regulated (`app::recording_law`), so no run prints it. It does not
    /// make a capture or a recording lawful. The environment variable
    /// `SIPNAB_RECORDING_LAW_ACKNOWLEDGED` does the same for one run.
    pub recording_law_acknowledged: Option<bool>,
    /// Put the interface into promiscuous mode (default true). `--no-promisc`
    /// overrides this to false.
    pub promisc: Option<bool>,
    /// Unwrap HEP-encapsulated SIP found in the capture (default false), as
    /// `-E` / `--hep-parse` does. The flag has no negative form, so either
    /// source turns it on; `--no-config` is the way to run without it.
    pub hep_parse: Option<bool>,
    /// Capture (BPF) filter, as the trailing positional filter on the command
    /// line takes. Not the display DSL — that is `[filter] expression`. A
    /// positional filter or `--bpf-file` replaces it, and while it is set no
    /// filter is generated from `portrange`.
    pub bpf_filter: Option<String>,
    /// SIP methods dropped at ingest, decided once per dialog on its
    /// starting request: a dialog started by one of them opens no dialog,
    /// takes no number, and all its messages count only as "dropped by
    /// method"; a dialog started by another method keeps every message.
    /// Case-insensitive. `--drop-method` adds to it.
    pub drop_methods: Option<Vec<String>>,
    /// When set, only dialogs STARTED by these methods are kept at ingest
    /// (with every message of theirs, whatever its method); the rest is
    /// dropped as `drop_methods` drops. Kept = in `only_methods` AND not in
    /// `drop_methods`. `--only-method` adds to it.
    pub only_methods: Option<Vec<String>>,
}

impl CaptureConfig {
    /// Refuse a `snaplen` or `buffer` of 0, as `--snaplen` and `--buffer`
    /// do: a zero snapshot keeps no byte of any packet, and a zero buffer
    /// asks the kernel for no ring. Refuse an empty `node_name`, as
    /// `--node-name` does: an empty name names nothing, and it used to be
    /// passed over for the hostname with nothing said.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        refuse_zero("[capture] snaplen", self.snaplen)?;
        refuse_zero("[capture] buffer", self.buffer)?;
        if self.node_name.as_deref().is_some_and(str::is_empty) {
            return Err(crate::Error::ConfigInvalid(
                "[capture] node_name is empty; give a name, or remove the key for the hostname"
                    .to_string(),
            ));
        }
        for (key, list) in [
            ("drop_methods", &self.drop_methods),
            ("only_methods", &self.only_methods),
        ] {
            if let Some(bad) = list
                .iter()
                .flatten()
                .find(|m| !crate::sip::method::is_known_method(m))
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[capture] {key} names an unknown SIP method {bad:?}; use one of {}",
                    crate::sip::method::accepted_method_names()
                )));
            }
        }
        Ok(())
    }
}

/// Refuse a count of 0: the rule every count key shares with its flag,
/// which clap's `range(1..)` applies on the command line.
///
/// # Arguments
///
/// * `key` — the key as the operator writes it, `[section] key`.
/// * `value` — the key's value, `None` when unset.
///
/// # Errors
/// `crate::Error::ConfigInvalid` saying `<key> must be > 0`.
fn refuse_zero<T: Copy + PartialEq + From<u8>>(
    key: &str,
    value: Option<T>,
) -> Result<(), crate::Error> {
    if value == Some(T::from(0)) {
        return Err(crate::Error::ConfigInvalid(format!("{key} must be > 0")));
    }
    Ok(())
}

/// Refuse a `[limits]` key set outside `1..=max`, naming the key, the range,
/// why the ends are where they are, and the value given.
///
/// The one rule for the `find_in_captures` settings, whose flags clap bounds
/// from the same maxima.
fn refuse_outside_one_to(
    key: &str,
    value: Option<u64>,
    max: u64,
    why: &str,
) -> Result<(), crate::Error> {
    match value {
        Some(v) if v == 0 || v > max => Err(crate::Error::ConfigInvalid(format!(
            "[limits] {key} must be 1-{max} ({why}), got {v}"
        ))),
        _ => Ok(()),
    }
}

/// Display configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct DisplayConfig {
    /// Color mode ("auto", "always", "never").
    pub color: Option<String>,
    /// Maximum payload bytes to display.
    pub payload_limit: Option<usize>,
    /// Show delta time by default.
    pub delta_time: Option<bool>,
    /// Visible columns in the call list (list of column names).
    ///
    /// Valid names: `"#"`, `"Method"`, `"From"`, `"To"`, `"Source"`,
    /// `"Destination"`, `"State"`, `"Msgs"`, `"Date"`, `"PDD"`, `"Duration"`.
    /// When set, only the listed columns are shown; unlisted columns are hidden.
    /// When unset, all columns are visible (the default).
    pub visible_columns: Option<Vec<String>>,
    /// Default From/To column display mode. One of `"default"`, `"host-port"`,
    /// `"user"`, `"user-host-port"`. Cycled at runtime with the `u` key.
    pub from_to: Option<String>,
    /// Whether the TUI captures the mouse when it starts. `false` opens it
    /// with capture off, so the terminal's own text selection works; F12
    /// toggles it at runtime. Unset or `true` captures it, for wheel scrolling.
    pub mouse_capture: Option<bool>,
    /// How status line 3 shows the filter the F7 dialog built: `"summary"`
    /// (one short token per selection) or `"full"` (the expression). The
    /// `filter_detail` key toggles it at runtime. Unset means `"summary"`.
    pub view_filter_detail: Option<String>,
    /// Fold retransmissions and auth retries into one ladder arrow (`e`
    /// expands one). Unset means on.
    pub fold: Option<bool>,
    /// The call list follows new dialogs (`A` toggles it). Unset means on.
    pub autoscroll: Option<bool>,
    /// How SDP shows under its arrow: `"none"`, `"summary"` or `"full"`.
    /// Unset means `"none"`.
    pub sdp_display: Option<String>,
    /// What colors the ladder arrows: `"method"`, `"call_id"` or `"cseq"`
    /// (the `c` key cycles them). Unset means `"method"`.
    pub color_mode: Option<String>,
    /// A call opens as the extended (multi-leg) flow (F4 toggles it). Unset
    /// means off.
    pub extended_flow: Option<bool>,
    /// sngrep mode: the TUI takes sngrep's keys and colors on the screens
    /// sngrep has. `--sngrep-mode` also turns it on. Unset means off.
    pub sngrep_mode: Option<bool>,
    /// Which columns the TUI's CSV save writes: `"fixed"` (the default:
    /// `call_id,method,state,from,to,src_ip,dst_ip,messages,pdd_ms,setup_ms,created_at`)
    /// or `"call-list"` (`call_id`, then the call list's visible columns in
    /// display order). Matched without regard to case.
    pub csv_columns: Option<String>,
}

impl DisplayConfig {
    /// Reject a `color` that `--color` would refuse.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key, when `color` is not one
    /// of [`COLOR_MODES`]. Any other spelling used to run in `auto` with
    /// nothing said.
    pub fn validate(&self) -> Result<(), crate::Error> {
        if let Some(c) = &self.color
            && !COLOR_MODES.contains(&c.as_str())
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[display] color must be one of {}, got {c:?}",
                COLOR_MODES.join(", ")
            )));
        }
        self.validate_tui_keys()
    }

    /// The `[display]` keys only the TUI reads: `from_to`,
    /// `view_filter_detail`, `sdp_display`, `color_mode`, `csv_columns` and
    /// `visible_columns`. An unknown value used to be dropped when the TUI
    /// started, with only a log warning the TUI screen covers; an unknown
    /// column label hid that column, and `["x"]` hid all of them.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key and the value.
    fn validate_tui_keys(&self) -> Result<(), crate::Error> {
        #[cfg(feature = "tui")]
        {
            if let Some(m) = &self.from_to
                && crate::tui::FromToMode::parse(m).is_none()
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[display] from_to must be one of default, host-port, user, \
                     user-host-port, got {m:?}"
                )));
            }
            if let Some(m) = &self.view_filter_detail
                && crate::tui::ViewFilterDetail::parse(m).is_none()
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[display] view_filter_detail must be one of summary, full, got {m:?}"
                )));
            }
            if let Some(m) = &self.sdp_display
                && crate::tui::SdpDisplayMode::parse_in(m, true).is_none()
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[display] sdp_display must be one of none, summary, full \
                     (or sngrep, in sngrep mode), got {m:?}"
                )));
            }
            if let Some(m) = &self.color_mode
                && crate::tui::ColorMode::parse(m).is_none()
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[display] color_mode must be one of method, call_id, cseq, got {m:?}"
                )));
            }
            if let Some(m) = &self.csv_columns
                && crate::tui::CsvColumns::parse(m).is_none()
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[display] csv_columns must be one of fixed, call-list, got {m:?}"
                )));
            }
            let labels = crate::tui::call_list::COLUMN_LABELS;
            for col in self.visible_columns.iter().flatten() {
                if !labels.iter().any(|l| l.eq_ignore_ascii_case(col)) {
                    return Err(crate::Error::ConfigInvalid(format!(
                        "[display] visible_columns names {col:?}, which is not a \
                         column; the columns are {}",
                        labels.join(", ")
                    )));
                }
            }
        }
        Ok(())
    }
}

/// vCon export: the `[[vcon.rule]]` array.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct VconConfig {
    /// The export rules, in the order they are written.
    pub rule: Vec<VconRuleConfig>,
    /// The enrichment services, in the order they run.
    pub enrich: Vec<VconEnrichConfig>,
    /// The `encrypt_to` of every `[[vcon.rule]]` that sets none: one
    /// certificate, or a list of them.
    pub encrypt_to: Option<PathList>,
    /// The `sign_key` of every encrypting `[[vcon.rule]]` that sets none.
    pub sign_key: Option<std::path::PathBuf>,
    /// The `sign_cert` of every encrypting `[[vcon.rule]]` that sets none.
    pub sign_cert: Option<std::path::PathBuf>,
    /// The `compress` of every encrypting `[[vcon.rule]]` that sets none.
    pub compress: Option<String>,
    /// A fully qualified host name. When set, every container uuid this
    /// process mints follows the layout of draft-ietf-vcon-vcon-core-05
    /// section 4.1.2, with the high 62 bits of SHA-1 over this name in
    /// `rand_b`. Unset keeps the node-keyed uuid. See
    /// [`normalize_uuid_domain`] for what is accepted.
    pub uuid_domain: Option<String>,
    /// The vCon syntax every container this process writes follows: one of
    /// [`VCON_SYNTAXES`]. Unset is `0.5.0`, the syntax of
    /// draft-ietf-vcon-vcon-core-05. `0.4.0` is deprecated: it writes what
    /// sipnab 0.5.295 wrote, for a store that refuses `0.5.0`.
    pub syntax: Option<String>,
}

/// The values of `[vcon] syntax`, the default first.
pub const VCON_SYNTAXES: [&str; 2] = ["0.5.0", "0.4.0"];

/// The deprecated value of `[vcon] syntax`.
pub const VCON_SYNTAX_DEPRECATED: &str = VCON_SYNTAXES[1];

/// The longest `[vcon] uuid_domain`, in characters, without a trailing dot
/// ([RFC 1035 section 2.3.4](https://www.rfc-editor.org/rfc/rfc1035.html#section-2.3.4)
/// allows 255 octets on the wire, which is 253 characters of text).
pub const MAX_UUID_DOMAIN_NAME: usize = 253;

/// The longest label of a `[vcon] uuid_domain`, in characters
/// ([RFC 1035 section 2.3.4](https://www.rfc-editor.org/rfc/rfc1035.html#section-2.3.4)).
pub const MAX_UUID_DOMAIN_LABEL: usize = 63;

/// The one spelling of a `[vcon] uuid_domain`, or why it is refused.
///
/// Accepted: a fully qualified host name, written in ASCII (an
/// internationalized name in its `xn--` form), of two or more labels. Each
/// label is 1 to [`MAX_UUID_DOMAIN_LABEL`] letters, digits and hyphens, and
/// does not start or end with a hyphen
/// ([RFC 1123 section 2.1](https://www.rfc-editor.org/rfc/rfc1123.html#section-2.1)).
/// The whole name is at most [`MAX_UUID_DOMAIN_NAME`] characters. The last
/// label is not all digits, which refuses an IPv4 address.
///
/// DNS names compare without regard to case, and a trailing dot names the
/// same host, so the name is kept in lower case without it: `PBX.Example.COM.`
/// and `pbx.example.com` seed one set of uuids.
///
/// # Errors
///
/// The reason, phrased to follow the key and the value.
pub fn normalize_uuid_domain(value: &str) -> Result<String, &'static str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.is_empty() {
        return Err("is empty");
    }
    if name.len() > MAX_UUID_DOMAIN_NAME {
        return Err("is longer than 253 characters");
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Err("is a single label; a fully qualified host name has two or more");
    }
    for label in &labels {
        if label.is_empty() {
            return Err("has an empty label");
        }
        if label.len() > MAX_UUID_DOMAIN_LABEL {
            return Err("has a label longer than 63 characters");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("has a character other than an ASCII letter, a digit, a hyphen or a dot");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("has a label that starts or ends with a hyphen");
        }
    }
    if labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("is an address, not a host name");
    }
    Ok(name.to_ascii_lowercase())
}

/// A path, or a list of them: what `encrypt_to` takes in `[vcon]` and
/// `[[vcon.rule]]`. TOML writes one as a string and several as an array.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum PathList {
    /// One path.
    One(std::path::PathBuf),
    /// Several, in the order written.
    Many(Vec<std::path::PathBuf>),
}

impl PathList {
    /// The paths, in the order written.
    #[must_use]
    pub fn paths(&self) -> &[std::path::PathBuf] {
        match self {
            Self::One(path) => std::slice::from_ref(path),
            Self::Many(paths) => paths,
        }
    }
}

/// The values of `compress` in `[vcon]` and `[[vcon.rule]]`: `none` signs
/// the vCon as it is, `gzip` signs its gzip.
pub const VCON_COMPRESSIONS: [&str; 2] = ["none", "gzip"];

impl VconConfig {
    /// Refuse a section-level `compress` other than [`VCON_COMPRESSIONS`],
    /// and a `uuid_domain` [`normalize_uuid_domain`] refuses.
    /// The section's paths are checked by [`Config::validate_paths`], and
    /// the keys and certificates when a rule that encrypts loads them.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        if self
            .encrypt_to
            .as_ref()
            .is_some_and(|list| list.paths().is_empty())
        {
            return Err(crate::Error::ConfigInvalid(
                "[vcon] encrypt_to is an empty list: name at least one recipient certificate, \
                 or remove the key"
                    .into(),
            ));
        }
        if let Some(value) = &self.uuid_domain {
            normalize_uuid_domain(value).map_err(|why| {
                crate::Error::ConfigInvalid(format!("[vcon] uuid_domain: {value:?} {why}"))
            })?;
        }
        if let Some(value) = &self.syntax
            && !VCON_SYNTAXES.contains(&value.as_str())
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[vcon] syntax: {value:?} is not one of \"{}\" (draft-ietf-vcon-vcon-core-05, \
                 the default) and \"{}\" (draft-ietf-vcon-vcon-core-04, deprecated)",
                VCON_SYNTAXES[0], VCON_SYNTAXES[1]
            )));
        }
        match &self.compress {
            Some(value) if !VCON_COMPRESSIONS.contains(&value.as_str()) => {
                Err(crate::Error::ConfigInvalid(format!(
                    "[vcon] compress: {value:?} is not one of {}",
                    VCON_COMPRESSIONS.join(", ")
                )))
            }
            _ => Ok(()),
        }
    }
}

/// One `[[vcon.enrich]]`: a service a call's audio and container are sent to
/// before the container is written, whose Analysis Objects are appended.
/// Validated when the run is planned; unknown keys are refused.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VconEnrichConfig {
    /// The service's name, recorded in each container it enriched.
    pub name: String,
    /// The `[[vcon.rule]]` names whose calls it enriches.
    #[serde(default)]
    pub rules: Vec<String>,
    /// The `https://` URL the request is POSTed to.
    #[serde(default)]
    pub url: Option<String>,
    /// Take `http://` in `url`, to this machine only. Default `false`.
    /// `--allow-http` turns it on.
    #[serde(default)]
    pub allow_http: Option<bool>,
    /// The only CA file (PEM) trusted for an `https://` service. Default: the
    /// host's CA bundle.
    #[serde(default)]
    pub ca: Option<std::path::PathBuf>,
    /// A program run per call, reading the request on stdin and answering on
    /// stdout. Exactly one of `url` and `command`.
    #[serde(default)]
    pub command: Option<std::path::PathBuf>,
    /// A file holding the `Authorization` header value, or `Name: value`.
    #[serde(default)]
    pub auth_file: Option<std::path::PathBuf>,
    /// How long to wait for the answer. Default 120.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// What is sent: `audio`, `signaling`, or both (the default).
    #[serde(default)]
    pub send: Option<Vec<String>>,
    /// Carry a `lawful_basis` attachment the service answers with
    /// (draft-howe-vcon-lawful-basis-02), checked for shape and marked as
    /// the service's. Default `false`: an answer with attachments is refused.
    #[serde(default)]
    pub lawful_basis: Option<bool>,
}

/// One `[[vcon.rule]]`: a filter, the directory its containers go to, and
/// what each container carries. Validated when the run is planned.
///
/// Unknown keys are refused rather than ignored: a misspelled `dir` would
/// otherwise leave a rule that matches calls and writes them nowhere.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VconRuleConfig {
    /// The rule's name, used in the run's report and spool status.
    pub name: String,
    /// The filter expression a call must match; `@name` references resolve.
    pub when: String,
    /// The directory the rule writes its containers to.
    #[serde(default)]
    pub dir: Option<std::path::PathBuf>,
    /// `inline` or `omit` (the default).
    #[serde(default)]
    pub audio: Option<String>,
    /// The largest audio this rule inlines, in MiB; above it the container
    /// says the audio was refused. Unset: `--vcon-max-inline-media`.
    #[serde(default)]
    pub max_inline_media_mib: Option<usize>,
    /// For `audio = "url"`: the HTTPS base URL the operator's storage serves
    /// the rule's WAV files from. sipnab writes each WAV beside its container
    /// and names `<base>/<file>` in it; it serves nothing.
    #[serde(default)]
    pub audio_url_base: Option<String>,
    /// The format of the audio an `inline` or `url` rule carries: `wav` (the
    /// default) or `opus` (Ogg Opus, `audio/ogg`). `opus` needs a build with
    /// the `opus` feature.
    #[serde(default)]
    pub audio_format: Option<String>,
    /// `leg` (unset): one container per dialog, each naming the call's other
    /// legs. `call`: one container holding every leg of the call.
    #[serde(default)]
    pub grouping: Option<String>,
    /// Serve each matching call's audio, while it is in progress, on the REST
    /// API's `/v1/calls/{call_id}/audio` WebSocket. Default `false`.
    #[serde(default)]
    pub live_audio: Option<bool>,
    /// A UDP `host:port` that each matching call's decoded audio is sent to
    /// as it is captured: RTP with an L16 payload, 16 kHz mono, one stream
    /// per leg, and a JSON start and stop message per call. A loopback
    /// address unless `live_rtp_allow_remote` is set.
    #[serde(default)]
    pub live_rtp: Option<String>,
    /// Let `live_rtp` name an address other than loopback. Plain RTP is not
    /// encrypted or authenticated, so the audio crosses the network readable
    /// by anyone on the path. Default `false`.
    #[serde(default)]
    pub live_rtp_allow_remote: Option<bool>,
    /// On a live capture, write each matching call's container as it starts
    /// and rewrite it in place, with `updated_at`, as the call changes.
    /// Default `false`: one write, once the call has ended or gone idle.
    #[serde(default)]
    pub live: Option<bool>,
    /// The PEM certificate, or a list of them, holding the RSA or EC P-256
    /// key each recipient of this rule's containers opens them with. Set,
    /// the rule writes only the encrypted form of
    /// draft-ietf-vcon-vcon-core-05 section 6.3: signed with `sign_key` and
    /// `sign_cert`, then encrypted once, to every recipient.
    #[serde(default)]
    pub encrypt_to: Option<PathList>,
    /// The PEM RSA private key an encrypting rule signs with. Readable by its
    /// owner only.
    #[serde(default)]
    pub sign_key: Option<std::path::PathBuf>,
    /// The PEM certificate chain of `sign_key`, leaf first, carried in the
    /// signature's `x5c`.
    #[serde(default)]
    pub sign_cert: Option<std::path::PathBuf>,
    /// For an encrypting rule: `none` (the default) signs the vCon as it is;
    /// `gzip` signs its gzip instead, as draft-ietf-vcon-vcon-core-05 section
    /// 6.2 allows, and the encrypted form names `cty: "application/vcon+gzip"`.
    #[serde(default)]
    pub compress: Option<String>,
    /// What an encrypting rule writes when a call it already wrote changes:
    /// `new-uuid` (unset), `same-uuid` or `final-only`. No effect without
    /// `encrypt_to`.
    #[serde(default)]
    pub sealed_updates: Option<String>,
    /// Attach the initial INVITE and its final response in wire format
    /// (`sip-invite`, `sip-response`) and their SDP (`sip-sdp`), as
    /// draft-howe-vcon-sip-signaling-00 section 8.1 describes for a minimal
    /// producer. Default `false`. Refused under `--redact`.
    #[serde(default)]
    pub sip_messages: Option<bool>,
    /// Write each DTMF key press as `keydown` and `keyup` Event Objects in
    /// the container's `events`, with the digit, from INFO
    /// `application/dtmf-relay` and RFC 4733 telephone events. Turns
    /// telephone-event decoding on for the run. Default `false`: a digit can
    /// be a PIN. Removed under `--redact`.
    #[serde(default)]
    pub dtmf_events: Option<bool>,
    /// The SIP header whose value becomes the signaling Dialog Object's
    /// `campaign` (draft-ietf-vcon-cc-extension-02 section 3.2.1).
    #[serde(default)]
    pub campaign_header: Option<String>,
    /// The SIP header whose value becomes `skill` (section 3.2.4), such as
    /// `X-Queue`.
    #[serde(default)]
    pub skill_header: Option<String>,
    /// The SIP header whose value becomes `interaction_id` (section 3.2.3).
    #[serde(default)]
    pub interaction_id_header: Option<String>,
    /// `true`: write the signed form of draft-ietf-vcon-vcon-core-05 section
    /// 6.2 alone, signed with `sign_key` and `sign_cert`, with no
    /// encryption. Refused beside the rule's own `encrypt_to`. Default
    /// `false`: a rule signs only as the inner layer of the encrypted form.
    #[serde(default)]
    pub sign_only: Option<bool>,
    /// An `https://` URL serving the PEM chain of `sign_cert`: written as
    /// each signature's `x5u` (draft-ietf-vcon-vcon-core-05 section 6.2.2),
    /// beside its `x5c`.
    #[serde(default)]
    pub sign_cert_url: Option<String>,
}

/// The PBX sipnab runs beside.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct PbxConfig {
    /// The PBX's own addresses, each an IP address or a CIDR range. The
    /// filter field `side` places a call relative to them.
    pub addresses: Vec<String>,
}

/// Filter presets.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct FilterConfig {
    /// Default From header filter.
    pub from: Option<String>,
    /// Default To header filter.
    pub to: Option<String>,
    /// Default filter DSL expression.
    pub expression: Option<String>,
}

/// Why a `[filter] from` / `to` pattern cannot be used: the matcher's own
/// rule ([`crate::sip::matcher::header_pattern_problem`]).
#[cfg(feature = "native")]
fn header_pattern_problem(pattern: &str) -> Option<String> {
    crate::sip::matcher::header_pattern_problem(pattern)
}

/// A build without the matcher reads no `[filter] from` or `to`, so there is
/// no rule to apply.
#[cfg(not(feature = "native"))]
fn header_pattern_problem(_pattern: &str) -> Option<String> {
    None
}

impl FilterConfig {
    /// Refuse a `from` or `to` pattern that `--from` or `--to` would refuse:
    /// one that does not compile.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        for (key, value) in [("from", &self.from), ("to", &self.to)] {
            if let Some(pattern) = value
                && let Some(problem) = header_pattern_problem(pattern)
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[filter] {key}: {problem}"
                )));
            }
        }
        Ok(())
    }
}

/// Crash-handling configuration: what happens when sipnab panics.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct CrashConfig {
    /// Write a crash-report file on panic (default: true).
    pub reports: Option<bool>,
    /// Include a full backtrace in the crash report (default: true).
    pub backtrace: Option<bool>,
    /// Directory crash reports are written to (default: the first entry of
    /// `$STATE_DIRECTORY`, else `~/.local/state/sipnab`; see
    /// [`default_report_dir`]).
    pub report_dir: Option<PathBuf>,
    /// After the report is written: `true` aborts the process so the OS
    /// can produce a core dump (subject to `ulimit -c` / `core_pattern`);
    /// `false` exits cleanly with status 101, suppressing the core
    /// (default: false).
    pub core: Option<bool>,
}

impl CrashConfig {
    /// Effective value of [`Self::reports`].
    pub fn reports_enabled(&self) -> bool {
        self.reports.unwrap_or(true)
    }

    /// Effective value of [`Self::backtrace`].
    pub fn backtrace_enabled(&self) -> bool {
        self.backtrace.unwrap_or(true)
    }

    /// Effective value of [`Self::core`].
    pub fn core_enabled(&self) -> bool {
        self.core.unwrap_or(false)
    }

    /// Effective report directory: the configured one, else
    /// [`default_report_dir`] of `$STATE_DIRECTORY`, `$HOME` and the system
    /// temporary directory. Does not touch the filesystem.
    pub fn effective_report_dir(&self) -> PathBuf {
        if let Some(ref dir) = self.report_dir {
            return dir.clone();
        }
        let fallback = std::env::temp_dir().join("sipnab");
        default_report_dir(
            std::env::var_os("STATE_DIRECTORY").as_deref(),
            home_dir().as_deref(),
            &fallback,
        )
    }
}

/// The crash report directory when `[crash] report_dir` is unset, given
/// `$STATE_DIRECTORY`, `$HOME` and the directory to use when neither helps.
///
/// In order:
/// 1. the first entry of `state_directory`, when it is an absolute path.
///    systemd exports `$STATE_DIRECTORY` for a unit with `StateDirectory=`,
///    with several entries separated by `:`. The packaged unit runs as the
///    `sipnab` user, whose home is `/nonexistent`, under
///    `ProtectSystem=strict`, so the state directory (`/var/lib/sipnab`) is
///    the only place it can write a report;
/// 2. `<home>/.local/state/sipnab`, the XDG state directory, for an
///    interactive run;
/// 3. `fallback`, which the caller sets to `sipnab` under the system
///    temporary directory.
///
/// An empty or relative first entry is ignored: systemd never exports one,
/// and a relative path would depend on the working directory.
pub fn default_report_dir(
    state_directory: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
    fallback: &Path,
) -> PathBuf {
    let granted = state_directory
        .and_then(|dirs| std::env::split_paths(dirs).next())
        .filter(|dir| dir.is_absolute());
    if let Some(dir) = granted {
        return dir;
    }
    match home {
        Some(home) => home.join(".local").join("state").join("sipnab"),
        None => fallback.to_path_buf(),
    }
}

/// Security detection configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct SecurityConfig {
    /// Enable scanner detection by default.
    pub kill_scanner: Option<bool>,
    /// Detect scanners and never answer them.
    pub kill_scanner_detect_only: Option<bool>,
    /// Kill response code.
    pub kill_response: Option<u16>,
    /// Enable fraud detection by default.
    pub fraud_detect: Option<bool>,
    /// Alert channels.
    pub alert: Option<Vec<String>>,
    /// Command to execute on alert.
    pub alert_exec: Option<String>,
    /// Variables of sipnab's environment passed to the hook commands by
    /// name. A hook otherwise gets only PATH, HOME, LANG, the LC_* variables
    /// and TZ, then the event's SIPNAB_* variables. `--exec-pass-env` adds to
    /// it.
    pub exec_pass_env: Option<Vec<String>>,
    /// Challenged failures from one source inside one
    /// `reg_flood_window_secs` window before a registration flood is reported
    /// (default: 50): REGISTERs that carried credentials and drew a 401 or 407
    /// on the same transaction.
    ///
    /// The default is a carrier-registrar figure. It is invisible to the
    /// ten-a-second brute force a small PBX actually sees, so the right value
    /// belongs to the registrar being watched rather than to sipnab.
    pub reg_flood_threshold: Option<u32>,
    /// How much capture time one registration-flood counting window spans, in
    /// seconds (default: 1, at most one hour).
    ///
    /// `reg_flood_threshold` counts failures per window, so this decides how
    /// concentrated a credential-guessing run must be: a slow run of one
    /// refusal every two seconds never puts two inside the shipped one-second
    /// window.
    pub reg_flood_window_secs: Option<u64>,
    /// How long a credentialed REGISTER stays open to the challenge that
    /// answers it, in milliseconds (default: 32000, RFC 3261 Timer F at the
    /// default T1; 1000 to 600000).
    ///
    /// A 401 that arrives later is a stray and never counts as a failure. Set
    /// it to 64 times the T1 the network runs, or to the registrar-side
    /// proxy's final-response timer (`fr_timeout` in OpenSIPS, `fr_timer` in
    /// Kamailio) when that is longer.
    pub reg_flood_transaction_timeout_ms: Option<u64>,
    /// Scanner-kill responses per second sipnab may put on the wire
    /// (default: 10).
    pub kill_rate_limit: Option<u32>,
    /// Business hours as `"START-END"` in whole UTC hours, e.g. `"8-18"`.
    ///
    /// Unset disables off-hours fraud detection entirely, which is what
    /// shipped: the detector existed and no run could reach it.
    pub business_hours: Option<String>,
    /// Seconds below which a completed call counts as "short" for wangiri
    /// detection (default: 3).
    pub fraud_short_call_secs: Option<u64>,
    /// Short calls to one destination prefix before wangiri is reported
    /// (default: 3).
    pub fraud_wangiri_calls: Option<u32>,
    /// Destination countries `--fraud-detect` reports an INVITE to (`--fraud-destination`).
    pub fraud_destination: Option<String>,
    /// Consecutive refused numbers before sequential scanning is reported
    /// (default: 3).
    pub fraud_sequential_calls: Option<u64>,
    /// Multiple of a source's own baseline call rate that counts as a volume
    /// spike (default: 5).
    pub fraud_volume_multiplier: Option<u32>,
    /// Calls a source must place inside the window before a volume spike can
    /// be reported at all (default: 6).
    pub fraud_volume_min_calls: Option<u32>,
    /// How much capture time one volume-spike window spans, in seconds
    /// (default: 60).
    ///
    /// The count and the baseline are both measured over this window, so the
    /// width alone decides how concentrated a burst has to be rather than how
    /// big.
    pub fraud_volume_window_secs: Option<u64>,
    /// How much capture time one wangiri window spans, in seconds
    /// (default: 60).
    ///
    /// Short calls older than this are forgotten, so no setting of
    /// `fraud_wangiri_calls` reaches a lure paced wider than this.
    pub fraud_wangiri_window_secs: Option<u64>,
    /// Probes from one source inside the scanner window, above which the rate
    /// signal reports (default: 10).
    ///
    /// Behind an SBC every source collapses to one address, so ordinary
    /// aggregated traffic clears ten and the whole site reads as one scanner.
    pub scanner_behavioral_probes: Option<u32>,
    /// Distinct target extensions from one source inside the scanner window,
    /// above which the enumeration signal reports (default: 5).
    pub scanner_enumeration_targets: Option<u64>,
    /// Rejected probes inside the scanner window at which a source reads as
    /// probing rather than operating (default: 5).
    pub scanner_rejected_probes: Option<u32>,
    /// Unanswered probes inside the scanner window at which a source reads as
    /// sweeping (default: 5).
    pub scanner_unanswered_probes: Option<u32>,
    /// How much capture time one scanner window spans, in seconds (default: 5).
    ///
    /// The counts above are all "per window", so a sweep paced more slowly than
    /// this never accumulates and no count setting can see it.
    pub scanner_window_secs: Option<u64>,
    /// How much more evidence a source needs once it has registered or placed a
    /// call with us (default: 4).
    pub scanner_established_factor: Option<u32>,
    /// How long a probe may go without a response before it counts as
    /// unanswered, in milliseconds (default: 500, RFC 3261's Timer T1).
    pub scanner_answer_grace_ms: Option<u64>,
    /// Security findings kept in memory for later retrieval (default: 1000).
    ///
    /// `0` keeps none, which is a real setting rather than a mistake: an
    /// operator who does not want detections held in memory can say so.
    pub findings_history: Option<u64>,
    /// Seconds either side of now that a `--hep-auth-mode hmac` token's
    /// timestamp may fall and still be accepted (default: 30).
    ///
    /// On an agent/collector pair with poor NTP every packet is rejected as
    /// out-of-window, and the symptom is a collector that receives NOTHING —
    /// which reads as routing, a firewall, or a dead agent long before it reads
    /// as a clock. Widening it is a security trade, not a convenience: the
    /// window is exactly how long a captured packet stays replayable, and it is
    /// what the receiver's nonce cache must remember. Capped at
    /// [`MAX_HEP_HMAC_WINDOW_SECS`].
    pub hep_hmac_window_secs: Option<u64>,
}

impl SecurityConfig {
    /// Reject security values a run cannot honor.
    ///
    /// `kill_response` is range-checked here because `--kill-response` is
    /// range-checked by clap, and a config key must not be the lenient way in.
    /// The value is emitted onto the wire as a SIP status line, so a `9999`
    /// accepted from the file would put a malformed response on the network
    /// that the same value typed as a flag is refused for.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the offending key, when
    /// `kill_response` is outside 100-699, when a detection threshold is `0`,
    /// when `hep_hmac_window_secs` is `0` or above
    /// [`MAX_HEP_HMAC_WINDOW_SECS`], when `business_hours` is not two whole
    /// hours in `0..=23`, or when `exec_pass_env` holds a name that is not an
    /// environment variable name.
    pub fn validate(&self) -> Result<(), crate::Error> {
        if let Some(problem) = self
            .exec_pass_env
            .iter()
            .flatten()
            .find_map(|name| crate::security::hook_env::name_problem(name))
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[security] exec_pass_env: {problem}"
            )));
        }
        if let Some(raw) = self.fraud_destination.as_deref()
            && let Some(bad) = crate::security::destination::unknown_destination(raw)
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[security] fraud_destination {bad:?} is not a destination sipnab can \
                 match: give ISO 3166-1 alpha-2 codes the dial plan labels (NANP for \
                 +1 numbers), comma-separated"
            )));
        }
        // Bounded at BOTH ends, and the two ends fail differently. At 0 only a
        // token stamped in the same second as the receiver's clock is accepted,
        // which is the outage the key exists to fix rather than a strict
        // setting. Past the ceiling the window is no longer describing skew —
        // see `MAX_HEP_HMAC_WINDOW_SECS`.
        if let Some(v) = self.hep_hmac_window_secs
            && (v == 0 || v > MAX_HEP_HMAC_WINDOW_SECS)
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[security] hep_hmac_window_secs must be 1-{MAX_HEP_HMAC_WINDOW_SECS} \
                 (the window is how long a captured packet stays replayable and \
                 how many nonces the receiver must remember; a sender more than \
                 {MAX_HEP_HMAC_WINDOW_SECS}s adrift has no working time daemon, \
                 which is what to fix), got {v}"
            )));
        }
        if let Some(code) = self.kill_response
            && !(100..=699).contains(&code)
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[security] kill_response must be 100-699, got {code}"
            )));
        }
        // A zero threshold is refused for every detector below rather than
        // read as "default" or "off". Both readings are silent behavior the
        // operator did not ask for, and for a detector the wrong one is a run
        // that believes it is watching.
        if let Some(0) = self.reg_flood_threshold {
            return Err(crate::Error::ConfigInvalid(
                "[security] reg_flood_threshold must be > 0 (0 would report every \
                 REGISTER as a flood; to switch the detector off, drop --reg-flood)"
                    .into(),
            ));
        }
        // The two registration-flood policy keys are bounded at BOTH ends, by
        // the constants the clap flags use. A zero window resets the count on
        // every packet and a zero timeout expires every transaction before its
        // challenge arrives: either way the detector silently reports nothing.
        // Past the ceilings the window is a tally rather than a rate and the
        // timeout is no longer describing any SIP timer.
        {
            use crate::security::reg_flood::{
                MAX_TRANSACTION_TIMEOUT_MS, MAX_WINDOW_SECS, MIN_TRANSACTION_TIMEOUT_MS,
            };
            if let Some(v) = self.reg_flood_window_secs
                && !(1..=MAX_WINDOW_SECS).contains(&v)
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[security] reg_flood_window_secs must be 1-{MAX_WINDOW_SECS} \
                     (seconds of capture time one failure count spans), got {v}"
                )));
            }
            if let Some(v) = self.reg_flood_transaction_timeout_ms
                && !(MIN_TRANSACTION_TIMEOUT_MS..=MAX_TRANSACTION_TIMEOUT_MS).contains(&v)
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[security] reg_flood_transaction_timeout_ms must be \
                     {MIN_TRANSACTION_TIMEOUT_MS}-{MAX_TRANSACTION_TIMEOUT_MS} \
                     (milliseconds; RFC 3261 Timer F is 64*T1, 32000 at the \
                     default T1 of 500 ms), got {v}"
                )));
            }
        }
        // This one bounds packets sipnab TRANSMITS, so it is the most
        // conservative of the set: 0 is refused rather than read as
        // "unlimited". The kill path answers packets whose source address an
        // attacker chose, so an accidental `0` is an unbounded reflector
        // pointed at a victim of their choosing, not merely a noisy run.
        // There is deliberately no "unlimited" value at all — an operator who
        // wants a bigger blast radius has to name the number they want.
        if let Some(0) = self.kill_rate_limit {
            return Err(crate::Error::ConfigInvalid(
                "[security] kill_rate_limit must be > 0 (it bounds responses sipnab \
                 puts on the wire, so there is no unlimited setting; to send none, \
                 drop --kill-scanner and -K)"
                    .into(),
            ));
        }
        if let Some(spec) = self.business_hours.as_deref() {
            parse_business_hours(spec)?;
        }
        // Zero is refused for every scanner key too, and for the same reason it
        // is refused above: each reading of it is silent behavior nobody
        // asked for. A zero count reports the first probe of any kind as a
        // scanner; a zero window resets the counters on every packet, so
        // nothing ever accumulates and the detector reports nothing at all; a
        // zero established factor drops a registered peer's bar to zero; and a
        // zero answer grace restores the defect `scanner_answer_grace_ms`
        // exists to prevent, where "unanswered" means "not answered YET" and a
        // peer that pipelines faster than the round trip looks like a sweep.
        for (key, value) in [
            ("fraud_short_call_secs", self.fraud_short_call_secs),
            ("fraud_sequential_calls", self.fraud_sequential_calls),
            (
                "scanner_enumeration_targets",
                self.scanner_enumeration_targets,
            ),
            ("fraud_volume_window_secs", self.fraud_volume_window_secs),
            ("fraud_wangiri_window_secs", self.fraud_wangiri_window_secs),
            ("scanner_window_secs", self.scanner_window_secs),
            ("scanner_answer_grace_ms", self.scanner_answer_grace_ms),
        ] {
            if let Some(0) = value {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[security] {key} must be > 0"
                )));
            }
        }
        for (key, value) in [
            ("fraud_wangiri_calls", self.fraud_wangiri_calls),
            ("fraud_volume_multiplier", self.fraud_volume_multiplier),
            ("fraud_volume_min_calls", self.fraud_volume_min_calls),
            ("scanner_behavioral_probes", self.scanner_behavioral_probes),
            ("scanner_rejected_probes", self.scanner_rejected_probes),
            ("scanner_unanswered_probes", self.scanner_unanswered_probes),
            (
                "scanner_established_factor",
                self.scanner_established_factor,
            ),
        ] {
            if let Some(0) = value {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[security] {key} must be > 0"
                )));
            }
        }
        Ok(())
    }
}

/// Substitute `${NAME}` from the environment in one config string.
///
/// A path written in a config file often has to name whoever is running
/// rather than whoever wrote the file. The motivating case is `sudo -i`: a
/// saved capture belongs in the invoking user's directory, and only
/// `${SUDO_USER}` can say which one that is at the moment the file is read.
///
/// `lookup` is an argument rather than a direct `std::env::var` call so both
/// halves of every rule below can be driven from a test without touching the
/// process environment — which is shared, and which a parallel test run would
/// otherwise have to serialize around.
///
/// The syntax is deliberately small:
///
/// * **`${NAME}` expands.** `NAME` must be an identifier — an ASCII letter or
///   `_` followed by letters, digits or `_`. Shell's `${A:-default}` and
///   `${A-B}` are refused rather than half-supported.
/// * **An unset variable refuses.** Empty is the dangerous answer here:
///   `/home/${SUDO_USER}/captures` with nothing set becomes `/home//captures`,
///   a real and writable directory that is not the one anybody meant.
/// * **`$$` is a literal `$`**, everywhere and not only before a brace. A rule
///   with an exception is a rule nobody applies correctly from memory.
/// * **A bare `$NAME` is literal.** Braces are the entire syntax, so there is
///   no second form and no question about where a name ends.
/// * **An expansion is not re-expanded.** What the environment supplies is
///   data. Rescanning it would let an operator's environment reach a variable
///   the config never named, and a self-referential pair would not terminate.
///
/// # Errors
/// A message naming the problem, for an unset variable, an unterminated
/// `${`, or a name that is not an identifier. The caller adds the key path.
pub fn expand_env_vars(
    input: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    // Nothing to do for the overwhelmingly common case, and this is on the
    // path of every string in every config file.
    if !input.contains('$') {
        return Ok(input.to_string());
    }

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('$') => {
                chars.next();
                out.push('$');
            }
            Some('{') => {
                chars.next();
                let mut name = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '}' {
                        closed = true;
                        break;
                    }
                    name.push(c);
                }
                if !closed {
                    return Err(format!("unterminated `${{` in {input:?}"));
                }
                if !is_env_identifier(&name) {
                    return Err(format!(
                        "`${{{name}}}` is not a variable name: expected an ASCII \
                         letter or `_` followed by letters, digits or `_`. \
                         Shell default-value syntax is not supported"
                    ));
                }
                let Some(value) = lookup(&name) else {
                    return Err(format!(
                        "`${{{name}}}` is not set in the environment. An unset \
                         variable is refused rather than expanded to nothing, \
                         because an empty expansion inside a path names a real \
                         directory that is not the one intended"
                    ));
                };
                // Pushed verbatim. `value` is data and never rescanned.
                out.push_str(&value);
            }
            // A `$` that opens nothing is a `$`.
            _ => out.push('$'),
        }
    }
    Ok(out)
}

/// Whether `name` is an environment-variable identifier this expander accepts.
///
/// The POSIX shell's own rule for a name, and deliberately no wider: anything
/// outside it in a `${...}` is a typo or shell syntax sipnab does not
/// implement, and both are better refused than looked up.
fn is_env_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Expand `${NAME}` in every string of a parsed TOML document, at any depth.
///
/// Walks the whole tree rather than a list of known path-valued keys. A list
/// would be a second place the set of settings is written down, and it would
/// be wrong the first time a setting was added — the drift class this repo
/// keeps removing. Non-strings are left exactly as they are, including their
/// type.
///
/// # Errors
/// The message from [`expand_env_vars`], prefixed with the dotted key path of
/// the setting that refused. A config carries dozens of strings and naming
/// only the variable would send the operator hunting for it.
pub fn expand_env_in_value(
    value: &mut toml::Value,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<(), String> {
    fn walk(
        value: &mut toml::Value,
        path: &str,
        lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<(), String> {
        match value {
            toml::Value::String(s) => {
                *s = expand_env_vars(s, lookup).map_err(|e| format!("{path}: {e}"))?;
            }
            toml::Value::Array(items) => {
                for (i, item) in items.iter_mut().enumerate() {
                    walk(item, &format!("{path}[{i}]"), lookup)?;
                }
            }
            toml::Value::Table(table) => {
                for (key, item) in table.iter_mut() {
                    let child = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    walk(item, &child, lookup)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(value, "", lookup)
}

/// Parse a `"START-END"` business-hours spec into whole UTC hours.
///
/// A wrapping range (`"22-6"`) is legal and means the overnight window, which
/// is what a night-shift operation has. Both ends are hours, never times: the
/// detector compares `timestamp.hour()`, so a `"08:30"` accepted here would
/// silently become 08:00 and the operator would never learn that.
///
/// # Errors
/// `crate::Error::ConfigInvalid`, naming the key, for anything that is not two
/// integers in `0..=23` separated by `-`.
pub fn parse_business_hours(spec: &str) -> Result<(u8, u8), crate::Error> {
    business_hours_window(spec).map_err(|reason| {
        crate::Error::ConfigInvalid(format!("[security] business_hours {reason}"))
    })
}

/// The rule behind [`parse_business_hours`], with the refusal returned as the
/// reason alone, so `--business-hours` and `[security] business_hours` each
/// name the setting the operator actually wrote.
///
/// # Errors
/// The reason `spec` is not a business-hours window.
pub fn business_hours_window(spec: &str) -> Result<(u8, u8), String> {
    let invalid = || {
        format!(
            "must be \"START-END\" in whole hours 0-23, \
             e.g. \"8-18\" (or \"22-6\" for an overnight window); got {spec:?}"
        )
    };
    let (start, end) = spec.trim().split_once('-').ok_or_else(invalid)?;
    let start: u8 = start.trim().parse().map_err(|_| invalid())?;
    let end: u8 = end.trim().parse().map_err(|_| invalid())?;
    if start > 23 || end > 23 {
        return Err(invalid());
    }
    if start == end {
        return Err(format!(
            "start and end must differ; \"{start}-{end}\" is a \
             zero-width window that would treat every call as off-hours"
        ));
    }
    Ok((start, end))
}

/// Whether `v` is a usable duration or percentage threshold: finite and
/// above zero. The one rule `[diagnosis]` and its flags share.
#[must_use]
pub fn positive_finite(v: f64) -> bool {
    v.is_finite() && v > 0.0
}

/// Whether `v` is a usable measurement boundary: finite and zero or more.
/// The one rule `[quality]`, `[media] one_way_delay_ms` and their flags
/// share.
#[must_use]
pub fn non_negative_finite(v: f64) -> bool {
    v.is_finite() && v >= 0.0
}

/// The values `--color` and `[display] color` accept.
pub const COLOR_MODES: [&str; 3] = ["auto", "always", "never"];

/// Parse a `"START-END"` port range like `"5060-5061"` into an inclusive pair.
///
/// One grammar, one parser: `--portrange` and `--ws-portrange` accept the same
/// spelling, and each has a config key (`[capture] portrange`,
/// `[capture] ws_ports`) that must accept exactly what the flag does. A second
/// copy of this is a second set of ports somebody's capture silently falls
/// outside of.
///
/// # Errors
/// A message naming the offending input for a malformed shape, a non-numeric
/// or out-of-range port, or `start > end`.
pub fn parse_portrange(s: &str) -> Result<(u16, u16), String> {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 2 {
        return Err(format!(
            "Expected format 'start-end' (e.g., '5060-5061'), got '{s}'"
        ));
    }
    let start: u16 = parts[0]
        .trim()
        .parse()
        .map_err(|_| format!("Invalid port number: '{}'", parts[0]))?;
    let end: u16 = parts[1]
        .trim()
        .parse()
        .map_err(|_| format!("Invalid port number: '{}'", parts[1]))?;
    if start > end {
        return Err(format!("Port range start ({start}) > end ({end})"));
    }
    Ok((start, end))
}

/// Thresholds the signaling and media diagnosers compare against.
///
/// Separate from `[security]`, which decides whether traffic is hostile, and
/// from `[limits]`, which bounds what one run may hold: a number here decides
/// whether a call that is working is REPORTED as broken. The defaults are
/// standards figures (E.721, RFC 3261 timers) and are justified where they are
/// defined; a network that knows its own numbers beats a recommendation
/// written for the general case.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct DiagnosisConfig {
    /// Post-dial delay over which a call is flagged, in seconds
    /// (default: 11.0, ITU-T E.721 Table 2 international 95th percentile).
    pub post_dial_delay_secs: Option<f64>,
    /// How long a `2xx` may go unacknowledged before the missing `ACK` counts
    /// as a fault, in seconds (default: 32.0, RFC 3261 Timer H).
    pub ack_timeout_secs: Option<f64>,
    /// How long an `INVITE` may sit without a final response before the
    /// silence is reported, in seconds (default: 180.0, RFC 3261 Timer C).
    pub no_final_response_secs: Option<f64>,
    /// Percentage difference between the two legs' durations that counts as
    /// asymmetric (default: 5.0).
    pub duration_asymmetry_pct: Option<f64>,
    /// Absolute difference between the two legs' durations that counts as
    /// asymmetric, in seconds (default: 2.0).
    pub duration_asymmetry_secs: Option<f64>,
    /// Milliseconds after the `200 OK` that media may start before it is
    /// reported as late (default: 500).
    pub late_media_ms: Option<i64>,
    /// Share of a call's packets that must be comfort noise before comfort
    /// noise is accepted as the explanation for one-way audio, as a fraction
    /// of 1 (default: 0.3).
    ///
    /// The one threshold here that SUPPRESSES a finding rather than raising
    /// one, so it fails in the quiet direction. A VoLTE or mobile trunk runs
    /// aggressive voice-activity detection, and on those legs comfort noise
    /// routinely passes 30 % of the packets — which withdraws the one-way
    /// audio finding, the single most-reported VoIP fault, from every call on
    /// the trunk with nothing said.
    pub cn_suppression_ratio: Option<f64>,
}

impl DiagnosisConfig {
    /// Reject diagnosis thresholds a run cannot honor.
    ///
    /// Every value is a duration or a percentage, so `0`, a negative, and a
    /// non-finite float are all refused, naming the key. A zero threshold
    /// would report every call in the capture, which reads as a broken network
    /// rather than as a broken setting.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the offending key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        for (key, value) in [
            ("post_dial_delay_secs", self.post_dial_delay_secs),
            ("ack_timeout_secs", self.ack_timeout_secs),
            ("no_final_response_secs", self.no_final_response_secs),
            ("duration_asymmetry_pct", self.duration_asymmetry_pct),
            ("duration_asymmetry_secs", self.duration_asymmetry_secs),
        ] {
            if let Some(v) = value
                && !positive_finite(v)
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[diagnosis] {key} must be a finite number > 0, got {v}"
                )));
            }
        }
        if let Some(pct) = self.duration_asymmetry_pct
            && pct > 100.0
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[diagnosis] duration_asymmetry_pct is a percentage and must be \
                 <= 100, got {pct}"
            )));
        }
        if let Some(ms) = self.late_media_ms
            && ms <= 0
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[diagnosis] late_media_ms must be > 0, got {ms}"
            )));
        }
        // A share of the packets, so the upper bound is 1 and both ends are
        // refused rather than clamped. `0` suppresses one-way audio on any
        // call carrying a single CN frame; anything above 1 can never be
        // reached, so the suppression is switched off by a number that reads
        // like a setting. Both are silence the operator did not ask for.
        if let Some(r) = self.cn_suppression_ratio
            && !(r.is_finite() && r > 0.0 && r <= 1.0)
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[diagnosis] cn_suppression_ratio is a share of the packets and must \
                 be a finite number > 0 and <= 1, got {r}"
            )));
        }
        Ok(())
    }
}

/// Properties of the observed media path that sipnab cannot measure itself.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct MediaConfig {
    /// One-way network delay, in milliseconds, for the path this capture sees.
    ///
    /// The single input to MOS that a passive observer cannot obtain: it is
    /// known to the endpoints or to you, and nobody else. Declaring it here
    /// beats an RTCP-reported round trip, because a config file cannot be
    /// changed by a packet on the wire.
    pub one_way_delay_ms: Option<f64>,
    /// Equipment impairment factors (ITU-T G.107 `Ie`) for codecs sipnab has
    /// no published value for, as a `"CODEC" = <Ie>` sub-table.
    ///
    /// ```toml
    /// [media.codec_ie]
    /// G722 = 12.0
    /// iLBC = 11.0
    /// ```
    ///
    /// **This is the one input to MOS that cannot be a scalar.** sipnab knows
    /// G.711, G.729 and Opus; every other codec — G.722, G.726, iLBC, AMR, EVS
    /// — falls to a placeholder and scores identically to a stream whose codec
    /// was never identified at all. One number could not fix that, because the
    /// answer is per codec.
    ///
    /// A declared codec is reported as
    /// [`OperatorDeclared`](crate::rtp::quality::MosGrounding::OperatorDeclared)
    /// rather than as published, so a figure from this file is never presented
    /// as an ITU-T citation, and a codec nobody declared still says its MOS is
    /// a placeholder. Values must be in `0.0..95.0`; see
    /// [`crate::rtp::quality::MAX_CODEC_IE`] for why 95 is not a policy choice.
    ///
    /// Keys are matched case-insensitively, so `G722` and `g722` are one entry.
    ///
    /// Last field of this struct because TOML puts a sub-table after every
    /// scalar of its parent, and `Config::dump` writes this struct out
    /// verbatim.
    pub codec_ie: Option<BTreeMap<String, f64>>,
    /// Listening context for wideband (AMR-WB) scores: `monotic` or `diotic`.
    ///
    /// ITU-T G.113 tabulates the wideband impairment separately for a handset
    /// or monaural headset (Table IV.1) and for a stereo headset or
    /// speakerphone (Table IV.3), and at 6.6 kbit/s they differ by 15
    /// R-points -- about 0.59 MOS. A capture cannot tell which one the far end
    /// was using, so this is the operator's to declare.
    ///
    /// Absent means `monotic`, because a capture of mobile voice is a capture
    /// of handsets. The choice is never silent: every wideband score carries
    /// the context it was read in.
    pub listening_context: Option<String>,
}

impl MediaConfig {
    /// Reject impairment factors the E-model cannot carry.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the codec, when a `codec_ie` value
    /// is not finite or is outside `0.0..95.0`.
    pub fn validate(&self) -> Result<(), crate::Error> {
        // Refused rather than ignored: the MOS resolver discards a negative
        // or non-finite declared delay and falls back to a measured or an
        // assumed one, so accepting it here scored every stream against a
        // delay the operator had not declared.
        if let Some(ms) = self.one_way_delay_ms
            && !non_negative_finite(ms)
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[media] one_way_delay_ms must be a finite number of 0 or more, got {ms}"
            )));
        }
        // Refused rather than ignored: a typo used to leave the default in
        // force with nothing said, so every wideband MOS quietly answered a
        // question the operator had not asked.
        if let Some(lc) = &self.listening_context
            && crate::rtp::emodel_wb::ListeningContext::parse(lc).is_none()
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[media] listening_context must be \"monotic\" or \"diotic\", got \"{lc}\""
            )));
        }
        let Some(table) = &self.codec_ie else {
            return Ok(());
        };
        for (codec, ie) in table {
            // Refused rather than clamped. A clamped impairment is a number the
            // operator did not write, reported afterwards as grounded in their
            // declaration — which is worse than the typo, because nothing says
            // it happened.
            if !ie.is_finite() || *ie < 0.0 || *ie >= crate::rtp::quality::MAX_CODEC_IE {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[media.codec_ie] {codec} must be >= 0 and < {} (at or above \
                     that the E-model's loss term goes negative and MORE packet \
                     loss would RAISE the score), got {ie}",
                    crate::rtp::quality::MAX_CODEC_IE
                )));
            }
        }
        Ok(())
    }
}

/// Where the quality color column turns yellow, and where it turns red.
///
/// Every key is an override for one boundary of
/// [`crate::rtp::bands::QualityBands`], which is the single place any view
/// asks whether a number is good, a warning or bad. Unset keys keep the
/// shipped default, so a file may move one boundary without restating the
/// other seven.
///
/// These are the numbers a site actually disagrees about. The defaults suit a
/// general-purpose trunk: on a LAN PBX 30 ms of jitter is already a fault
/// worth chasing, and on an international trunk 1 % loss is unremarkable. A
/// color column tuned for neither is wrong in both directions, and it is the
/// first thing an operator's eye lands on.
///
/// Validation is deliberately NOT here. A warn boundary may be typed in the
/// file and its matching bad boundary on the command line, so the only band
/// set worth checking is the RESOLVED one — see
/// [`crate::rtp::bands::QualityBands::validate`], which
/// `crate::app::bootstrap::load_config` runs against the value
/// [`crate::cli::Cli::quality_bands`] produces.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct QualityConfig {
    /// Jitter at or above this is a warning, in milliseconds (default: 30.0).
    pub jitter_warn_ms: Option<f64>,
    /// Jitter at or above this is bad, in milliseconds (default: 50.0).
    pub jitter_bad_ms: Option<f64>,
    /// Loss at or above this is a warning, in percent (default: 1.0).
    pub loss_warn_pct: Option<f64>,
    /// Loss at or above this is bad, in percent (default: 5.0).
    pub loss_bad_pct: Option<f64>,
    /// MOS below this is a warning (default: 4.0).
    pub mos_warn: Option<f64>,
    /// MOS below this is bad (default: 3.0).
    pub mos_bad: Option<f64>,
    /// Round trip at or above this is a warning, in milliseconds
    /// (default: 300.0, ITU-T G.114's 150 ms one way doubled).
    pub rtt_warn_ms: Option<f64>,
    /// Round trip at or above this is bad, in milliseconds
    /// (default: 800.0, G.114's 400 ms one way doubled).
    pub rtt_bad_ms: Option<f64>,
}

/// Smallest `[limits] max_tracked_peers` an operator may configure.
///
/// Not a memory figure — it is the point at which the mechanism inverts. With
/// room for one peer, the first sender in a window takes the only slot and
/// sipnab turns every other peer away for the rest of that window, whatever
/// its rate: a per-peer cap that exists to stop one sender starving the others
/// becomes the thing that starves them. Two is the smallest map that still
/// admits a second peer, so it is the smallest map the setting means anything
/// on.
///
/// Defined HERE, not beside the limiter that enforces it: `crate::rate_limit`
/// is compiled only for a `hep` or `mcp` build while this module parses
/// `[limits]` in every one, and a floor enforced in some builds and not others
/// is worse than no floor at all. `crate::rate_limit::MIN_TRACKED_PEERS` reads
/// it from here, so the value the file refuses and the value the limiter
/// clamps to cannot disagree.
pub const MIN_TRACKED_PEERS: u64 = 2;

/// Widest `[security] hep_hmac_window_secs` an operator may configure.
///
/// The window is a REPLAY window: every packet an on-path attacker captures
/// stays acceptable for exactly this long, so widening it to tolerate a bad
/// clock trades away the property `--hep-auth-mode hmac` exists to provide.
/// It is also what the receiver's nonce cache has to remember — at the shipped
/// `hep_rate_limit` of 50 000 packets a second, five minutes is fifteen million
/// nonces held on the box that is also carrying a live capture, and the cache is
/// bounded by nothing else.
///
/// Five minutes because past it the problem is not skew. `chronyd` and `ntpd`
/// both step a clock that far out rather than slew it, so a sender still 300 s
/// adrift has no working time daemon at all — and the repair for that is the
/// daemon, not a wider window on the collector. Refused by
/// [`SecurityConfig::validate`] and by clap, from this one number.
///
/// Lives here rather than in `crate::capture::hep` because `config` is compiled
/// in builds that have no HEP feature at all, and a key whose ceiling is
/// enforced in some builds and not others is worse than one with no ceiling —
/// the same judgement [`MIN_TRACKED_PEERS`] records.
pub const MAX_HEP_HMAC_WINDOW_SECS: u64 = 300;

/// Largest `[limits] mcp_sweep_max_files` / `--mcp-sweep-max-files` accepts:
/// `u32::MAX`.
///
/// Taken from the type of the per-call `max_files` parameter of
/// `find_in_captures`, which is a `u32`. A ceiling above it is one no caller
/// could ask for by number, and it converts to `usize` without loss on every
/// target sipnab builds for. Refused by [`LimitsConfig::validate`] and by
/// clap, from this one number.
pub const MAX_MCP_SWEEP_MAX_FILES: u64 = u32::MAX as u64;

/// Largest `[limits] mcp_sweep_deadline_ms` / `--mcp-sweep-deadline-ms`
/// accepts: 43200000 ms, twelve hours.
///
/// A `find_in_captures` sweep is a background job on its own thread: the tool
/// call that starts it returns within `--mcp-max-wait-seconds`, the agent
/// polls `find_in_captures_status`, and `cancel_find_in_captures` stops it.
/// So a long deadline holds no MCP permit and blocks no other request, and
/// the bound is the longest the operator chose to let one sweep keep a thread
/// and a disk busy: twelve hours, a full rotated spool of large files. Refused
/// by [`LimitsConfig::validate`] and by clap, from this one number.
pub const MAX_MCP_SWEEP_DEADLINE_MS: u64 = 43_200_000;

/// Largest `[limits] mcp_sweep_max_running` / `--mcp-sweep-max-running`
/// accepts: 64.
///
/// Each running sweep is one OS thread reading capture files, with its own
/// scratch dialog and stream stores of up to the row cap, so this bound caps
/// the threads and the scratch stores MCP agents can hold at once. 64 is
/// sixteen times the default of four. Refused by [`LimitsConfig::validate`]
/// and by clap, from this one number.
pub const MAX_MCP_SWEEP_MAX_RUNNING: u64 = 64;

/// Largest `[limits] mcp_sweep_max_held_results` /
/// `--mcp-sweep-max-held-results` accepts: 256.
///
/// A held result keeps one entry per file the sweep matched and one per file
/// it could not read, so the memory results hold is this bound times the
/// largest result. 256 is four held results per running sweep at
/// [`MAX_MCP_SWEEP_MAX_RUNNING`], the ratio the defaults of 16 and 4 carry.
/// Refused by [`LimitsConfig::validate`] and by clap, from this one number.
pub const MAX_MCP_SWEEP_MAX_HELD_RESULTS: u64 = 256;

/// Largest `[limits] mcp_sweep_result_retention_secs` /
/// `--mcp-sweep-result-retention-secs` accepts: 43200 seconds, twelve hours.
///
/// Derived from [`MAX_MCP_SWEEP_DEADLINE_MS`], so the two twelve-hour bounds
/// are one number: a finished result waits for its poll at most as long as
/// the longest sweep may run. An uncollected result holds its memory for the
/// whole retention. Refused by [`LimitsConfig::validate`] and by clap, from
/// this one number.
pub const MAX_MCP_SWEEP_RESULT_RETENTION_SECS: u64 = MAX_MCP_SWEEP_DEADLINE_MS / 1000;

/// Resource limits.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct LimitsConfig {
    /// Maximum tracked dialogs.
    pub dialog_limit: Option<u64>,
    /// Maximum rows in one list-style MCP response (default: 1000).
    pub mcp_max_rows: Option<u64>,
    /// Maximum RTP streams.
    pub max_streams: Option<u64>,
    /// Maximum TCP reassembly sessions.
    pub max_reassembly: Option<u64>,
    /// Seconds an incomplete IP datagram or half-read TCP stream is held
    /// before a sweep evicts it (default: 30).
    ///
    /// `max_reassembly` above bounds how MANY entries are held and says
    /// nothing about how long. Thirty seconds describes fragments in flight;
    /// a persistent SIP/TCP trunk to a carrier goes quiet for far longer on
    /// any ordinary night, and sweeping its half-read stream means the next
    /// segment re-initializes mid-message — so the peer that sent a valid
    /// message is the one reported broken.
    pub reassembly_ttl_secs: Option<u64>,
    /// HEP rate limit.
    pub hep_rate_limit: Option<u64>,
    /// Maximum bytes in a single unfolded SIP header line (default: 8192).
    pub max_header_line: Option<u64>,
    /// Maximum number of SIP headers per message (default: 200).
    pub max_headers_per_message: Option<u64>,
    /// Maximum stored messages per dialog (default: 500).
    pub max_messages_per_dialog: Option<u64>,
    /// Seconds a dialog must be silent before its messages are compacted
    /// (default: 600).
    ///
    /// Compaction discards messages sipnab already captured, so this is the
    /// knob for a capture where the ladder matters more than the footprint:
    /// a call parked on hold, or a paused capture, goes quiet for longer than
    /// ten minutes while still being the thing under investigation.
    pub idle_compact_after_secs: Option<u64>,
    /// Messages an idle dialog keeps after compaction (default: 20).
    pub keep_messages_per_idle_dialog: Option<u64>,
    /// Maximum audio frames retained per RTP stream for WAV export (default:
    /// unset, the whole stream). The oldest frame is dropped first and counted.
    pub max_audio_frames: Option<u64>,
    /// Bytes of retained audio across every RTP stream (default: 1 GiB,
    /// minimum 1 MiB). At the budget, the oldest stream's earliest frames are
    /// released first and counted on that stream. See
    /// [`crate::rtp::stream_store::DEFAULT_MAX_AUDIO_BYTES`] for the arithmetic.
    pub max_audio_bytes: Option<u64>,
    /// Findings one lint rule may raise for one dialog (default: 25).
    ///
    /// A dialog retransmitting an `INVITE` eleven times trips a message rule
    /// eleven times and every one of them is true, so this is the knob that
    /// decides whether the other rules are still readable underneath.
    pub lint_max_per_rule: Option<u64>,
    /// Hook commands allowed to be running at once before `--on-dialog-exec`
    /// and `--on-quality-exec` events are dropped (default: 100).
    ///
    /// The second ceiling above `exec_rate_limit`, and the binding one for any
    /// hook that takes longer than a second: its slot is still occupied when
    /// the next second's budget arrives.
    pub exec_queue_depth: Option<u64>,
    /// Bytes of SIP body or matched snippet one MCP response may carry
    /// (default: 4096).
    ///
    /// The counterpart of `mcp_max_rows` for the WIDTH of a row rather than
    /// their number, and the tighter of the two on a body question: a caller
    /// may ask for one dialog and still be answered with a clipped `INVITE`.
    pub mcp_max_body_bytes: Option<u64>,
    /// Bytes ONE whole paged MCP response may carry (default: 1048576).
    ///
    /// `mcp_max_rows` bounds how many rows a page carries and
    /// `mcp_max_body_bytes` how wide one body in a row can be; this bounds
    /// the page as a whole. Past it a paged tool drops whole rows from the
    /// end and answers `truncated_by: "bytes"` with a cursor to the rest.
    pub mcp_max_response_bytes: Option<u64>,
    /// Longest ONE `await_condition` MCP call may wait, in seconds
    /// (default: 60).
    ///
    /// The only MCP limit here that bounds a DURATION rather than a size:
    /// `mcp_max_rows` and `mcp_max_body_bytes` bound what an answer carries,
    /// this bounds how long a caller may hold a `--mcp-max-concurrent` permit
    /// while carrying nothing. It also bounds `wait_seconds` on
    /// `find_in_captures` and `find_in_captures_status`.
    pub mcp_max_wait_seconds: Option<u64>,
    /// Findings the MCP `save_findings` tool accepts before refusing further
    /// writes (default: 1000).
    ///
    /// The one WRITE budget on the MCP surface: it bounds what an agent puts
    /// into the operator's journal, where `mcp_max_rows` and
    /// `mcp_max_body_bytes` bound what it may read. Past it the write is
    /// refused and says so; nothing is evicted, because a finding is a log line
    /// the journal already holds and sipnab retains no copy for a newer one to
    /// displace.
    pub mcp_max_findings: Option<u64>,
    /// Files one MCP `find_in_captures` sweep may open (default: 20, maximum
    /// [`MAX_MCP_SWEEP_MAX_FILES`]).
    ///
    /// The ceiling on the tool's per-call `max_files`: a larger request is
    /// clamped to it, and `0` or no request means this value. A rotated spool
    /// of forty files needs 40 here before one sweep can reach the oldest.
    pub mcp_sweep_max_files: Option<u64>,
    /// Milliseconds one MCP `find_in_captures` sweep may spend (default:
    /// 30000, maximum [`MAX_MCP_SWEEP_DEADLINE_MS`]).
    ///
    /// The ceiling on the tool's per-call `deadline_ms`, applied the same way
    /// as `mcp_sweep_max_files`. The sweep checks it before each file and
    /// before each packet.
    pub mcp_sweep_deadline_ms: Option<u64>,
    /// MCP `find_in_captures` sweeps one server runs at once (default: 4,
    /// maximum [`MAX_MCP_SWEEP_MAX_RUNNING`]).
    ///
    /// Each running sweep is an OS thread reading capture files. A start past
    /// this many is refused rather than queued.
    pub mcp_sweep_max_running: Option<u64>,
    /// Finished MCP `find_in_captures` results one server holds for
    /// collection (default: 16, maximum [`MAX_MCP_SWEEP_MAX_HELD_RESULTS`]).
    ///
    /// Past this many, the result of the earliest-started sweep is dropped
    /// first.
    pub mcp_sweep_max_held_results: Option<u64>,
    /// Seconds a finished MCP `find_in_captures` result waits for its poll
    /// (default: 600, maximum [`MAX_MCP_SWEEP_RESULT_RETENTION_SECS`]).
    ///
    /// Counted from the moment the sweep finished. After it the job id is
    /// unknown.
    pub mcp_sweep_result_retention_secs: Option<u64>,
    /// Lost RTP sequence numbers retained per stream (default: 1000).
    ///
    /// The window the Packet Loss Map and the burst/gap analysis reason over.
    /// A 30-minute call at 1 % loss drops ~900 packets a minute, so the shipped
    /// figure shows the last minute of a call an operator escalated for the
    /// whole half hour.
    pub max_lost_sequences: Option<u64>,
    /// Seconds between RTP quality snapshots (default: 5).
    ///
    /// The resolution of the per-stream quality trend. Five seconds averages
    /// away a burst shorter than itself, which is the shape of the dead-air
    /// complaint an operator escalates. The trend still covers an hour of call
    /// time whatever the period is, so a finer setting costs memory rather than
    /// history: one second retains 3600 snapshots per stream instead of 720.
    pub quality_interval_secs: Option<u64>,
    /// Distinct `--group-by` keys one run may retain (default: 100000, the
    /// same figure `dialog_limit` ships).
    pub max_groups: Option<u64>,
    /// Messages `--group-by` may buffer across every group (default: 200000).
    pub max_grouped_messages: Option<u64>,
    /// Bytes of pcapng sipnab will read into memory for embedded names and
    /// TLS secrets (default: 2 GiB).
    ///
    /// A memory-exhaustion guard on untrusted input. Raising it lets one file
    /// claim that much of this host's RAM, twice over while
    /// `--strip-secrets` is rewriting it.
    pub max_metadata_file_bytes: Option<u64>,
    /// Bytes a gzip-compressed capture may inflate to where sipnab does the
    /// inflating (default: 1 GiB).
    ///
    /// A gzip-bomb guard over the embedded names and TLS secrets read out of a
    /// `.pcapng.gz`, the copy `--strip-secrets` rewrites, and the whole
    /// capture in the browser build. Raising it lets a small file claim that
    /// much RAM, so raise it for captures you compressed yourself and not for
    /// a file someone sent you.
    pub max_gunzip_bytes: Option<u64>,
    /// Bytes one SIP/TCP direction may buffer before sipnab flushes it
    /// (default: 65536).
    ///
    /// The only cap here that DESTROYS data rather than truncating a report.
    /// TCP imposes no such ceiling and neither does RFC 3261: a message
    /// carrying a large multipart body — ISUP encapsulation, a long
    /// `Record-Route` set, a fat SDP offer — legitimately exceeds it, and when
    /// it does the message is dropped (D17), counted and warned: it is in no
    /// dialog and no output.
    pub max_tcp_buffer: Option<u64>,
    /// Rows one list-style REST response may return (default: 1000).
    ///
    /// The REST counterpart of `mcp_max_rows`, and settable for the same
    /// reason: the right ceiling is a property of the CONSUMER, not of sipnab.
    /// A batch consumer piping `/v1/dialogs` to a file wants every row; a
    /// dashboard rendering a table wants far fewer.
    pub api_max_rows: Option<u64>,
    /// REST requests one client IP may make per second (default: 100).
    ///
    /// `0` disables the cap, the same reading `hep_rate_limit` and
    /// `mcp_rate_limit_per_peer` give it. A dashboard polling `/v1/streams`,
    /// or several collectors behind one NAT, share a single allowance because
    /// the limiter counts by source address.
    pub api_rate_limit_per_peer: Option<u64>,
    /// Metrics scrapes served at once before further ones get `503`
    /// (default: 16).
    ///
    /// An HA pair of Prometheus servers, a federating parent, a
    /// `remote_write` shard and one engineer's `curl` are five clients before
    /// anything unusual has happened, and a refused scrape leaves a gap in the
    /// series that reads as a dead capture. The floor is 1: at 0 the gate
    /// refuses every connection and the endpoint is permanently unavailable.
    pub metrics_max_conn: Option<u64>,
    /// Distinct peers one rate-limit window may hold (default: 4096).
    ///
    /// Applies to every surface `crate::rate_limit` meters: HEP source
    /// addresses and MCP callers. Past it a peer that is not already tracked
    /// is REFUSED rather than waved through, so on a collector aggregating
    /// from more agents than this the surplus never enters the capture. The
    /// fail-closed direction is deliberate; how many peers a deployment has
    /// is not something sipnab can know.
    pub max_tracked_peers: Option<u64>,
    /// Distinct capture sources the process remembers by name (default:
    /// 65536): each input file, capture device, HEP sender and traced
    /// process packets come from. Every packet points back to its source by
    /// that name, so a full table means packets from a NEW source carry no
    /// such pointer (counted in `sipnab_capture_sources_refused_total`).
    /// Must hold every source the run can have: startup refuses a value below
    /// the inputs plus, with `--hep-listen`, `max_tracked_peers`.
    pub max_capture_sources: Option<u64>,
}

impl LimitsConfig {
    /// The audio retention limits `max_audio_frames` and `max_audio_bytes`
    /// set: THE place either key is read, so every mode that builds a stream
    /// store retains under the same rule and the same defaults.
    #[must_use]
    pub fn audio_limits(&self) -> crate::rtp::stream_store::AudioLimits {
        crate::rtp::stream_store::AudioLimits::from_config(
            self.max_audio_frames,
            self.max_audio_bytes,
        )
    }

    /// Validate limit values are within sane ranges.
    ///
    /// Unset (`None`) fields are always valid — they fall back to the
    /// built-in defaults.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid` when any count limit is 0, or a floored
    /// key (`max_header_line`, `max_tcp_buffer`, `max_tracked_peers`) is below
    /// its floor, naming the offending key.
    pub fn validate(&self) -> Result<(), crate::Error> {
        refuse_zero("[limits] dialog_limit", self.dialog_limit)?;
        // `--api-rate-limit-per-peer` is a u32 and clap refuses anything
        // larger; the key used to be clamped to u32::MAX instead, a number
        // the operator did not write.
        if let Some(v) = self.api_rate_limit_per_peer
            && u32::try_from(v).is_err()
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[limits] api_rate_limit_per_peer must be at most {} (0 disables the cap), got {v}",
                u32::MAX
            )));
        }
        // Rejected rather than read as "unlimited" or "default": both would
        // turn a typo into silent behavior the operator did not ask for.
        refuse_zero("[limits] mcp_max_rows", self.mcp_max_rows)?;
        // Same judgement as `mcp_max_rows`: 0 would answer every page with
        // one row and a cursor, a setting no operator means.
        refuse_zero(
            "[limits] mcp_max_response_bytes",
            self.mcp_max_response_bytes,
        )?;
        refuse_zero("[limits] max_streams", self.max_streams)?;
        refuse_zero("[limits] max_reassembly", self.max_reassembly)?;
        // Zero is refused rather than read as "never hold anything": a zero
        // TTL evicts every partial on the first sweep after it arrives, which
        // is reassembly switched off while sipnab still reports each half as a
        // malformed message. `--no-reassembly` is the setting that means off,
        // and it says so.
        if let Some(0) = self.reassembly_ttl_secs {
            return Err(crate::Error::ConfigInvalid(
                "[limits] reassembly_ttl_secs must be > 0 (0 evicts every \
                 partial on the next sweep and reports both halves as \
                 malformed; to turn reassembly off, use --no-reassembly)"
                    .into(),
            ));
        }
        if let Some(v) = self.max_header_line
            && v < 256
        {
            return Err(crate::Error::ConfigInvalid(
                "[limits] max_header_line must be >= 256".into(),
            ));
        }
        refuse_zero(
            "[limits] max_headers_per_message",
            self.max_headers_per_message,
        )?;
        refuse_zero(
            "[limits] max_messages_per_dialog",
            self.max_messages_per_dialog,
        )?;
        refuse_zero("[limits] max_audio_frames", self.max_audio_frames)?;
        // Below the minimum is refused rather than read as "retain nothing":
        // `--retain-audio` off is the setting that means no retention, and a
        // budget smaller than one large frame would release every frame it
        // was handed.
        if let Some(v) = self.max_audio_bytes
            && v < crate::rtp::stream_store::MIN_MAX_AUDIO_BYTES
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[limits] max_audio_bytes must be >= {} (1 MiB), got {v}; to keep no \
                 audio at all, leave --retain-audio off",
                crate::rtp::stream_store::MIN_MAX_AUDIO_BYTES
            )));
        }
        // `LintConfig` reads 0 as "uncapped", which is the permissive
        // direction and therefore the wrong thing for a typo to reach — the
        // same judgement `mcp_max_rows` above records.
        if let Some(0) = self.lint_max_per_rule {
            return Err(crate::Error::ConfigInvalid(
                "[limits] lint_max_per_rule must be > 0 (0 would print every repeat \
                 of one rule and bury the others)"
                    .into(),
            ));
        }
        // Zero is refused rather than read as "unlimited": the depth bounds
        // PROCESSES sipnab forks, so a typo read permissively is an unbounded
        // fork bomb pointed at the box doing the capturing.
        if let Some(0) = self.exec_queue_depth {
            return Err(crate::Error::ConfigInvalid(
                "[limits] exec_queue_depth must be > 0 (it bounds child processes, \
                 so there is no unlimited setting; to run no hooks, drop \
                 --on-dialog-exec and --on-quality-exec)"
                    .into(),
            ));
        }
        if let Some(0) = self.idle_compact_after_secs {
            // Zero would compact every dialog on every sweep, including the
            // one still being written to. Refused rather than read as
            // "disable compaction", which is what an operator reaching for 0
            // is likely to mean and the exact opposite of what it would do.
            return Err(crate::Error::ConfigInvalid(
                "[limits] idle_compact_after_secs must be > 0 (0 would compact \
                 dialogs that are still active; to keep more of the ladder, \
                 raise this or raise keep_messages_per_idle_dialog)"
                    .into(),
            ));
        }
        refuse_zero(
            "[limits] keep_messages_per_idle_dialog",
            self.keep_messages_per_idle_dialog,
        )?;
        if let Some(0) = self.mcp_max_body_bytes {
            return Err(crate::Error::ConfigInvalid(
                "[limits] mcp_max_body_bytes must be > 0 (0 would answer every \
                 body question with a truncation marker and no body)"
                    .into(),
            ));
        }
        if let Some(0) = self.mcp_max_wait_seconds {
            return Err(crate::Error::ConfigInvalid(
                "[limits] mcp_max_wait_seconds must be > 0 (0 would make \
                 await_condition answer before it looked, which is a poll \
                 spelled expensively)"
                    .into(),
            ));
        }
        // Bounded at both ends. 0 would sweep no file at all, or stop before
        // the first one, and report an incomplete sweep for every request;
        // for the job bounds, 0 would refuse every sweep or drop every result
        // before its poll. The maxima are explained on the constants.
        refuse_outside_one_to(
            "mcp_sweep_max_files",
            self.mcp_sweep_max_files,
            MAX_MCP_SWEEP_MAX_FILES,
            "0 would open no file, so every sweep would be incomplete",
        )?;
        refuse_outside_one_to(
            "mcp_sweep_deadline_ms",
            self.mcp_sweep_deadline_ms,
            MAX_MCP_SWEEP_DEADLINE_MS,
            "0 would stop before the first file; the maximum bounds how long \
             one background sweep may run",
        )?;
        refuse_outside_one_to(
            "mcp_sweep_max_running",
            self.mcp_sweep_max_running,
            MAX_MCP_SWEEP_MAX_RUNNING,
            "0 would refuse every sweep; the maximum bounds the sweep threads \
             one server runs at once",
        )?;
        refuse_outside_one_to(
            "mcp_sweep_max_held_results",
            self.mcp_sweep_max_held_results,
            MAX_MCP_SWEEP_MAX_HELD_RESULTS,
            "0 would drop every finished result before its poll; the maximum \
             bounds the memory uncollected results hold",
        )?;
        refuse_outside_one_to(
            "mcp_sweep_result_retention_secs",
            self.mcp_sweep_result_retention_secs,
            MAX_MCP_SWEEP_RESULT_RETENTION_SECS,
            "0 would expire a finished result as it finished, before any poll; \
             the maximum is the longest one sweep may run",
        )?;
        if let Some(0) = self.max_lost_sequences {
            return Err(crate::Error::ConfigInvalid(
                "[limits] max_lost_sequences must be > 0 (0 would retain no \
                 losses, so the loss map and the burst/gap analysis would \
                 report a lossless call)"
                    .into(),
            ));
        }
        // Checked as a RANGE rather than against zero. The lower bound is the
        // one a reader expects; the upper is the one that matters, because a
        // period wider than the retained span produces a trend of one entry
        // and reads as a stream that was never sampled.
        if let Some(secs) = self.quality_interval_secs {
            let permitted = crate::rtp::stream::PLAUSIBLE_QUALITY_INTERVAL_SECS;
            if !i64::try_from(secs).is_ok_and(|s| permitted.contains(&s)) {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[limits] quality_interval_secs ({secs}) must be between {} \
                     and {} (0 would snapshot on every packet; a period wider \
                     than the retained hour leaves a trend of one entry)",
                    permitted.start(),
                    permitted.end(),
                )));
            }
        }
        refuse_zero("[limits] max_groups", self.max_groups)?;
        refuse_zero("[limits] max_grouped_messages", self.max_grouped_messages)?;
        // Both byte caps guard against memory exhaustion on untrusted input,
        // so 0 is refused rather than read as "no limit": the permissive
        // reading is the one a typo must never reach.
        refuse_zero(
            "[limits] max_metadata_file_bytes",
            self.max_metadata_file_bytes,
        )?;
        refuse_zero("[limits] max_gunzip_bytes", self.max_gunzip_bytes)?;
        // Floored rather than merely non-zero, and the floor is a measured
        // one: `MIN_TCP_BUFFER` is the widest single header line the parser
        // will accept, so a ceiling below it cannot hold even one header of
        // one message and every SIP/TCP message in the capture is flushed
        // mid-message. The flag carries the same floor, so the file is not
        // the lenient way in.
        if let Some(v) = self.max_tcp_buffer
            && v < crate::capture::reassembly::MIN_TCP_BUFFER as u64
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[limits] max_tcp_buffer must be >= {} (a smaller ceiling cannot \
                 hold one SIP header line, so every SIP/TCP message would be \
                 dropped as oversized), got {v}",
                crate::capture::reassembly::MIN_TCP_BUFFER
            )));
        }
        // Same judgement as `mcp_max_rows`: 0 would answer every list request
        // with an empty page, which is not what an operator reaching for 0
        // means.
        if let Some(0) = self.api_max_rows {
            return Err(crate::Error::ConfigInvalid(
                "[limits] api_max_rows must be > 0 (0 would answer every list \
                 request with an empty page)"
                    .into(),
            ));
        }
        // Zero is refused rather than read as "no writes": a server that
        // refuses the first annotation is indistinguishable from one started
        // without --mcp-allow-save-findings, and that flag is how an operator
        // says they want none.
        if let Some(0) = self.mcp_max_findings {
            return Err(crate::Error::ConfigInvalid(
                "[limits] mcp_max_findings must be > 0 (0 refuses every write; \
                 to accept no findings, drop --mcp-allow-save-findings)"
                    .into(),
            ));
        }
        // Zero is refused rather than read as "unlimited": the gate answers
        // `503` once the count is AT the cap, so a gate of 0 turns every
        // scrape away and the endpoint is permanently unavailable — the
        // monitoring outage this ceiling exists to prevent, reached by typing
        // the value an operator would guess means "no limit".
        if let Some(0) = self.metrics_max_conn {
            return Err(crate::Error::ConfigInvalid(
                "[limits] metrics_max_conn must be > 0 (0 refuses every scrape \
                 and the /metrics endpoint answers 503 forever; to serve no \
                 metrics, drop --metrics)"
                    .into(),
            ));
        }
        // 0 would leave no room for even the one capture a run reads, so
        // every packet would lose its pointer back to where it came from.
        if let Some(0) = self.max_capture_sources {
            return Err(crate::Error::ConfigInvalid(
                "[limits] max_capture_sources must be >= 1 (it must hold every \
                 capture source a run reads: input files, devices, HEP senders, \
                 traced processes)"
                    .into(),
            ));
        }
        // `api_rate_limit_per_peer` is deliberately absent: 0 DISABLES the cap
        // there, the reading every per-peer rate knob in this tree gives it.
        //
        // Floored rather than merely non-zero, and the floor is the point at
        // which the mechanism inverts: see `MIN_TRACKED_PEERS`.
        if let Some(v) = self.max_tracked_peers
            && v < MIN_TRACKED_PEERS
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[limits] max_tracked_peers must be >= {} (a map of one turns \
                 the per-peer cap into a global lock: the first peer to send \
                 in a window takes the only slot and every other peer is \
                 refused for the rest of it), got {v}",
                MIN_TRACKED_PEERS
            )));
        }
        Ok(())
    }
}

/// Privilege settings.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct PrivilegeConfig {
    /// User to drop privileges to.
    pub user: Option<String>,
    /// Disable privilege dropping.
    pub no_priv_drop: Option<bool>,
    /// Chroot directory.
    pub chroot: Option<String>,
}

/// Address name-resolution settings.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct NamesConfig {
    /// Start with name resolution enabled (offline sources).
    pub enabled: Option<bool>,
    /// Also use reverse DNS (PTR) lookups. Off by default.
    pub reverse_dns: Option<bool>,
    /// `/etc/hosts`-format file of IP -> name mappings to preload.
    pub hosts_file: Option<String>,
    /// Inline IP -> name mappings, loaded at startup (highest-priority manual
    /// layer). Written by the in-TUI `N` dialog when [`Self::persist_to_config`] is on.
    ///
    /// ```toml
    /// [names.manual]
    /// "10.0.0.1" = "sbc-edge"
    /// ```
    pub manual: Option<BTreeMap<String, String>>,
    /// When true, editing a name in the TUI (`N`) also writes the mapping back
    /// into the `[names.manual]` table of the user's sipnabrc, preserving the
    /// rest of the file. Defaults to off (mappings persist to the hosts file).
    pub persist_to_config: Option<bool>,
    /// Reverse-DNS results (positive and negative) held at once
    /// (default: 4096).
    ///
    /// Past the cap the oldest entry is evicted, so a capture touching more
    /// hosts than this — a carrier edge, a peering point, or any long
    /// `--reverse-dns` window — re-looks-up addresses it already resolved. The
    /// symptom is names that flicker rather than an error, because a dropped
    /// lookup only shows as an unresolved address. The worker queue's depth is
    /// derived from this rather than set separately.
    pub dns_cache_entries: Option<u64>,
}

/// Whether `path` names something sipnab can open and read as a file.
///
/// # Errors
/// The open fails, or `path` is a directory.
pub fn readable_file(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::File::open(path)?.metadata()?;
    if meta.is_dir() {
        return Err(std::io::Error::other("is a directory"));
    }
    Ok(())
}

impl NamesConfig {
    /// Reject a `dns_cache_entries` of 0, matching the `--dns-cache-entries`
    /// flag's `range(1..)`. A cap of 0 evicts on every insert, so the
    /// reverse-DNS cache holds about one entry and resolved names flicker; the
    /// flag refuses 0, so the file must too rather than being the lenient way
    /// in. `[names]` was the one config section with no validator wired into
    /// startup, so the file could pass a value the flag already rejects.
    pub fn validate(&self) -> Result<(), crate::Error> {
        if let Some(0) = self.dns_cache_entries {
            return Err(crate::Error::ConfigInvalid(
                "[names] dns_cache_entries must be > 0 (0 evicts on every insert, \
                 holding about one entry)"
                    .into(),
            ));
        }
        // A file that cannot be read used to be skipped without a word.
        if let Some(hf) = &self.hosts_file
            && let Err(e) = readable_file(Path::new(hf))
        {
            return Err(crate::Error::ConfigInvalid(format!(
                "[names] hosts_file {hf:?} cannot be read: {e}"
            )));
        }
        // Each entry used to be warned about and skipped when names were
        // loaded, after startup had already accepted the file.
        for (ip, name) in self.manual.iter().flatten() {
            if ip.parse::<std::net::IpAddr>().is_err() {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[names.manual] key {ip:?} is not an IP address"
                )));
            }
            if !crate::names::is_valid_name(name) {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[names.manual] name {name:?} for {ip} is not a valid name"
                )));
            }
        }
        Ok(())
    }
}

/// TUI theme configuration — semantic color slots.
///
/// Each field accepts a color name (`"red"`, `"cyan"`, `"dark_gray"`) or
/// a hex RGB value (`"#ff8800"`). Unset fields use built-in defaults.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct ThemeConfig {
    /// Terminal background (`Reset` = inherit terminal default).
    pub background: Option<String>,
    /// Default text color.
    pub foreground: Option<String>,
    /// Legacy alias for `selected` (kept for backward compat).
    pub highlight: Option<String>,
    /// Status bar, column headers, endpoint labels.
    pub header: Option<String>,
    /// Selected/highlighted row, cursor, focused item.
    pub selected: Option<String>,
    /// Correlation info, PDD, extended flow labels.
    pub accent: Option<String>,
    /// Positive quality, success states (InCall, Registered).
    pub good: Option<String>,
    /// Medium quality, caution states (Ringing, CANCEL).
    pub warning: Option<String>,
    /// Poor quality, failures, errors.
    pub bad: Option<String>,
    /// Separators, pipes, disabled text, timestamps.
    pub muted: Option<String>,
    /// Widget borders, panel frames.
    pub border: Option<String>,
    /// Status bar background band (kept distinct from the terminal
    /// background so the status line stays visible).
    pub status_bg: Option<String>,
}

/// TUI keybinding overrides.
///
/// Each field accepts a key name: single characters (`"q"`, `"/"`),
/// function keys (`"F1"`–`"F12"`), or special names (`"Esc"`, `"Space"`).
/// Unset fields use built-in defaults.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct KeybindingsConfig {
    /// Quit the application (default: `"q"`).
    pub quit: Option<String>,
    /// Show help overlay (default: `"F1"`).
    pub help: Option<String>,
    /// Open filter dialog (default: `"F7"`).
    pub filter: Option<String>,
    /// Save capture (default: `"F2"`).
    pub save: Option<String>,
    /// Activate search (default: `"/"`).
    pub search: Option<String>,
    /// Open settings popup (default: `"F8"`).
    pub settings: Option<String>,
    /// Pause/resume capture (default: `"p"`).
    pub pause: Option<String>,
    /// Toggle autoscroll (default: `"A"`).
    pub autoscroll: Option<String>,
    /// Toggle extended multi-leg flow (default: `"F4"`).
    pub extended_flow: Option<String>,
    /// Clear all calls (default: `"F5"`).
    pub clear_calls: Option<String>,
    /// Open column selector (default: `"F10"`).
    pub column_selector: Option<String>,
    /// Switch status line 3 between the summary and the full expression of
    /// the F7 dialog's filter (default: `"F"`).
    pub filter_detail: Option<String>,
}

impl ThemeConfig {
    /// Reject a color the TUI cannot parse.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key, for a value
    /// [`parse_color`] refuses. Such a value used to be dropped when the TUI
    /// started, with only a log warning the TUI screen covers, and the
    /// default color kept.
    pub fn validate(&self) -> Result<(), crate::Error> {
        #[cfg(feature = "tui")]
        for (key, value) in [
            ("background", &self.background),
            ("foreground", &self.foreground),
            ("highlight", &self.highlight),
            ("header", &self.header),
            ("selected", &self.selected),
            ("accent", &self.accent),
            ("good", &self.good),
            ("warning", &self.warning),
            ("bad", &self.bad),
            ("muted", &self.muted),
            ("border", &self.border),
            ("status_bg", &self.status_bg),
        ] {
            if let Some(v) = value
                && parse_color(v).is_none()
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[theme] {key} = {v:?} is not a color: give a name (red, \
                     dark_gray, reset, ...) or #rrggbb"
                )));
            }
        }
        Ok(())
    }
}

impl KeybindingsConfig {
    /// Reject a key the TUI cannot parse.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the key, for a value
    /// [`parse_keycode`] refuses. Such a value used to be dropped when the TUI
    /// started, with only a log warning the TUI screen covers, and the
    /// default binding kept.
    pub fn validate(&self) -> Result<(), crate::Error> {
        #[cfg(feature = "tui")]
        for (key, value) in [
            ("quit", &self.quit),
            ("help", &self.help),
            ("filter", &self.filter),
            ("save", &self.save),
            ("search", &self.search),
            ("settings", &self.settings),
            ("pause", &self.pause),
            ("autoscroll", &self.autoscroll),
            ("extended_flow", &self.extended_flow),
            ("clear_calls", &self.clear_calls),
            ("column_selector", &self.column_selector),
            ("filter_detail", &self.filter_detail),
        ] {
            if let Some(v) = value
                && parse_keycode(v).is_none()
            {
                return Err(crate::Error::ConfigInvalid(format!(
                    "[keybindings] {key} = {v:?} is not a key: give one character, \
                     a function key (F1-F12) or a named key (Enter, Esc, Tab, Space, \
                     Backspace)"
                )));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Parse helpers for color and key config values (TUI feature only)
// ---------------------------------------------------------------------------

/// Parse a color name or hex RGB string into a ratatui Color.
///
/// Accepts: `"black"`, `"white"`, `"red"`, `"green"`, `"yellow"`, `"blue"`,
/// `"magenta"`, `"cyan"`, `"gray"`, `"dark_gray"`, `"reset"`, or `"#RRGGBB"`.
/// Names are case-insensitive. Returns `None` for anything unrecognized
/// (the caller keeps its built-in default), logging a `tracing` warning
/// for unknown names.
#[cfg(feature = "tui")]
pub fn parse_color(s: &str) -> Option<ratatui::style::Color> {
    use ratatui::style::Color;
    match s.to_ascii_lowercase().as_str() {
        "black" => Some(Color::Black),
        "white" => Some(Color::White),
        "red" => Some(Color::Red),
        "green" => Some(Color::Green),
        "yellow" => Some(Color::Yellow),
        "blue" => Some(Color::Blue),
        "magenta" => Some(Color::Magenta),
        "cyan" => Some(Color::Cyan),
        // Both spellings, deliberately: this is a value an operator TYPES into
        // a config file, so it is input format rather than prose. The
        // US-English sweep rewrote the second arm and clippy caught it as an
        // unreachable duplicate — which is the only reason a config saying
        // `grey` did not silently stop being understood.
        "gray" | "grey" => Some(Color::Gray),
        "dark_gray" | "dark_grey" | "darkgray" | "darkgrey" => Some(Color::DarkGray),
        "reset" | "default" => Some(Color::Reset),
        // `hex.len()` is a BYTE count, so a 7-byte value can still be
        // non-ASCII (`#` + a 3-byte char + 3 bytes). `is_ascii()` keeps the
        // byte slices below on char boundaries; without it `&hex[1..3]` could
        // land inside a multibyte char and panic on operator-typed input.
        hex if hex.starts_with('#') && hex.len() == 7 && hex.is_ascii() => {
            let r = u8::from_str_radix(&hex[1..3], 16).ok()?;
            let g = u8::from_str_radix(&hex[3..5], 16).ok()?;
            let b = u8::from_str_radix(&hex[5..7], 16).ok()?;
            Some(Color::Rgb(r, g, b))
        }
        _ => {
            tracing::warn!("Unknown color value: {s:?}");
            None
        }
    }
}

/// Parse a key name into a crossterm KeyCode.
///
/// Accepts: single characters (`"q"`, `"/"`), function keys (`"F1"`–`"F12"`),
/// or special names (`"Esc"`, `"Space"`, `"Enter"`, `"Tab"`).
/// Returns `None` for anything unrecognized (the caller keeps its built-in
/// default), logging a `tracing` warning in that case.
#[cfg(feature = "tui")]
pub fn parse_keycode(s: &str) -> Option<crossterm::event::KeyCode> {
    use crossterm::event::KeyCode;
    match s {
        "Esc" | "esc" | "Escape" | "escape" => Some(KeyCode::Esc),
        "Space" | "space" => Some(KeyCode::Char(' ')),
        "Enter" | "enter" | "Return" | "return" => Some(KeyCode::Enter),
        "Tab" | "tab" => Some(KeyCode::Tab),
        "Backspace" | "backspace" => Some(KeyCode::Backspace),
        _ if s.len() == 1 => s.chars().next().map(KeyCode::Char),
        _ if s.starts_with('F') || s.starts_with('f') => s[1..]
            .parse::<u8>()
            .ok()
            .filter(|&n| (1..=12).contains(&n))
            .map(KeyCode::F),
        _ => {
            tracing::warn!("Unknown keybinding value: {s:?}");
            None
        }
    }
}

/// The text of the config file at `path`.
///
/// One reader for every load, so the text a run records is the text it
/// parsed.
///
/// The file decides what sipnab runs (`alert_exec`) and where it writes, so
/// one every user of the host can write is refused, judged on the descriptor
/// that is read. One its group can write is read with a warning: on a host
/// that gives each user a group of their own (umask 002) that group is the
/// owner alone.
///
/// # Errors
/// `crate::Error::ConfigRead` when `path` cannot be read;
/// `crate::Error::ConfigInvalid` when it is a regular file every user can
/// write.
fn read_config_text(path: &Path) -> Result<String, crate::Error> {
    use std::io::Read as _;
    let read_error = |e| crate::Error::ConfigRead {
        path: path.display().to_string(),
        source: e,
    };
    let mut file = std::fs::File::open(path).map_err(read_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata().map_err(read_error)?;
        let mode = meta.permissions().mode() & 0o7777;
        if meta.is_file() && mode & 0o002 != 0 {
            return Err(crate::Error::ConfigInvalid(format!(
                "{}: the config file is world-writable (mode {mode:04o}), so any user of \
                 this host could make sipnab run a command through alert_exec; chmod o-w it",
                path.display()
            )));
        }
        if meta.is_file() && mode & 0o020 != 0 {
            tracing::warn!(
                "{}: the config file is group-writable (mode {mode:04o}), so every member \
                 of its group can make sipnab run a command through alert_exec; chmod g-w \
                 it unless that group is its owner alone",
                path.display()
            );
        }
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(read_error)?;
    Ok(text)
}

/// The path from which a config was loaded.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// The parsed configuration.
    pub config: Config,
    /// The file path the config was loaded from, if any.
    pub source: Option<PathBuf>,
    /// Default-location config files that exist but were not read, because
    /// an earlier one in the search order was. Empty for `--config`,
    /// `$SIPNAB_CONFIG` and `--no-config`, which are choices.
    pub shadowed: Vec<PathBuf>,
    /// The text of `source` exactly as it was read, so a digest of it
    /// describes the bytes this run parsed and not a later edit of the file.
    /// `None` when no file was read.
    pub file_text: Option<String>,
}

impl LoadedConfig {
    /// The defaults, read from no file.
    fn defaults() -> Self {
        Self {
            config: Config::default(),
            source: None,
            shadowed: Vec::new(),
            file_text: None,
        }
    }
}

/// Where this run's config came from: the file it read, and the default-location
/// files that exist but were not read. The two halves of [`LoadedConfig`] a
/// session needs after the [`Config`] itself has been handed on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigOrigin {
    /// The file read, if any.
    pub source: Option<PathBuf>,
    /// Files present but not read; see [`LoadedConfig::shadowed`].
    pub shadowed: Vec<PathBuf>,
}

impl Config {
    /// Turn on every `allow_http` key, as `--allow-http` does: plain HTTP to
    /// this machine for each destination of the run.
    pub fn allow_http_everywhere(&mut self) {
        self.fleet.allow_http = Some(true);
        self.vcon_forward.allow_http = Some(true);
        self.vcon_fetch.allow_http = Some(true);
        for service in &mut self.vcon.enrich {
            service.allow_http = Some(true);
        }
    }

    /// Reject a path-valued key set to the empty string.
    ///
    /// Each flag paired with one of these keys refuses an empty path, and an
    /// empty path names no file: an empty `[journal] dir` would journal into
    /// whatever directory sipnab was started from.
    ///
    /// # Errors
    /// `crate::Error::ConfigInvalid`, naming the first such key.
    pub fn validate_paths(&self) -> Result<(), crate::Error> {
        let keys: [(&str, Option<&Path>); 41] = [
            ("[hep] tls_ca", self.hep.tls_ca.as_deref()),
            ("[hep] tls_extra_ca", self.hep.tls_extra_ca.as_deref()),
            ("[hep] tls_cert", self.hep.tls_cert.as_deref()),
            ("[hep] tls_key", self.hep.tls_key.as_deref()),
            (
                "[api] tls_cert",
                self.api.tls_cert.as_deref().map(Path::new),
            ),
            ("[api] tls_key", self.api.tls_key.as_deref().map(Path::new)),
            (
                "[mcp] tls_cert",
                self.mcp.tls_cert.as_deref().map(Path::new),
            ),
            ("[mcp] tls_key", self.mcp.tls_key.as_deref().map(Path::new)),
            (
                "[api] tls_client_ca",
                self.api.tls_client_ca.as_deref().map(Path::new),
            ),
            (
                "[mcp] tls_client_ca",
                self.mcp.tls_client_ca.as_deref().map(Path::new),
            ),
            (
                "[metrics] tls_cert",
                self.metrics.tls_cert.as_deref().map(Path::new),
            ),
            (
                "[metrics] tls_key",
                self.metrics.tls_key.as_deref().map(Path::new),
            ),
            ("[journal] dir", self.journal.dir.as_deref()),
            ("[tfps] ctl", self.tfps.ctl.as_deref()),
            ("[tfps] db", self.tfps.db.as_deref()),
            ("[crash] report_dir", self.crash.report_dir.as_deref()),
            ("[g729] tables", self.g729.tables.as_deref()),
            (
                "[vcon_forward] auth_file",
                self.vcon_forward.auth_file.as_deref(),
            ),
            ("[vcon_forward] ca", self.vcon_forward.ca.as_deref()),
            (
                "[vcon_forward] extra_ca",
                self.vcon_forward.extra_ca.as_deref(),
            ),
            (
                "[vcon_forward] client_cert",
                self.vcon_forward.client_cert.as_deref(),
            ),
            (
                "[vcon_forward] client_key",
                self.vcon_forward.client_key.as_deref(),
            ),
            (
                "[vcon_forward] scitt_auth_file",
                self.vcon_forward.scitt_auth_file.as_deref(),
            ),
            (
                "[vcon_forward] scitt_ca",
                self.vcon_forward.scitt_ca.as_deref(),
            ),
            (
                "[vcon_forward] scitt_sign_key",
                self.vcon_forward.scitt_sign_key.as_deref(),
            ),
            (
                "[vcon_forward] scitt_sign_cert",
                self.vcon_forward.scitt_sign_cert.as_deref(),
            ),
            ("[vcon_forward] done", self.vcon_forward.done.as_deref()),
            ("[vcon_forward] failed", self.vcon_forward.failed.as_deref()),
            (
                "[vcon_fetch] auth_file",
                self.vcon_fetch.auth_file.as_deref(),
            ),
            ("[vcon_fetch] ca", self.vcon_fetch.ca.as_deref()),
            ("[vcon_fetch] extra_ca", self.vcon_fetch.extra_ca.as_deref()),
            (
                "[vcon_fetch] client_cert",
                self.vcon_fetch.client_cert.as_deref(),
            ),
            (
                "[vcon_fetch] client_key",
                self.vcon_fetch.client_key.as_deref(),
            ),
            (
                "[vcon_fetch] decrypt_key",
                self.vcon_fetch.decrypt_key.as_deref(),
            ),
            (
                "[vcon_fetch] signer_ca",
                self.vcon_fetch.signer_ca.as_deref(),
            ),
            ("[vcon_input] key", self.vcon_input.key.as_deref()),
            (
                "[vcon_input] signer_ca",
                self.vcon_input.signer_ca.as_deref(),
            ),
            ("[vcon_input] x5u_ca", self.vcon_input.x5u_ca.as_deref()),
            (
                "[vcon] encrypt_to",
                self.vcon
                    .encrypt_to
                    .as_ref()
                    .and_then(|list| list.paths().iter().find(|p| p.as_os_str().is_empty()))
                    .map(std::path::PathBuf::as_path),
            ),
            ("[vcon] sign_key", self.vcon.sign_key.as_deref()),
            ("[vcon] sign_cert", self.vcon.sign_cert.as_deref()),
        ];
        for (key, value) in keys {
            if value.is_some_and(|p| p.as_os_str().is_empty()) {
                return Err(crate::Error::ConfigInvalid(format!(
                    "{key} is empty; give a path, or remove the key for the default"
                )));
            }
        }
        Ok(())
    }

    /// Load configuration from the first available source.
    ///
    /// Search order:
    /// 1. `explicit_path` (from `--config`) — must exist, errors if missing
    /// 2. `$SIPNAB_CONFIG` environment variable — must exist, errors if missing
    /// 3. `~/.config/sipnab/sipnab.toml`
    /// 4. `~/.sipnabrc`
    /// 5. `/etc/sipnab/sipnab.toml`
    ///
    /// If `skip_default` is true (from `--no-config`), returns defaults
    /// without searching any files.
    ///
    /// # Arguments
    /// * `explicit_path` - path from `--config`; when set it must exist.
    /// * `skip_default` - `--no-config`: skip all file searching.
    ///
    /// # Returns
    /// The parsed `Config` plus the path it came from (`source: None`
    /// when defaults were used).
    ///
    /// # Errors
    /// The path of `--config` or `$SIPNAB_CONFIG` does not exist, or whichever
    /// file was found cannot be read or parsed as TOML.
    ///
    /// # Side effects
    /// Reads `$SIPNAB_CONFIG` and `$HOME`, probes candidate paths on the
    /// filesystem, reads the chosen file, and emits `tracing` debug lines
    /// about the search; unknown keys in the file are warned about.
    pub fn load(
        explicit_path: Option<&str>,
        skip_default: bool,
    ) -> Result<LoadedConfig, crate::Error> {
        if skip_default {
            tracing::debug!("Config loading skipped (--no-config)");
            return Ok(LoadedConfig::defaults());
        }

        // 1. Explicit path — must exist
        if let Some(path) = explicit_path {
            return Self::load_explicit(PathBuf::from(path));
        }

        // 2. $SIPNAB_CONFIG
        if let Some(loaded) = Self::load_from_env(std::env::var("SIPNAB_CONFIG").ok())? {
            return Ok(loaded);
        }

        // 3-5. Default locations
        Self::load_default_location(&default_config_paths())
    }

    /// Load the file `--config` named, which must exist.
    ///
    /// # Errors
    /// `crate::Error::ConfigNotFound` when `p` does not exist; otherwise as
    /// for `load_file`.
    fn load_explicit(p: PathBuf) -> Result<LoadedConfig, crate::Error> {
        if !p.exists() {
            return Err(crate::Error::ConfigNotFound {
                path: p.display().to_string(),
            });
        }
        Self::load_unshadowed(p)
    }

    /// Load the file `$SIPNAB_CONFIG` names, given as `env_path`. `Ok(None)`
    /// when the variable is unset or empty, so the search continues.
    ///
    /// The file must exist, as one `--config` names must: the operator chose
    /// it, and running with the defaults instead looks like a run that read it.
    ///
    /// # Errors
    /// `crate::Error::ConfigNotFound` when the file does not exist; otherwise
    /// as for `load_file`.
    fn load_from_env(env_path: Option<String>) -> Result<Option<LoadedConfig>, crate::Error> {
        let Some(env_path) = env_path.filter(|path| !path.is_empty()) else {
            return Ok(None);
        };
        let p = PathBuf::from(&env_path);
        if !p.exists() {
            return Err(crate::Error::ConfigNotFound {
                path: format!("{env_path} (named by $SIPNAB_CONFIG)"),
            });
        }
        Self::load_unshadowed(p).map(Some)
    }

    /// Load the first of `candidates` that exists, warning about any later
    /// one it shadows; the defaults when none exists.
    ///
    /// # Errors
    /// As for `load_file`.
    fn load_default_location(candidates: &[PathBuf]) -> Result<LoadedConfig, crate::Error> {
        let (used, shadowed) = pick_config(candidates, Path::exists);
        let Some(p) = used else {
            tracing::debug!("No config file found, using defaults");
            return Ok(LoadedConfig::defaults());
        };
        let (config, text) = Self::load_file(&p)?;
        if !shadowed.is_empty() {
            tracing::warn!("{}", shadowing_note(&p, &shadowed));
        }
        Ok(LoadedConfig {
            config,
            source: Some(p),
            shadowed,
            file_text: Some(text),
        })
    }

    /// Load `p` as a source that shadows nothing: one named by `--config`
    /// or `$SIPNAB_CONFIG`.
    ///
    /// # Errors
    /// As for `load_file`.
    fn load_unshadowed(p: PathBuf) -> Result<LoadedConfig, crate::Error> {
        let (config, text) = Self::load_file(&p)?;
        Ok(LoadedConfig {
            config,
            source: Some(p),
            shadowed: Vec::new(),
            file_text: Some(text),
        })
    }

    /// Keys in `content` that sipnab does not recognize.
    ///
    /// Deserialization is deliberately lenient — an unknown key is ignored so
    /// a config written for a newer version still starts — and the loader only
    /// `warn!`s about them. That leniency is right for a running binary and
    /// wrong for anything checking a config is correct, because "loaded
    /// without error" and "did what it says" are not the same claim: a sample
    /// with `devise` for `device` loads fine and configures nothing.
    ///
    /// This exposes the signal the loader already computes so a caller — the
    /// documented-sample gate, or an operator validating a file — can tell
    /// those two apart.
    ///
    /// # Errors
    /// `content` is not valid TOML.
    pub fn unknown_keys(content: &str) -> Result<Vec<String>, crate::Error> {
        let mut value: toml::Value =
            toml::from_str(content).map_err(|e| crate::Error::ConfigParse {
                path: "<inline>".to_string(),
                source: toml_error(content, e),
            })?;
        // An old name of a renamed key is read, so it is not unknown.
        migrate_aliases(&mut value, KEY_ALIASES);
        Ok(collect_unknown_keys(&value))
    }

    /// Every key a file may set, as `section.key`, sorted. A section whose
    /// keys are the operator's own names (`[filters]`) is listed as
    /// `section`. tests/contract_snapshot_test.rs writes the configuration
    /// snapshot from this list.
    #[must_use]
    pub fn known_key_paths() -> Vec<String> {
        let known = known_keys();
        let mut out: Vec<String> = known
            .get("")
            .map(|sections| sections.iter())
            .into_iter()
            .flatten()
            .flat_map(|section| match known.get(section) {
                Some(keys) => keys.iter().map(|key| format!("{section}.{key}")).collect(),
                None => vec![(*section).to_string()],
            })
            .collect();
        out.sort();
        out
    }

    /// Load and parse a single config file.
    ///
    /// Parses TOML into a generic `toml::Value` first, walks the keys against
    /// the known valid set (warning on unknowns), then deserializes leniently
    /// into `Config`.
    ///
    /// # Errors
    /// `crate::Error::ConfigRead` when the file cannot be read;
    /// `crate::Error::ConfigParse` when it is not valid TOML.
    ///
    /// # Side effects
    /// Reads `path` from the filesystem; unknown keys are logged as
    /// warnings via `parse_toml_with_env`.
    fn load_file(path: &Path) -> Result<(Config, String), crate::Error> {
        let content = read_config_text(path)?;
        let config =
            Self::parse_toml_with_env(&content, Some(path), &|name| std::env::var(name).ok())?;
        Ok((config, content))
    }

    /// `load_file`, with the environment supplied rather than read.
    ///
    /// (`load_file` itself is private, so it is named rather than linked: an
    /// intra-doc link from a public item to a private one resolves to nothing
    /// in the published docs, and `-D rustdoc::private-intra-doc-links`
    /// refuses it.)
    ///
    /// Public because a documented config sample is only loadable in the
    /// environment it was written for. `docs/config-reference.md` shows
    /// `report_dir = "/home/${SUDO_USER}/sipnab"`, which is correct for the
    /// `sudo` invocation it documents and refuses to load anywhere else — so
    /// the gate that proves every documented sample loads has to supply that
    /// environment rather than inherit the test runner's.
    ///
    /// The alternative was for that gate to write `SUDO_USER` into the process
    /// environment, which is shared mutable state a parallel test run cannot
    /// safely touch.
    ///
    /// # Errors
    /// `crate::Error::ConfigRead` when `path` cannot be read;
    /// `crate::Error::ConfigParse` when its contents are not valid TOML or do
    /// not deserialize; `crate::Error::ConfigInvalid`, naming the setting,
    /// when a `${NAME}` cannot be expanded.
    pub fn load_file_with_env(
        path: &Path,
        lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Config, crate::Error> {
        let content = read_config_text(path)?;
        Self::parse_toml_with_env(&content, Some(path), lookup)
    }

    /// Parse TOML content, warn about unknown keys, and deserialize leniently.
    ///
    /// Separated from `load_file` so unit tests can call it without a real
    /// file. `path` is used only for error/annotation display (`<inline>`
    /// when `None`).
    ///
    /// # Errors
    /// `crate::Error::ConfigParse` when `content` is not valid TOML or does
    /// not deserialize into `Config`.
    ///
    /// # Side effects
    /// Emits a `tracing` warning per unknown key.
    /// Parse TOML content, expand `${NAME}`, warn about unknown keys, and
    /// deserialize leniently.
    ///
    /// The environment is an argument rather than a `std::env::var` call
    /// inside the walker. `${NAME}` expansion is the only part of loading a
    /// config that depends on it, and the environment is shared mutable state
    /// a parallel test run cannot safely write — so both halves of every
    /// expansion rule are driven from tests that touch nothing outside
    /// themselves, and `the_default_loader_reads_the_real_environment` is what
    /// keeps the production path from being wired to a stub.
    ///
    /// # Errors
    /// `crate::Error::ConfigParse` when `content` is not valid TOML or does
    /// not deserialize into `Config`; `crate::Error::ConfigInvalid`, naming
    /// the setting, when a `${NAME}` cannot be expanded.
    fn parse_toml_with_env(
        content: &str,
        path: Option<&Path>,
        lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Config, crate::Error> {
        Self::parse_toml_with_aliases(content, path, lookup, KEY_ALIASES)
    }

    /// `parse_toml_with_env` with the renamed keys supplied, so a test can
    /// read a rename the table does not hold yet.
    fn parse_toml_with_aliases(
        content: &str,
        path: Option<&Path>,
        lookup: &dyn Fn(&str) -> Option<String>,
        aliases: &[KeyAlias],
    ) -> Result<Config, crate::Error> {
        let display = path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<inline>".to_string());

        // Parse into a generic TOML value to walk keys. Use `from_str` (full
        // document) rather than `str::parse`, which in toml 1.x parses a single
        // value expression (so `[capture]` would be read as an array).
        let mut value: toml::Value =
            toml::from_str(content).map_err(|e| crate::Error::ConfigParse {
                path: display.clone(),
                source: toml_error(content, e),
            })?;

        for warning in migrate_aliases(&mut value, aliases) {
            tracing::warn!("{warning}");
        }
        warn_unknown_keys(&value);

        // Expanded BEFORE deserialization, so every string-valued setting is
        // covered by one rule rather than by whichever fields somebody
        // remembered to handle. Deserialization then sees the same shapes it
        // always did.
        expand_env_in_value(&mut value, lookup)
            .map_err(|e| crate::Error::ConfigInvalid(format!("{display}: {e}")))?;
        refuse_text_for_a_file(&value)
            .map_err(|e| crate::Error::ConfigInvalid(format!("{display}: {e}")))?;

        // Deserialize leniently into Config from the already-parsed value
        // rather than re-parsing the string a second time.
        value.try_into().map_err(|e| crate::Error::ConfigParse {
            path: display,
            source: toml_error(content, e),
        })
    }

    /// Dump the effective configuration as TOML.
    ///
    /// Used by `--dump-config` to show what sipnab would use.
    ///
    /// # Errors
    /// `crate::Error::ConfigSerialize` when TOML serialization fails.
    pub fn dump(&self) -> Result<String, crate::Error> {
        toml::to_string_pretty(self).map_err(|e| crate::Error::ConfigSerialize(e.to_string()))
    }
}

/// Whether the configuration key `key` names a file or a directory.
fn names_a_file(key: &str) -> bool {
    const ENDS: [&str; 5] = ["_file", "_key", "_cert", "_ca", "_dir"];
    const WHOLE: [&str; 9] = [
        "key", "ca", "cert", "dir", "db", "ctl", "tables", "done", "failed",
    ];
    WHOLE.contains(&key) || ENDS.iter().any(|end| key.ends_with(end))
}

/// Refuse a key that names a file and holds the text of one: a key, a
/// certificate or a token itself. The message names the key, as every refusal
/// of a value does. The tables whose keys the operator chooses (`[filters]`,
/// `[names.manual]`) are not read.
///
/// # Errors
///
/// The key, and nothing of its value.
pub(crate) fn refuse_text_for_a_file(value: &toml::Value) -> Result<(), String> {
    fn walk(value: &toml::Value, path: &str, key: &str) -> Result<(), String> {
        match value {
            toml::Value::Table(table) => table.iter().try_for_each(|(key, value)| {
                let dot = if path.is_empty() { "" } else { "." };
                let path = format!("{path}{dot}{key}");
                if matches!(path.as_str(), "filters" | "names.manual") {
                    return Ok(());
                }
                walk(value, &path, key)
            }),
            toml::Value::Array(values) => values.iter().try_for_each(|v| walk(v, path, key)),
            toml::Value::String(text)
                if names_a_file(key) && crate::own_text::is_no_file_name(text.as_bytes()) =>
            {
                Err(format!(
                    "`{path}` takes the name of a file, and holds the text of one or a \
                     token"
                ))
            }
            _ => Ok(()),
        }
    }
    walk(value, "", "")
}

/// What is wrong with the TOML text `input`: the line and the column of
/// `span`, and `message` with "a string" for each string it quotes.
fn toml_problem(input: &str, span: Option<std::ops::Range<usize>>, message: &str) -> String {
    let place = span
        .and_then(|span| input.get(..span.start))
        .map_or_else(String::new, |before| {
            let line = before.matches('\n').count() + 1;
            let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
            format!("line {line}, column {column}: ")
        });
    // serde quotes the value it found as `string "..."`, escaped.
    let mut said = String::new();
    let mut rest = message;
    while let Some((before, quoted)) = rest.split_once("string \"") {
        said.push_str(before);
        said.push_str("a string");
        let mut escaped = false;
        let end = quoted.find(|c: char| {
            let closes = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            closes
        });
        rest = end.map_or("", |end| &quoted[end + 1..]);
    }
    format!("{place}{said}{rest}")
}

/// `e`, an error in the TOML text `input`, as an error that names the line,
/// the column and the key ([`toml_problem`]): one form for every TOML file.
pub(crate) fn toml_error(input: &str, mut e: toml::de::Error) -> toml::de::Error {
    use serde::de::Error as _;
    // Without its input the error adds the key instead of the line.
    let span = e.span();
    e.set_input(None);
    let said = e.to_string().trim_end().replace('\n', " ");
    toml::de::Error::custom(toml_problem(input, span, &said))
}

/// Read the text of a sipnabrc document that a save adds to.
///
/// # Errors
///
/// `crate::Error::ConfigInvalid` when it is not valid TOML.
fn sipnabrc_document(existing: &str) -> Result<toml_edit::DocumentMut, crate::Error> {
    existing.parse().map_err(|e: toml_edit::TomlError| {
        let e = toml_problem(existing, e.span(), e.message());
        crate::Error::ConfigInvalid(format!("sipnabrc is not valid TOML: {e}"))
    })
}

/// Surgically update the `[names.manual]` table of a sipnabrc document.
///
/// Parses `existing` (the current file contents; may be empty), replaces the
/// `[names.manual]` table with `entries` (IP string → name), and returns the
/// new document text with all comments, key ordering, and other sections
/// preserved. The previous manual mappings are fully replaced so deletions
/// propagate.
///
/// IP keys are emitted as quoted strings because they contain `.`/`:`, which
/// would otherwise be parsed as dotted (nested) keys.
///
/// # Errors
/// `crate::Error::ConfigInvalid` when `existing` is not valid TOML or
/// `[names]` exists but is not a table. Pure — no filesystem access.
pub fn upsert_manual_mappings(
    existing: &str,
    entries: &[(String, String)],
) -> Result<String, crate::Error> {
    use toml_edit::{Item, Table, value};

    let mut doc = sipnabrc_document(existing)?;

    // Ensure [names] exists and is a table.
    if doc.get("names").is_none() {
        doc["names"] = Item::Table(Table::new());
    }
    let names = doc["names"]
        .as_table_mut()
        .ok_or_else(|| crate::Error::ConfigInvalid("[names] is not a table".into()))?;

    // Rebuild the manual sub-table from scratch so removed mappings disappear.
    let mut manual = Table::new();
    for (ip, name) in entries {
        manual[ip.as_str()] = value(name.as_str());
    }
    names["manual"] = Item::Table(manual);

    Ok(doc.to_string())
}

/// Surgically set `[display] visible_columns` in a sipnabrc document.
///
/// Parses `existing` (may be empty), writes `columns` (ordered column labels)
/// as `[display] visible_columns`, and returns the new document text with all
/// comments, key ordering, and other sections preserved. The previous value is
/// fully replaced.
///
/// # Errors
/// `crate::Error::ConfigInvalid` when `existing` is not valid TOML or
/// `[display]` exists but is not a table. Pure — no filesystem access.
pub fn upsert_display_columns(existing: &str, columns: &[String]) -> Result<String, crate::Error> {
    use toml_edit::{Array, Item, Table, value};

    let mut doc = sipnabrc_document(existing)?;

    if doc.get("display").is_none() {
        doc["display"] = Item::Table(Table::new());
    }
    let display = doc["display"]
        .as_table_mut()
        .ok_or_else(|| crate::Error::ConfigInvalid("[display] is not a table".into()))?;

    let mut arr = Array::new();
    for c in columns {
        arr.push(c.as_str());
    }
    display["visible_columns"] = value(arr);

    Ok(doc.to_string())
}

/// Add `name = "definition"` to the `[filters]` table of a sipnabrc document.
///
/// Parses `existing` (may be empty), creates `[filters]` when the document
/// has none, and returns the new text with every comment, key order and
/// other section kept. An inline `filters = { ... }` table is extended in
/// place. Pure: no filesystem access.
///
/// # Errors
/// `crate::Error::ConfigInvalid` when `existing` is not valid TOML, when
/// `filters` exists but is not a table, or when `[filters]` already holds
/// `name`: a save never replaces an entry the operator wrote.
pub fn upsert_named_filter(
    existing: &str,
    name: &str,
    definition: &str,
) -> Result<String, crate::Error> {
    use toml_edit::{Item, Table, value};

    let mut doc = sipnabrc_document(existing)?;
    if doc.get("filters").is_none() {
        doc["filters"] = Item::Table(Table::new());
    }
    let filters = doc["filters"]
        .as_table_like_mut()
        .ok_or_else(|| crate::Error::ConfigInvalid("[filters] is not a table".into()))?;
    if filters.contains_key(name) {
        return Err(crate::Error::ConfigInvalid(format!(
            "[filters] already defines '{name}'; choose another name, or edit \
             that entry in the config file"
        )));
    }
    filters.insert(name, value(definition));
    Ok(doc.to_string())
}

/// What an operator can do when a save from the terminal UI cannot write its
/// config file. Every such message ends with it.
pub const SAVE_ADVICE: &str = "To save, run with `--config <writable file>` or set \
     `$SIPNAB_CONFIG`, or fix the permissions";

/// The `[filters]` entry line for `name` and `definition`, as
/// [`upsert_named_filter`] writes it into a file: `name = "definition"`,
/// quoted by `toml_edit`. Shown, and copied, when a name could not be saved.
///
/// # Errors
/// As [`upsert_named_filter`] on an empty document.
pub fn named_filter_entry_line(name: &str, definition: &str) -> Result<String, crate::Error> {
    let doc = upsert_named_filter("", name, definition)?;
    // The document is the `[filters]` header and the entry; a definition
    // with a line break makes the entry a multi-line string, kept whole.
    Ok(doc
        .split_once('\n')
        .map_or(doc.as_str(), |(_, entry)| entry)
        .trim_end()
        .to_owned())
}

/// `e` without the path context a wrapper added: `tempfile` wraps its OS
/// error with the temp file's path (and drops the OS number), and a
/// message must not name a temp file that was never made. Such an error
/// keeps its kind.
fn without_temp_path(e: std::io::Error) -> std::io::Error {
    match e.raw_os_error() {
        Some(n) => std::io::Error::from_raw_os_error(n),
        None if e.get_ref().is_some() => std::io::Error::from(e.kind()),
        None => e,
    }
}

/// The error for an I/O failure of a TUI save at `step` (`read`, `create` or
/// `write`) of `path`: [`crate::Error::ConfigUnwritable`] when the cause is
/// permission or a read-only file system, which choosing another file or
/// fixing the mode cures; else an ordinary refusal naming step and path.
///
/// The OS error is rebuilt from its number when it has one, so a message
/// does not name the temp file the failed write would have made.
fn save_io_error(step: &'static str, path: &Path, e: std::io::Error) -> crate::Error {
    let e = without_temp_path(e);
    match e.kind() {
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem => {
            crate::Error::ConfigUnwritable {
                action: step,
                path: path.display().to_string(),
                source: e,
            }
        }
        // The read step reports its other failures itself
        // ([`read_existing_sipnabrc`]), so only these two steps reach here.
        _ if step == "create" => {
            crate::Error::ConfigInvalid(format!("create {}: {e}", path.display()))
        }
        _ => crate::Error::ConfigInvalid(format!("write {}: {e}", path.display())),
    }
}

/// The one path every save from the terminal UI takes: read the file (only
/// a missing one counts as empty), apply `update` to its text, create the
/// parent directory, refuse a file this process may not write, then write
/// atomically.
///
/// The writability check exists because the atomic write is a rename: a
/// directory this user may write lets the rename replace a file the user
/// may not write (read-only, or another user's), silently. A regular file
/// at `path`, or the file a symlink there points to, must open for writing;
/// nothing is written through that open. A re-read catches a name another
/// session saved before this read; a write by another process between the
/// read and the rename is still lost (the rename replaces it).
///
/// # Errors
/// As [`read_existing_sipnabrc`] and `update`; a directory that cannot be
/// created, a file that may not be written, or a failed write (see
/// [`save_io_error`]). On every error the file is unchanged and no temp
/// file is left.
fn update_sipnabrc_file(
    path: &Path,
    update: impl FnOnce(&str) -> Result<String, crate::Error>,
) -> Result<(), crate::Error> {
    let existing = read_existing_sipnabrc(path)?;
    let updated = update(&existing)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| save_io_error("create", parent, e))?;
    }
    if std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| save_io_error("write", path, e))?;
    }
    write_sipnabrc_atomic(path, &updated)
}

/// Add one `[filters]` entry to the sipnabrc at `path`, keeping the rest of
/// the file (see [`upsert_named_filter`]). Creates the file and its parent
/// directory when needed.
///
/// # Errors
/// The file cannot be read (only a MISSING file counts as empty), it is not
/// valid TOML, `[filters]` already holds `name`, the parent directory cannot
/// be created, or the write fails. On every error the file is unchanged.
///
/// # Side effects
/// Reads `path`, creates its parent directory, and rewrites the file
/// atomically (temp-in-dir + rename in native builds).
pub fn write_named_filter_file(
    path: &Path,
    name: &str,
    definition: &str,
) -> Result<(), crate::Error> {
    update_sipnabrc_file(path, |existing| {
        upsert_named_filter(existing, name, definition)
    })
}

/// Write `contents` to the sipnabrc at `path` atomically (native builds) so an
/// interrupted or failing write never truncates the operator's existing config,
/// and a symlink at `path` is replaced rather than followed onto a victim file.
///
/// Uses [`crate::capture::atomic::write_atomic`] (temp file in the same
/// directory + `rename`, which replaces a symlink at the target rather than
/// following it — CWE-59/CWE-377). That helper depends on `tempfile` (a
/// `native` dep); non-native builds, which have no config-writing entry point,
/// fall back to a plain write.
fn write_sipnabrc_atomic(path: &Path, contents: &str) -> Result<(), crate::Error> {
    let result = {
        #[cfg(feature = "native")]
        {
            crate::capture::atomic::write_atomic(path, |w| {
                std::io::Write::write_all(w, contents.as_bytes())
            })
        }
        #[cfg(not(feature = "native"))]
        {
            std::fs::write(path, contents)
        }
    };
    result.map_err(|e| save_io_error("write", path, e))
}

/// Read an existing sipnabrc for a surgical update, or an empty string when
/// there is genuinely no file yet.
///
/// **Only `NotFound` means empty.** Every other failure -- permission denied,
/// invalid UTF-8, a directory where a file was expected, transient I/O -- is
/// reported. `unwrap_or_default()` here turned all of them into an empty
/// string, which the caller then merged one section into and wrote atomically:
/// saving TUI columns could erase every unrelated setting, and the atomic
/// write committed that erasure faithfully. Losing a config cleanly is still
/// losing it.
fn read_existing_sipnabrc(path: &Path) -> Result<String, crate::Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        // Permission: nothing is written, and the save can name the cure.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(save_io_error("read", path, e))
        }
        Err(e) => Err(crate::Error::ConfigInvalid(format!(
            "read {}: {e}. Refusing to save, because writing what was merged \
             into an empty file would replace the existing configuration",
            path.display()
        ))),
    }
}

/// Write the current visible column layout into `[display] visible_columns` of
/// the sipnabrc at `path`, preserving the rest of the file (see
/// [`upsert_display_columns`]). Creates the file and parent directory if needed.
///
/// # Errors
/// The existing file is invalid TOML, the parent directory cannot be
/// created, or the write fails.
///
/// # Side effects
/// Reads `path` (only a MISSING file is treated as empty; an unreadable one
/// is an error and nothing is written), creates its parent
/// directory, and rewrites the file atomically (temp-in-dir + rename via
/// [`crate::capture::atomic::write_atomic`] in native builds).
pub fn write_display_columns_file(path: &Path, columns: &[String]) -> Result<(), crate::Error> {
    update_sipnabrc_file(path, |existing| upsert_display_columns(existing, columns))
}

/// The user's config file: `$XDG_CONFIG_HOME/sipnab/sipnab.toml`, else
/// `~/.config/sipnab/sipnab.toml`.
///
/// Per the XDG Base Directory specification an empty `$XDG_CONFIG_HOME` counts
/// as unset and a relative one is invalid and ignored. `None` when neither
/// location can be named.
pub fn user_config_file(home: Option<&Path>, xdg: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let xdg = xdg.map(Path::new).filter(|p| p.is_absolute());
    match (xdg, home) {
        (Some(x), _) => Some(x.join("sipnab").join("sipnab.toml")),
        (None, Some(h)) => Some(h.join(".config").join("sipnab").join("sipnab.toml")),
        (None, None) => None,
    }
}

/// Items 3-5 of the search order, given `$HOME` and `$XDG_CONFIG_HOME`: the
/// user file, `~/.sipnabrc`, then [`SYSTEM_CONFIG_PATH`]. Pure, so every
/// combination of the two variables can be tested without touching the
/// process environment.
pub fn config_search_paths(home: Option<&Path>, xdg: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = user_config_file(home, xdg).into_iter().collect();
    if let Some(h) = home {
        paths.push(h.join(".sipnabrc"));
    }
    paths.push(PathBuf::from(SYSTEM_CONFIG_PATH));
    paths
}

/// The first of `candidates` that exists, and every later one that ALSO
/// exists: files that are present and will not be read.
pub fn pick_config(
    candidates: &[PathBuf],
    exists: impl Fn(&Path) -> bool,
) -> (Option<PathBuf>, Vec<PathBuf>) {
    let mut present = candidates.iter().filter(|p| exists(p)).cloned();
    let used = present.next();
    (used, present.collect())
}

/// The startup notice for a load: the [`shadowing_note`] when it read one
/// default file and others were present, else `None`.
pub fn config_notice(source: Option<&Path>, shadowed: &[PathBuf]) -> Option<String> {
    match source {
        Some(used) if !shadowed.is_empty() => Some(shadowing_note(used, shadowed)),
        _ => None,
    }
}

/// The sentence a run owes the operator when more than one default config file
/// exists: only the first is read, which is otherwise easy to miss when a
/// setting in the second "does nothing".
pub fn shadowing_note(used: &Path, ignored: &[PathBuf]) -> String {
    let list: Vec<String> = ignored.iter().map(|p| p.display().to_string()).collect();
    format!(
        "Reading {}. Also present and NOT read: {}. sipnab reads only the first \
         config file it finds; merge them or remove the ones you do not want.",
        used.display(),
        list.join(", ")
    )
}

/// Return the default config file search paths (items 3-5 of the search
/// order): the two `$HOME`-relative locations (omitted when `$HOME` is
/// unset), then `/etc/sipnab/sipnab.toml`. Reads `$HOME`; does not probe
/// the filesystem.
fn default_config_paths() -> Vec<PathBuf> {
    config_search_paths(
        home_dir().as_deref(),
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
    )
}

/// Get the user's home directory from `$HOME`, or `None` when unset.
fn home_dir() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

/// The system-wide config file, the last place [`Config::load`] looks.
pub const SYSTEM_CONFIG_PATH: &str = "/etc/sipnab/sipnab.toml";

/// Where a save from the terminal UI writes (the F10 column layout, and name
/// edits under `[names] persist_to_config`), given the file this run loaded
/// and the user config file ([`default_user_config_path`]).
///
/// The file the run loaded, whichever of the search order it was: writing
/// anywhere else creates a file the NEXT run may load instead. A save used to
/// go to `~/.config/sipnab/sipnab.toml` always, which sits ahead of
/// `~/.sipnabrc` in the search order, so one saved layout made every later run
/// ignore the rest of a `~/.sipnabrc`; and under `--config` or
/// `$SIPNAB_CONFIG` the save landed in a file the run never read. With no file
/// loaded, the user file is created.
///
/// # Errors
/// A sentence for the status line when no file may be written: the run loaded
/// [`SYSTEM_CONFIG_PATH`] (a user file would shadow every setting in it, and a
/// user should not be editing it in place), or nothing was loaded and `$HOME`
/// is unset.
pub fn save_target(loaded: Option<&Path>, user_file: Option<&Path>) -> Result<PathBuf, String> {
    match loaded {
        Some(p) if p == Path::new(SYSTEM_CONFIG_PATH) => Err(format!(
            "not saved: the settings in use come from {SYSTEM_CONFIG_PATH}, and a \
             user file would hide every setting in it. Copy it to \
             ~/.config/sipnab/sipnab.toml to save from the terminal UI"
        )),
        Some(p) => Ok(p.to_path_buf()),
        None => user_file.map(Path::to_path_buf).ok_or_else(|| {
            "not saved: no config file was loaded, and with $XDG_CONFIG_HOME and $HOME \
             unset there is no user config file to create"
                .to_string()
        }),
    }
}

/// The user's preferred sipnabrc path (`~/.config/sipnab/sipnab.toml`), used as
/// the write target when persisting name mappings into the config.
/// `None` when `$HOME` is unset.
pub fn default_user_config_path() -> Option<PathBuf> {
    user_config_file(
        home_dir().as_deref(),
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
    )
}

/// The file the terminal UI saves into in a run started with `--config
/// explicit` and, with `skip_default`, `--no-config`: [`save_target`] of the
/// file [`Config::load`] reads for them. `None` when no file may be written.
/// Reads the environment and looks for the files.
pub fn tui_save_file(explicit: Option<&str>, skip_default: bool) -> Option<PathBuf> {
    let loaded = if skip_default {
        None
    } else {
        explicit
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("SIPNAB_CONFIG")
                    .map(PathBuf::from)
                    .filter(|p| p.exists())
            })
            .or_else(|| pick_config(&default_config_paths(), Path::exists).0)
    };
    save_target(loaded.as_deref(), default_user_config_path().as_deref()).ok()
}

/// Write the current manual name mappings into the `[names.manual]` table of the
/// sipnabrc at `path`, preserving the rest of the file (see
/// [`upsert_manual_mappings`]). Creates the file and parent directory if needed.
///
/// # Errors
/// The existing file is invalid TOML, the parent directory cannot be
/// created, or the write fails.
///
/// # Side effects
/// Reads `path` (only a MISSING file is treated as empty; an unreadable one
/// is an error and nothing is written), creates its parent
/// directory, and rewrites the file atomically (temp-in-dir + rename via
/// [`crate::capture::atomic::write_atomic`] in native builds).
pub fn write_manual_mappings_file(
    path: &Path,
    entries: &[(String, String)],
) -> Result<(), crate::Error> {
    update_sipnabrc_file(path, |existing| upsert_manual_mappings(existing, entries))
}

/// Unit tests for config loading, TOML parsing, surgical sipnabrc
/// updates, unknown-key detection, and limits validation.
#[cfg(test)]
mod tests {
    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The process environment, for the tests that mean the real one.
    ///
    /// Reading it is safe to do beside any other test; only WRITING it would
    /// be shared mutable state, which is why every test that needs a
    /// particular value supplies its own lookup instead.
    fn real_env(name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    use super::*;
    use std::io::Write;

    // ── Who may write the config file ──────────────────────────────────

    /// A config file every user can write is refused, naming the mode and the
    /// cure; one only its owner, or its group, can write loads.
    #[cfg(unix)]
    #[test]
    fn a_world_writable_config_file_is_refused() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[security]\nalert_exec = \"true\"\n")?;
        for mode in [0o600, 0o644, 0o664] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            let loaded = Config::load_file_with_env(&path, &real_env)
                .map_err(|e| format!("mode {mode:o} must load: {e}"))?;
            assert_eq!(
                loaded.security.alert_exec.as_deref(),
                Some("true"),
                "mode {mode:o} loads the file's settings"
            );
        }
        for mode in [0o666, 0o646, 0o602] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            let err = Config::load_file_with_env(&path, &real_env)
                .err()
                .ok_or(format!("mode {mode:o} must be refused"))?
                .to_string();
            assert!(
                err.contains(&format!("world-writable (mode {mode:04o})"))
                    && err.contains("chmod o-w"),
                "the refusal names the mode and the cure: {err}"
            );
        }
        Ok(())
    }

    // ── [vcon] uuid_domain ─────────────────────────────────────────────

    /// A fully qualified host name is accepted in one spelling: lower case,
    /// without the root's trailing dot. Anything else is refused with the
    /// reason.
    #[test]
    fn a_uuid_domain_is_a_fully_qualified_host_name() {
        for (given, kept) in [
            ("pbx.example.com", "pbx.example.com"),
            ("PBX.Example.COM.", "pbx.example.com"),
            ("a-1.b2.example", "a-1.b2.example"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ] {
            assert_eq!(normalize_uuid_domain(given).as_deref(), Ok(kept), "{given}");
        }
        let long_label = format!("{}.example.com", "a".repeat(64));
        let long_name = format!(
            "{}.com",
            ["a", "b", "c"].map(|c| c.repeat(63)).join(".") + "." + &"d".repeat(58)
        );
        assert_eq!(long_name.len(), MAX_UUID_DOMAIN_NAME + 1);
        // The reasons name the ceilings they enforce.
        assert!(
            normalize_uuid_domain(&long_name)
                .is_err_and(|why| why.contains(&MAX_UUID_DOMAIN_NAME.to_string()))
        );
        assert!(
            normalize_uuid_domain(&long_label)
                .is_err_and(|why| why.contains(&MAX_UUID_DOMAIN_LABEL.to_string()))
        );
        let at_limit = &long_name[..long_name.len() - 5];
        assert!(normalize_uuid_domain(&format!("{at_limit}.com")).is_ok());
        for bad in [
            "",
            ".",
            " pbx.example.com",
            "pbx",
            "pbx.",
            "10.0.0.1",
            "under_score.example.com",
            "-pbx.example.com",
            "pbx-.example.com",
            "pbx..example.com",
            "pbx.example.com..",
            "*.example.com",
            "pbx.example.com/x",
            "p\u{e9}x.example.com",
            &long_label,
            &long_name,
        ] {
            assert!(normalize_uuid_domain(bad).is_err(), "{bad:?} accepted");
        }
    }

    /// `[vcon] validate` refuses a bad `uuid_domain`, naming the key.
    #[test]
    fn vcon_validate_names_a_bad_uuid_domain() {
        let config = VconConfig {
            uuid_domain: Some("pbx".into()),
            ..VconConfig::default()
        };
        let message = config.validate().err().map(|e| e.to_string());
        assert!(
            message
                .as_deref()
                .is_some_and(|m| m.contains("[vcon] uuid_domain")),
            "{message:?}"
        );
        let good = VconConfig {
            uuid_domain: Some("pbx.example.com".into()),
            ..VconConfig::default()
        };
        assert!(good.validate().is_ok());
    }

    /// A key that names a file and holds the text of one is refused by its
    /// name, in a table of a list too; the same text elsewhere is not.
    #[test]
    fn a_key_that_names_a_file_takes_no_text() -> Result<(), TestError> {
        for (text, key) in [
            ("[hep]\ntls_key = \"\"\"a\nb\"\"\"\n", "`hep.tls_key`"),
            (
                "[[vcon.rule]]\nname = \"r\"\nsign_key = \"a\\nb\"\n",
                "`vcon.rule.sign_key`",
            ),
            ("[names]\nhosts_file = \"a\\nb\"\n", "`names.hosts_file`"),
        ] {
            let e = Config::parse_toml_with_env(text, None, &|_| None)
                .err()
                .ok_or("it parsed")?
                .to_string();
            assert!(e.contains(key) && !e.contains("a\nb"), "{e}");
        }
        for text in [
            "[filters]\nkey = \"a\\nb\"\n",
            "[security]\nalert_exec = \"a\\nb\"\n",
            "[hep]\ntls_key = \"/etc/keys/hep.pem\"\n",
        ] {
            Config::parse_toml_with_env(text, None, &|_| None)?;
        }
        Ok(())
    }

    /// An error in a file names the line, the column and what is wrong, and a
    /// value of the wrong type is named by its key.
    #[test]
    fn a_toml_error_names_the_place_and_not_the_text() -> Result<(), TestError> {
        for (text, says) in [
            ("[capture]\nsnaplen = = 5\n", "line 2, column "),
            ("[capture]\n\n  device = \"eth0\n", "column "),
            (
                "[capture]\nsnaplen = \"many \\\"x\\\" y\"\n",
                "in `capture.snaplen`",
            ),
        ] {
            let e = Config::parse_toml_with_env(text, None, &|_| None)
                .err()
                .ok_or("it parsed")?;
            for said in [format!("{e}"), format!("{e:?}")] {
                assert!(said.contains(says), "{says}: {said}");
                for part in ["eth0", "many", "= 5"] {
                    assert!(!said.contains(part), "{part}: {said}");
                }
            }
        }
        let e = upsert_display_columns("[display]\ncolor = \"auto\n", &[]);
        let e = e.err().ok_or("it was read")?.to_string();
        assert!(e.contains("column ") && !e.contains("auto"), "{e}");
        Ok(())
    }

    // ── parse_portrange ────────────────────────────────────────────────

    /// Well-formed ranges parse, whitespace is trimmed, start==end allowed.
    #[test]
    fn parse_portrange_valid_and_trimmed() -> Result<(), TestError> {
        assert_eq!(parse_portrange("5060-5061")?, (5060, 5061));
        // surrounding whitespace is trimmed on each side
        assert_eq!(parse_portrange(" 100 - 200 ")?, (100, 200));
        // single-port range (start == end) is allowed
        assert_eq!(parse_portrange("5060-5060")?, (5060, 5060));
        Ok(())
    }

    /// A zero-width business-hours window (`start == end`) is rejected: with
    /// `start <= end` the off-hours test is `hour < start || hour >= end`,
    /// always true when they are equal, so every call would read as off-hours.
    #[test]
    fn parse_business_hours_rejects_a_zero_width_window() -> Result<(), TestError> {
        assert!(parse_business_hours("8-8").is_err());
        assert!(parse_business_hours("0-0").is_err());
        // Ordinary and overnight windows still parse.
        assert!(parse_business_hours("8-18").is_ok());
        assert!(parse_business_hours("22-6").is_ok());
        Ok(())
    }

    /// Malformed shapes, non-numeric or out-of-range ports, and start > end
    /// all produce errors.
    #[test]
    fn parse_portrange_errors() -> Result<(), TestError> {
        // wrong number of '-' separated parts
        assert!(parse_portrange("5060").is_err());
        assert!(parse_portrange("5060-5061-5062").is_err());
        // non-numeric start / end
        assert!(parse_portrange("abc-5061").is_err());
        assert!(parse_portrange("5060-xyz").is_err());
        // out of u16 range
        assert!(parse_portrange("0-70000").is_err());
        // start > end
        let err = parse_portrange("6000-5000")
            .err()
            .ok_or("expected an Err, got Ok")?;
        assert!(err.contains("start"), "got: {err}");
        Ok(())
    }

    // ── Atomic, symlink-safe sipnabrc writes (P2 item 3) ────────────────

    /// `write_display_columns_file` writes the requested columns and leaves no
    /// `.sipnab-tmp-*` temp litter behind (the atomic helper's temp file is
    /// renamed into place, not left in the directory).
    #[test]
    fn write_display_columns_file_is_atomic_no_temp_left() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnabrc");
        write_display_columns_file(&path, &["method".into(), "from".into()])?;

        let written = std::fs::read_to_string(&path)?;
        let cfg: Config = toml::from_str(&written)?;
        assert_eq!(
            cfg.display.visible_columns,
            Some(vec!["method".to_string(), "from".to_string()])
        );

        let litter: Vec<_> = std::fs::read_dir(dir.path())?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".sipnab-tmp-"))
            .collect();
        assert!(litter.is_empty(), "temp file left behind: {litter:?}");
        Ok(())
    }

    /// A symlink at the target path must NOT be followed: the write replaces the
    /// link with a real file (atomic temp-in-dir + rename) instead of writing
    /// through it onto the victim (CWE-59). Native-only: the non-native fallback
    /// is a plain `fs::write`, which has no atomic helper.
    #[test]
    #[cfg(all(unix, feature = "native"))]
    fn write_display_columns_file_does_not_follow_symlink() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let victim = dir.path().join("victim.toml");
        std::fs::write(&victim, "# do not touch\n")?;
        let link = dir.path().join("sipnabrc");
        std::os::unix::fs::symlink(&victim, &link)?;

        write_display_columns_file(&link, &["method".into()])?;

        // The victim behind the link is untouched.
        assert_eq!(
            std::fs::read_to_string(&victim)?,
            "# do not touch\n",
            "the symlink target must not be written through"
        );
        // The path itself is now a regular file (the link was replaced).
        let meta = std::fs::symlink_metadata(&link)?;
        assert!(
            meta.file_type().is_file(),
            "target should be a regular file, not a symlink"
        );
        let cfg: Config = toml::from_str(&std::fs::read_to_string(&link)?)?;
        assert_eq!(
            cfg.display.visible_columns,
            Some(vec!["method".to_string()])
        );
        Ok(())
    }

    /// Same symlink-no-follow guarantee for the manual-mappings writer.
    #[test]
    #[cfg(all(unix, feature = "native"))]
    fn write_manual_mappings_file_does_not_follow_symlink() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let victim = dir.path().join("victim.toml");
        std::fs::write(&victim, "# do not touch\n")?;
        let link = dir.path().join("sipnabrc");
        std::os::unix::fs::symlink(&victim, &link)?;

        write_manual_mappings_file(&link, &[("10.0.0.1".into(), "pbx".into())])?;

        assert_eq!(
            std::fs::read_to_string(&victim)?,
            "# do not touch\n",
            "the symlink target must not be written through"
        );
        let meta = std::fs::symlink_metadata(&link)?;
        assert!(meta.file_type().is_file());
        Ok(())
    }

    /// `Config::default()` leaves every optional field unset.
    #[test]
    fn default_config_is_valid() -> Result<(), TestError> {
        let config = Config::default();
        assert!(config.capture.device.is_none());
        assert!(config.display.color.is_none());
        assert!(config.security.kill_scanner.is_none());
        Ok(())
    }

    /// A single-key TOML file parses; every other field stays default.
    #[test]
    fn parse_minimal_toml() -> Result<(), TestError> {
        let toml_str = r#"
[capture]
device = "eth0"
"#;
        let config: Config = toml::from_str(toml_str)?;
        assert_eq!(config.capture.device.as_deref(), Some("eth0"));
        assert!(config.display.color.is_none());
        assert!(config.display.from_to.is_none());
        Ok(())
    }

    /// `upsert_manual_mappings` keeps comments and unrelated sections,
    /// quotes IP keys, and round-trips through the typed config.
    #[test]
    fn upsert_manual_preserves_comments_and_other_sections() -> Result<(), TestError> {
        let existing = r#"# my sipnab config
[capture]
device = "eth0"  # capture NIC

[names]
enabled = true
"#;
        let entries = vec![
            ("10.0.0.1".to_string(), "sbc-edge".to_string()),
            ("2001:db8::1".to_string(), "core6".to_string()),
        ];
        let out =
            upsert_manual_mappings(existing, &entries).map_err(|e| format!("valid toml: {e:?}"))?;
        // Comments and the unrelated section survive.
        assert!(out.contains("# my sipnab config"));
        assert!(out.contains("device = \"eth0\"  # capture NIC"));
        assert!(out.contains("enabled = true"));
        // The manual table is present with quoted IP keys (dots/colons need quoting).
        assert!(out.contains("[names.manual]"), "got:\n{out}");
        assert!(out.contains(r#""10.0.0.1" = "sbc-edge""#), "got:\n{out}");
        assert!(out.contains(r#""2001:db8::1" = "core6""#), "got:\n{out}");
        // Re-parsing yields the same mappings (round-trip).
        let cfg: Config = toml::from_str(&out)?;
        let manual = cfg.names.manual.ok_or("manual names are configured")?;
        assert_eq!(manual.get("10.0.0.1").map(String::as_str), Some("sbc-edge"));
        assert_eq!(manual.get("2001:db8::1").map(String::as_str), Some("core6"));
        Ok(())
    }

    /// An empty document gains `[names.manual]`; existing entries are
    /// fully replaced so deletions propagate.
    #[test]
    fn upsert_manual_into_empty_and_replaces_existing() -> Result<(), TestError> {
        // Empty input → creates [names.manual] from scratch.
        let out = upsert_manual_mappings("", &[("1.2.3.4".to_string(), "host".to_string())])?;
        assert!(out.contains("[names.manual]"));
        assert!(out.contains(r#""1.2.3.4" = "host""#));

        // Existing manual entries are fully replaced by the new set.
        let existing = "[names.manual]\n\"9.9.9.9\" = \"old\"\n";
        let out = upsert_manual_mappings(existing, &[("1.1.1.1".to_string(), "new".to_string())])?;
        assert!(out.contains(r#""1.1.1.1" = "new""#));
        assert!(
            !out.contains("9.9.9.9"),
            "stale entries must be removed:\n{out}"
        );
        Ok(())
    }

    /// Malformed existing TOML is rejected rather than clobbered.
    #[test]
    fn upsert_manual_rejects_invalid_toml() -> Result<(), TestError> {
        assert!(upsert_manual_mappings("this is = = not toml", &[]).is_err());
        Ok(())
    }

    // ── display column persistence (F10 save) ────────────────────────

    /// `upsert_display_columns` keeps comments and unrelated sections and
    /// round-trips through the typed config.
    #[test]
    fn upsert_display_columns_preserves_other_sections() -> Result<(), TestError> {
        let existing = "# my config\n[capture]\nsnaplen = 1500\n";
        let cols = vec!["#".to_string(), "Method".to_string(), "From".to_string()];
        let out =
            upsert_display_columns(existing, &cols).map_err(|e| format!("valid toml: {e:?}"))?;
        // Unrelated section + comment survive.
        assert!(out.contains("# my config"));
        assert!(out.contains("snaplen = 1500"));
        // Round-trips into the typed config.
        let cfg: Config = toml::from_str(&out)?;
        assert_eq!(
            cfg.display.visible_columns.as_deref(),
            Some(cols.as_slice())
        );
        assert_eq!(cfg.capture.snaplen, Some(1500));
        Ok(())
    }

    /// An existing `visible_columns` value is fully replaced, not merged.
    #[test]
    fn upsert_display_columns_replaces_existing() -> Result<(), TestError> {
        let existing = "[display]\nvisible_columns = [\"#\", \"State\"]\n";
        let cols = vec!["Method".to_string(), "Duration".to_string()];
        let out = upsert_display_columns(existing, &cols)?;
        let cfg: Config = toml::from_str(&out)?;
        assert_eq!(
            cfg.display.visible_columns.as_deref(),
            Some(cols.as_slice())
        );
        assert!(
            !out.contains("State"),
            "stale columns must be replaced:\n{out}"
        );
        Ok(())
    }

    /// Malformed existing TOML is rejected rather than clobbered.
    #[test]
    fn upsert_display_columns_rejects_invalid_toml() -> Result<(), TestError> {
        assert!(upsert_display_columns("this is = = not toml", &[]).is_err());
        Ok(())
    }

    /// Hiding every column persists as an empty list, not a missing key.
    #[test]
    fn upsert_display_columns_empty_writes_empty_array() -> Result<(), TestError> {
        // Hiding every column persists as an empty list, not a missing key.
        let out = upsert_display_columns("", &[])?;
        let cfg: Config = toml::from_str(&out)?;
        assert_eq!(cfg.display.visible_columns.as_deref(), Some([].as_slice()));
        Ok(())
    }

    /// `write_display_columns_file` creates nested parent dirs, persists
    /// the columns, and a second write replaces the set.
    #[test]
    fn write_display_columns_file_creates_dirs_and_round_trips() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("nested/sipnab.toml");
        let cols = vec![
            "#".to_string(),
            "Method".to_string(),
            "Duration".to_string(),
        ];
        write_display_columns_file(&path, &cols)?;
        let cfg =
            Config::load(Some(path.to_str().ok_or("the path is valid UTF-8")?), false)?.config;
        assert_eq!(
            cfg.display.visible_columns.as_deref(),
            Some(cols.as_slice())
        );

        // A second write replaces the set.
        let cols2 = vec!["From".to_string(), "To".to_string()];
        write_display_columns_file(&path, &cols2)?;
        let cfg =
            Config::load(Some(path.to_str().ok_or("the path is valid UTF-8")?), false)?.config;
        assert_eq!(
            cfg.display.visible_columns.as_deref(),
            Some(cols2.as_slice())
        );
        Ok(())
    }

    /// `write_manual_mappings_file` creates nested parent dirs, persists
    /// the mappings, and a second write replaces the set (deletions
    /// propagate).
    #[test]
    fn write_manual_mappings_file_creates_dirs_and_round_trips() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        // Nested path exercises parent-dir creation.
        let path = dir.path().join("nested/sipnab.toml");
        write_manual_mappings_file(&path, &[("10.0.0.1".to_string(), "sbc".to_string())])?;
        let cfg =
            Config::load(Some(path.to_str().ok_or("the path is valid UTF-8")?), false)?.config;
        assert_eq!(
            cfg.names
                .manual
                .as_ref()
                .ok_or("manual names are configured")?
                .get("10.0.0.1")
                .map(String::as_str),
            Some("sbc")
        );

        // A second write replaces the set (deletion propagates).
        write_manual_mappings_file(&path, &[("10.0.0.2".to_string(), "core".to_string())])?;
        let cfg =
            Config::load(Some(path.to_str().ok_or("the path is valid UTF-8")?), false)?.config;
        let m = cfg.names.manual.ok_or("manual names are configured")?;
        assert_eq!(m.get("10.0.0.2").map(String::as_str), Some("core"));
        assert!(!m.contains_key("10.0.0.1"));
        Ok(())
    }

    /// A quoted-IP `[names.manual]` table deserializes into the map.
    #[test]
    fn parse_names_manual_table() -> Result<(), TestError> {
        let toml_str = r#"
[names.manual]
"10.0.0.1" = "sbc"
"#;
        let config: Config = toml::from_str(toml_str)?;
        let manual = config.names.manual.ok_or("manual table")?;
        assert_eq!(manual.get("10.0.0.1").map(String::as_str), Some("sbc"));
        Ok(())
    }

    /// `[capture] buffer_budget_mb` deserializes.
    #[test]
    fn parse_capture_buffer_budget() -> Result<(), TestError> {
        let toml_str = r#"
[capture]
buffer_budget_mb = 128
"#;
        let config: Config = toml::from_str(toml_str)?;
        assert_eq!(config.capture.buffer_budget_mb, Some(128));
        Ok(())
    }

    /// `[display] from_to` deserializes as the raw mode string.
    #[test]
    fn parse_display_from_to() -> Result<(), TestError> {
        let toml_str = r#"
[display]
from_to = "user-host-port"
"#;
        let config: Config = toml::from_str(toml_str)?;
        assert_eq!(config.display.from_to.as_deref(), Some("user-host-port"));
        Ok(())
    }

    /// `[capture] drop_methods` / `only_methods` refuse a method name sipnab
    /// does not know, as `--drop-method` / `--only-method` do; a known name
    /// in any case is accepted.
    #[test]
    fn capture_method_lists_refuse_an_unknown_name() -> Result<(), TestError> {
        let bad: Config = toml::from_str("[capture]\nonly_methods = [\"INVTE\"]\n")?;
        let Err(e) = bad.capture.validate() else {
            return Err("only_methods = [\"INVTE\"] was accepted".into());
        };
        let text = e.to_string();
        assert!(
            text.contains("[capture] only_methods"),
            "the key is named: {text}"
        );
        assert!(text.contains("INVTE"), "the value is named: {text}");
        let bad: Config = toml::from_str("[capture]\ndrop_methods = [\"OPTIONS\", \"x\"]\n")?;
        assert!(
            bad.capture.validate().is_err(),
            "one bad name refuses the list"
        );
        let ok: Config = toml::from_str(
            "[capture]\ndrop_methods = [\"options\"]\nonly_methods = [\"Invite\"]\n",
        )?;
        assert!(
            ok.capture.validate().is_ok(),
            "known names in any case are accepted"
        );
        Ok(())
    }

    /// Success: the extension method KDMQ, in any case, is accepted in both
    /// `[capture]` method keys, as `--drop-method KDMQ` is.
    #[test]
    fn capture_method_lists_accept_kdmq_in_any_case() -> Result<(), TestError> {
        for (key, value) in [
            ("drop_methods", "KDMQ"),
            ("drop_methods", "kdmq"),
            ("only_methods", "KdMq"),
            ("only_methods", "KDMQ"),
        ] {
            let config: Config =
                toml::from_str(&format!("[capture]\n{key} = [\"OPTIONS\", \"{value}\"]\n"))?;
            assert!(
                config.capture.validate().is_ok(),
                "{key} = [\"OPTIONS\", \"{value}\"] is accepted"
            );
        }
        Ok(())
    }

    /// Failure: a typo of KDMQ in either key is refused, naming the key and
    /// the value and listing KDMQ among the accepted names.
    #[test]
    fn capture_method_lists_refuse_a_kdmq_typo() -> Result<(), TestError> {
        for key in ["drop_methods", "only_methods"] {
            let config: Config = toml::from_str(&format!("[capture]\n{key} = [\"KDQM\"]\n"))?;
            let Err(e) = config.capture.validate() else {
                return Err(format!("{key} = [\"KDQM\"] was accepted").into());
            };
            let text = e.to_string();
            assert!(text.contains(key), "the key is named: {text}");
            assert!(text.contains("KDQM"), "the value is named: {text}");
            assert!(text.contains("UPDATE, KDMQ"), "KDMQ is listed: {text}");
        }
        Ok(())
    }

    /// `[display] sdp_display` and `color_mode` refuse a spelling the TUI
    /// does not know.
    #[test]
    #[cfg(feature = "tui")]
    fn display_sdp_and_color_mode_are_validated() -> Result<(), TestError> {
        let ok: Config =
            toml::from_str("[display]\nsdp_display = \"full\"\ncolor_mode = \"call_id\"\n")?;
        assert!(ok.display.validate().is_ok(), "known spellings validate");
        let bad: Config = toml::from_str("[display]\nsdp_display = \"short\"\n")?;
        assert!(
            bad.display.validate().is_err(),
            "an unknown sdp_display is refused"
        );
        let bad: Config = toml::from_str("[display]\ncolor_mode = \"callid\"\n")?;
        assert!(
            bad.display.validate().is_err(),
            "an unknown color_mode is refused"
        );
        Ok(())
    }

    /// T10. `[display] csv_columns` takes `fixed` or `call-list`, in any
    /// case; any other value is refused at load, naming both.
    #[cfg(feature = "tui")]
    #[test]
    fn display_csv_columns_is_validated() -> Result<(), TestError> {
        for ok in ["fixed", "call-list", "Call-List", "FIXED"] {
            let config: Config = toml::from_str(&format!("[display]\ncsv_columns = \"{ok}\"\n"))?;
            config.display.validate()?;
        }
        let bad: Config = toml::from_str("[display]\ncsv_columns = \"sorted\"\n")?;
        let err = bad
            .display
            .validate()
            .err()
            .ok_or("\"sorted\" must be refused")?
            .to_string();
        assert!(
            err.contains("csv_columns") && err.contains("fixed, call-list"),
            "the refusal names the key and both values: {err}"
        );
        Ok(())
    }

    /// `[display] view_filter_detail` takes `summary` or `full`; any other
    /// spelling is refused when the config loads, naming the key, instead of
    /// being dropped when the TUI starts.
    #[cfg(feature = "tui")]
    #[test]
    fn display_view_filter_detail_is_validated() -> Result<(), TestError> {
        for ok in ["summary", "full"] {
            let config: Config =
                toml::from_str(&format!("[display]\nview_filter_detail = \"{ok}\"\n"))?;
            assert_eq!(config.display.view_filter_detail.as_deref(), Some(ok));
            config.display.validate()?;
        }
        let bad: Config = toml::from_str("[display]\nview_filter_detail = \"short\"\n")?;
        let err = bad
            .display
            .validate()
            .err()
            .ok_or("an unknown mode must be refused")?
            .to_string();
        assert!(
            err.contains("view_filter_detail") && err.contains("summary, full"),
            "{err}"
        );
        Ok(())
    }

    /// `[keybindings] filter_detail` is checked like every other binding.
    #[cfg(feature = "tui")]
    #[test]
    fn keybindings_filter_detail_is_validated() -> Result<(), TestError> {
        let bad: Config = toml::from_str("[keybindings]\nfilter_detail = \"Shift-F\"\n")?;
        let err = bad
            .keybindings
            .validate()
            .err()
            .ok_or("an unparseable key must be refused")?
            .to_string();
        assert!(err.contains("filter_detail"), "{err}");
        Ok(())
    }

    /// A config exercising every section deserializes with all values
    /// landing in the right fields.
    #[test]
    fn parse_full_toml() -> Result<(), TestError> {
        let toml_str = r##"
[capture]
device = "eth0"
portrange = "5060-5080"
snaplen = 65535
buffer = 16
no_rtp = false

[display]
color = "always"
payload_limit = 4096
delta_time = true

[filter]
from = "alice"
to = "bob"
expression = "method == INVITE"

[security]
kill_scanner = true
kill_response = 403
fraud_detect = false
alert = ["syslog", "json"]
alert_exec = "/usr/local/bin/alert.sh"

[limits]
dialog_limit = 50000
max_streams = 10000
max_reassembly = 5000
hep_rate_limit = 25000

[privilege]
user = "sipnab"
no_priv_drop = false
chroot = "/var/lib/sipnab"

[theme]
background = "#000000"
foreground = "#ffffff"
highlight = "#ff0000"

[keybindings]
quit = "q"
help = "?"
filter = "/"
"##;
        let config: Config = toml::from_str(toml_str)?;
        assert_eq!(config.capture.device.as_deref(), Some("eth0"));
        assert_eq!(config.capture.portrange.as_deref(), Some("5060-5080"));
        assert_eq!(config.capture.snaplen, Some(65535));
        assert_eq!(config.display.color.as_deref(), Some("always"));
        assert_eq!(config.display.payload_limit, Some(4096));
        assert_eq!(config.security.kill_scanner, Some(true));
        assert_eq!(config.security.kill_response, Some(403));
        assert_eq!(config.limits.dialog_limit, Some(50000));
        assert_eq!(config.privilege.user.as_deref(), Some("sipnab"));
        assert_eq!(config.theme.background.as_deref(), Some("#000000"));
        assert_eq!(config.theme.highlight.as_deref(), Some("#ff0000"));
        assert_eq!(config.keybindings.quit.as_deref(), Some("q"));
        assert_eq!(config.keybindings.help.as_deref(), Some("?"));
        Ok(())
    }

    /// `--no-config` (skip_default) returns pure defaults with no source.
    #[test]
    fn skip_default_returns_empty() -> Result<(), TestError> {
        let loaded = Config::load(None, true)?;
        assert!(loaded.source.is_none());
        assert_eq!(loaded.config, Config::default());
        Ok(())
    }

    /// An explicit `--config` path that does not exist is a hard error.
    #[test]
    fn missing_explicit_file_errors() -> Result<(), TestError> {
        let result = Config::load(Some("/nonexistent/sipnab.toml"), false);
        assert!(result.is_err());
        assert!(
            result
                .err()
                .ok_or("expected an Err, got Ok")?
                .to_string()
                .contains("not found")
        );
        Ok(())
    }

    /// `--no-config` wins over `--config`: nothing is read, not even the
    /// file that was named.
    #[test]
    fn no_config_wins_over_an_explicit_path() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("named.toml");
        std::fs::write(&path, "[capture]\ndevice = \"lo\"\n")?;
        let loaded = Config::load(Some(path.to_str().ok_or("utf-8 path")?), true)?;
        assert_eq!(loaded.source, None);
        assert_eq!(loaded.config, Config::default());
        Ok(())
    }

    /// Every way of finding a file records the text it parsed, byte for
    /// byte, and reading no file records none. The fleet inventory's file
    /// digest is taken over this text, so it must be what was parsed.
    #[test]
    fn every_loaded_file_records_the_text_it_parsed() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let body = "# comment\n[capture]\ndevice = \"lo\"\n";
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, body)?;
        let explicit = Config::load(Some(path.to_str().ok_or("utf-8 path")?), false)?;
        assert_eq!(explicit.file_text.as_deref(), Some(body), "--config");
        let env = Config::load_from_env(Some(path.display().to_string()))?
            .ok_or("an existing file is loaded")?;
        assert_eq!(env.file_text.as_deref(), Some(body), "$SIPNAB_CONFIG");
        let default = Config::load_default_location(std::slice::from_ref(&path))?;
        assert_eq!(default.file_text.as_deref(), Some(body), "default location");
        let none = Config::load(None, true)?;
        assert_eq!(none.file_text, None, "--no-config");
        Ok(())
    }

    /// `$SIPNAB_CONFIG` naming a file that exists loads it, shadowing
    /// nothing; naming one that does not is an error. Empty is unset.
    #[test]
    fn the_env_path_is_loaded_and_must_exist() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("env.toml");
        std::fs::write(&path, "[capture]\ndevice = \"lo\"\n")?;
        let loaded = Config::load_from_env(Some(path.display().to_string()))?
            .ok_or("an existing file is loaded")?;
        assert_eq!(loaded.source.as_deref(), Some(path.as_path()));
        assert!(loaded.shadowed.is_empty());

        let missing = dir.path().join("absent.toml");
        let refused = Config::load_from_env(Some(missing.display().to_string()))
            .err()
            .ok_or("a file the operator named must exist")?
            .to_string();
        assert!(
            refused.contains("not found") && refused.contains("$SIPNAB_CONFIG"),
            "{refused}"
        );
        assert!(Config::load_from_env(None)?.is_none());
        assert!(
            Config::load_from_env(Some(String::new()))?.is_none(),
            "an empty value is unset"
        );
        Ok(())
    }

    /// The first default location that exists is loaded, and every later one
    /// that exists is reported as shadowed; with none, the defaults.
    #[test]
    fn the_first_default_location_wins_and_reports_what_it_shadows() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let first = dir.path().join("first.toml");
        let missing = dir.path().join("missing.toml");
        let second = dir.path().join("second.toml");
        std::fs::write(&first, "[capture]\ndevice = \"lo\"\n")?;
        std::fs::write(&second, "[capture]\ndevice = \"eth0\"\n")?;
        let loaded =
            Config::load_default_location(&[missing.clone(), first.clone(), second.clone()])?;
        assert_eq!(loaded.source.as_deref(), Some(first.as_path()));
        assert_eq!(loaded.shadowed, vec![second]);

        let none = Config::load_default_location(&[missing])?;
        assert_eq!(none.source, None);
        assert_eq!(none.config, Config::default());
        Ok(())
    }

    /// An explicit existing path loads and is reported as the source.
    #[test]
    fn explicit_path_loads() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.toml");
        let mut f = std::fs::File::create(&path)?;
        writeln!(f, "[capture]\ndevice = \"lo\"")?;

        let loaded = Config::load(Some(path.to_str().ok_or("the path is valid UTF-8")?), false)?;
        assert_eq!(loaded.config.capture.device.as_deref(), Some("lo"));
        assert_eq!(
            loaded
                .source
                .ok_or("the loaded config records its source")?,
            path
        );
        Ok(())
    }

    /// Every documented `[crash]` key must be known — a valid section
    /// producing a spurious "Unknown config key: crash" warning trains
    /// users to ignore the warning entirely.
    #[test]
    fn crash_section_keys_are_known() -> Result<(), TestError> {
        let toml_str =
            "[crash]\nreports = true\nbacktrace = true\nreport_dir = \"/tmp/x\"\ncore = false\n";
        let value: toml::Value = toml::from_str(toml_str)?;
        assert_eq!(
            collect_unknown_keys(&value),
            Vec::<String>::new(),
            "valid [crash] section must not be flagged"
        );
        // And it actually parses into the config.
        let config = Config::parse_toml_with_env(toml_str, None, &real_env)?;
        assert_eq!(config.crash.reports, Some(true));
        assert_eq!(config.crash.core, Some(false));
        Ok(())
    }

    /// A typo inside [crash] must still be flagged — with the section
    /// known, detection now reaches the individual keys.
    #[test]
    fn crash_section_typo_is_flagged() -> Result<(), TestError> {
        let value: toml::Value = toml::from_str("[crash]\nbogus = 1\n")?;
        assert_eq!(
            collect_unknown_keys(&value),
            vec!["crash.bogus".to_string()]
        );
        Ok(())
    }

    /// The `[sip]` section and the `[capture] promisc` key are valid config the
    /// code actually reads; neither may be flagged as unknown, or the warning
    /// trains users to ignore it.
    #[test]
    fn sip_section_and_capture_promisc_are_known() -> Result<(), TestError> {
        let toml_str = "[sip]\nxcid_headers = [\"X-CID\"]\n[capture]\npromisc = false\n";
        let value: toml::Value = toml::from_str(toml_str)?;
        assert_eq!(
            collect_unknown_keys(&value),
            Vec::<String>::new(),
            "valid [sip] section and [capture] promisc must not be flagged"
        );
        // And they actually parse into the config.
        let config = Config::parse_toml_with_env(toml_str, None, &real_env)?;
        assert_eq!(
            config.sip.xcid_headers.as_deref(),
            Some(["X-CID".to_string()].as_slice())
        );
        assert_eq!(config.capture.promisc, Some(false));
        Ok(())
    }

    /// The config key is READ, not merely accepted. A key that parses and is
    /// then ignored is the defect this tree has hunted repeatedly.
    #[test]
    fn the_capture_node_name_key_is_parsed() -> Result<(), TestError> {
        let toml_str = "[capture]\nnode_name = \"sbc-edge-1\"\n";
        let config: Config = toml::from_str(toml_str).map_err(|e| format!("parses: {e:?}"))?;
        assert_eq!(config.capture.node_name.as_deref(), Some("sbc-edge-1"));
        Ok(())
    }

    /// An unknown key under [capture] is still rejected — adding node_name to
    /// the registry must not have opened the section up.
    #[test]
    fn an_unknown_capture_key_is_still_refused() -> Result<(), TestError> {
        let toml_str = "[capture]\nnode_nam = \"typo\"\n";
        let parsed: Result<Config, _> = toml::from_str(toml_str);
        // Whether it errors or is caught by the key registry, a typo must not
        // silently become a working config.
        if let Ok(c) = parsed {
            assert!(
                c.capture.node_name.is_none(),
                "a misspelled key must not set the node name"
            );
        }
        Ok(())
    }

    /// With `[sip]` now a known section, a typo inside it must still be flagged
    /// (the fix must not turn the section into a wildcard).
    #[test]
    fn sip_section_typo_is_flagged() -> Result<(), TestError> {
        let value: toml::Value = toml::from_str("[sip]\nbogus = 1\n")?;
        assert_eq!(collect_unknown_keys(&value), vec!["sip.bogus".to_string()]);
        Ok(())
    }

    /// An unknown key still parses successfully (lenient loading), via
    /// both string and file-based paths.
    #[test]
    fn unknown_keys_warn_but_succeed() -> Result<(), TestError> {
        // Unknown key within a section should parse successfully (lenient)
        // and the warn_unknown_keys function should detect it.
        let toml_str = "[capture]\ndevice = \"lo\"\nbogus = true\n";
        let config = Config::parse_toml_with_env(toml_str, None, &real_env)?;
        assert_eq!(config.capture.device.as_deref(), Some("lo"));

        // Also verify via file-based loading
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.toml");
        let mut f = std::fs::File::create(&path)?;
        writeln!(f, "[capture]\ndevice = \"lo\"\nbogus = true")?;

        let loaded = Config::load(Some(path.to_str().ok_or("the path is valid UTF-8")?), false)?;
        assert_eq!(loaded.config.capture.device.as_deref(), Some("lo"));
        Ok(())
    }

    /// `parse_color` maps names, gray/gray variants, reset, and hex RGB;
    /// unknown names yield `None`.
    #[cfg(feature = "tui")]
    #[test]
    fn parse_color_names() -> Result<(), TestError> {
        use ratatui::style::Color;
        assert_eq!(parse_color("red"), Some(Color::Red));
        assert_eq!(parse_color("cyan"), Some(Color::Cyan));
        assert_eq!(parse_color("dark_gray"), Some(Color::DarkGray));
        assert_eq!(parse_color("darkgrey"), Some(Color::DarkGray));
        assert_eq!(parse_color("reset"), Some(Color::Reset));
        assert_eq!(parse_color("#ff8800"), Some(Color::Rgb(255, 136, 0)));
        assert_eq!(parse_color("bogus"), None);
        Ok(())
    }

    /// A 7-BYTE `#`-string can be non-ASCII, and `hex.len() == 7` counts BYTES:
    /// `#€uvw` is `#`(1) + `€`(3) + `uvw`(3) = 7 bytes, so it passed the guard,
    /// then `&hex[1..3]` sliced through the middle of `€` and panicked "byte
    /// index 3 is not a char boundary" — on a value an operator merely typed
    /// into `[theme]`. A multibyte 7-byte value must reject cleanly (like any
    /// other unknown color), never panic. The second case panics at the
    /// `&hex[3..5]` slice instead; the third confirms real hex still parses.
    #[cfg(feature = "tui")]
    #[test]
    fn parse_color_multibyte_seven_bytes_rejects_without_panicking() -> Result<(), TestError> {
        use ratatui::style::Color;
        assert_eq!(
            parse_color("#€uvw"),
            None,
            "'€' at byte 1: [1..3] is mid-char"
        );
        assert_eq!(
            parse_color("#uv€w"),
            None,
            "'€' at byte 3: [3..5] is mid-char"
        );
        assert_eq!(
            parse_color("#ff8800"),
            Some(Color::Rgb(255, 136, 0)),
            "real ASCII hex is unaffected"
        );
        Ok(())
    }

    /// `parse_keycode` maps chars, function keys, and special names;
    /// unknown names yield `None`.
    #[cfg(feature = "tui")]
    #[test]
    fn parse_keycode_values() -> Result<(), TestError> {
        use crossterm::event::KeyCode;
        assert_eq!(parse_keycode("q"), Some(KeyCode::Char('q')));
        assert_eq!(parse_keycode("/"), Some(KeyCode::Char('/')));
        assert_eq!(parse_keycode("F1"), Some(KeyCode::F(1)));
        assert_eq!(parse_keycode("F12"), Some(KeyCode::F(12)));
        assert_eq!(parse_keycode("Esc"), Some(KeyCode::Esc));
        assert_eq!(parse_keycode("Space"), Some(KeyCode::Char(' ')));
        assert_eq!(parse_keycode("bogus_key"), None);
        Ok(())
    }

    /// `[display] visible_columns` deserializes as an ordered list.
    #[test]
    fn parse_visible_columns() -> Result<(), TestError> {
        let toml_str = r##"
[display]
visible_columns = ["#", "Method", "From", "To", "State"]
"##;
        let config: Config = toml::from_str(toml_str)?;
        let cols = config
            .display
            .visible_columns
            .as_ref()
            .ok_or("visible columns are configured")?;
        assert_eq!(cols.len(), 5);
        assert_eq!(cols[0], "#");
        assert_eq!(cols[1], "Method");
        assert_eq!(cols[4], "State");
        Ok(())
    }

    /// An absent `visible_columns` stays `None` (all columns visible).
    #[test]
    fn visible_columns_absent_is_none() -> Result<(), TestError> {
        let toml_str = "[display]\ncolor = \"auto\"\n";
        let config: Config = toml::from_str(toml_str)?;
        assert!(config.display.visible_columns.is_none());
        Ok(())
    }

    /// `[sip] xcid_headers` deserializes as an ordered list.
    #[test]
    fn sip_xcid_headers_parse() -> Result<(), TestError> {
        let toml_str = "[sip]\nxcid_headers = [\"X-Call-ID\", \"X-CID\"]\n";
        let config: Config = toml::from_str(toml_str)?;
        assert_eq!(
            config.sip.xcid_headers.as_deref(),
            Some(["X-Call-ID".to_string(), "X-CID".to_string()].as_slice())
        );
        Ok(())
    }

    /// An absent `[sip] xcid_headers` stays `None` (built-in default).
    #[test]
    fn sip_xcid_headers_absent_is_none() -> Result<(), TestError> {
        let config: Config = toml::from_str("[capture]\nsnaplen = 1500\n")?;
        assert!(config.sip.xcid_headers.is_none());
        Ok(())
    }

    /// The semantic theme slots (header/selected/accent/...) deserialize.
    #[test]
    fn parse_theme_with_new_fields() -> Result<(), TestError> {
        let toml_str = r##"
[theme]
header = "green"
selected = "#ffaa00"
accent = "magenta"
good = "green"
warning = "yellow"
bad = "red"
muted = "dark_gray"
border = "white"
"##;
        let config: Config = toml::from_str(toml_str)?;
        assert_eq!(config.theme.header.as_deref(), Some("green"));
        assert_eq!(config.theme.selected.as_deref(), Some("#ffaa00"));
        assert_eq!(config.theme.muted.as_deref(), Some("dark_gray"));
        Ok(())
    }

    /// The full keybinding override set deserializes.
    #[test]
    fn parse_keybindings_with_new_fields() -> Result<(), TestError> {
        let toml_str = r#"
[keybindings]
quit = "x"
save = "F2"
search = "/"
settings = "F8"
pause = "p"
autoscroll = "A"
extended_flow = "F4"
clear_calls = "F5"
column_selector = "F10"
"#;
        let config: Config = toml::from_str(toml_str)?;
        assert_eq!(config.keybindings.quit.as_deref(), Some("x"));
        assert_eq!(config.keybindings.save.as_deref(), Some("F2"));
        assert_eq!(config.keybindings.settings.as_deref(), Some("F8"));
        Ok(())
    }

    // ── LimitsConfig validation tests ──────────────────────────────────

    /// All-unset limits (defaults) pass validation.
    #[test]
    fn limits_default_validates() -> Result<(), TestError> {
        let limits = LimitsConfig::default();
        assert!(limits.validate().is_ok());
        Ok(())
    }

    /// A fully populated set of sane limit values passes validation.
    /// The key parses, is registered, and 0 is refused by name.
    ///
    /// Registration is not a formality: an unregistered key still parses and
    /// still works, but warns "Unknown config key" at every start, and this
    /// tree's own note says a spurious warning on valid config "trains users
    /// to ignore the warning entirely".
    #[test]
    fn mcp_max_rows_parses_is_registered_and_rejects_zero() -> Result<(), TestError> {
        let cfg: Config = toml::from_str("[limits]\nmcp_max_rows = 250\n")
            .map_err(|e| format!("valid: {e:?}"))?;
        assert_eq!(cfg.limits.mcp_max_rows, Some(250));
        assert!(
            Config::unknown_keys("[limits]\nmcp_max_rows = 250\n")
                .map_err(|e| format!("scan: {e:?}"))?
                .is_empty(),
            "mcp_max_rows must be registered, or every user of it is warned at"
        );
        let zero: Config =
            toml::from_str("[limits]\nmcp_max_rows = 0\n").map_err(|e| format!("parses: {e:?}"))?;
        let err = zero.limits.validate().err().ok_or("0 must be rejected")?;
        assert!(
            err.to_string().contains("mcp_max_rows"),
            "error must name the key"
        );
        Ok(())
    }

    /// `[api] allowed_hosts` parses as a list and is a known key, so a file
    /// setting it is not warned at.
    #[test]
    fn the_api_section_parses_and_its_key_is_known() -> Result<(), TestError> {
        let text = "[api]\nallowed_hosts = [\"proxy.example\", \"*\"]\n";
        assert_eq!(
            Config::unknown_keys(text).map_err(|e| format!("parses: {e:?}"))?,
            Vec::<String>::new()
        );
        let c: Config = toml::from_str(text).map_err(|e| format!("deserializes: {e:?}"))?;
        assert_eq!(
            c.api.allowed_hosts,
            Some(vec!["proxy.example".to_string(), "*".to_string()])
        );
        Ok(())
    }

    /// `[fleet] center_file` alone lets no MCP tool ask the center: the
    /// tools reach it only with `[fleet] mcp_tools = true` too.
    #[test]
    fn failure_a_center_file_alone_does_not_open_the_mcp_fleet_tools()
    -> Result<(), Box<dyn std::error::Error>> {
        let alone: Config = toml::from_str("[fleet]\ncenter_file = \"/etc/sipnab/center.toml\"\n")?;
        assert_eq!(
            alone.fleet.mcp_center_file(),
            None,
            "a center file without mcp_tools opens nothing"
        );
        let both: Config = toml::from_str(
            "[fleet]\ncenter_file = \"/etc/sipnab/center.toml\"\nmcp_tools = true\n",
        )?;
        assert_eq!(
            both.fleet.mcp_center_file(),
            Some(std::path::Path::new("/etc/sipnab/center.toml")),
            "with mcp_tools the tools ask the center file"
        );
        Ok(())
    }

    /// A `[vcon_forward]` section holding `body`, deserialized.
    fn forward_keys(body: &str) -> Result<VconForwardConfig, toml::de::Error> {
        Ok(toml::from_str::<Config>(&format!("[vcon_forward]\n{body}\n"))?.vcon_forward)
    }

    /// What a fallible test returns.
    type Outcome = Result<(), Box<dyn std::error::Error>>;

    /// Every `[vcon_forward]` key parses, is known, passes validation, and
    /// shows in `--dump-config`'s serialization.
    #[test]
    fn the_vcon_forward_keys_parse_validate_and_dump() -> Outcome {
        let body = "kind = \"vcon-store\"\nurl = \"https://store.example.com/v1/vcons\"\n\
                    replace_url = \"https://store.example.com/v1/vcons/{uuid}\"\n\
                    auth_file = \"/etc/sipnab/vcon.auth\"\nca = \"/etc/sipnab/store-ca.pem\"\n\
                    done = \"/srv/sent\"\nfailed = \"/srv/held\"\ninterval = 7\ntimeout = 9\n\
                    backoff_first = 4\nbackoff_cap = 120\n\
                    max_response_head = 16384\nmax_error_body = 2048";
        let text = format!("[vcon_forward]\n{body}\n");
        assert_eq!(Config::unknown_keys(&text)?, Vec::<String>::new());
        let keys = forward_keys(body)?;
        keys.validate()?;
        let config = Config {
            vcon_forward: keys,
            ..Config::default()
        };
        config.validate_paths()?;
        let dumped = config.dump()?;
        for line in body.lines() {
            assert!(dumped.contains(line), "{line} not in:\n{dumped}");
        }
        Ok(())
    }

    /// Each whole-number key is accepted at both ends of its range and refused
    /// one past each, by name; its flag's parser accepts and refuses the same
    /// values, because both are `ForwardNumber::check`.
    #[test]
    fn the_vcon_forward_numbers_are_held_to_their_ranges() -> Outcome {
        for number in FORWARD_NUMBERS {
            // The other half of the back-off pair, set so the pair holds at
            // either end of this key's range.
            let partner = match number.key {
                "backoff_first" => "\nbackoff_cap = 4294967295",
                "backoff_cap" => "\nbackoff_first = 1",
                _ => "",
            };
            for good in [number.min, number.max] {
                let keys = forward_keys(&format!("{} = {good}{partner}", number.key))?;
                assert!(keys.validate().is_ok(), "{} = {good}", number.key);
                assert_eq!(number.parse(&good.to_string()), Ok(good), "{}", number.flag);
            }
            for bad in [number.min - 1, number.max + 1] {
                let keys = forward_keys(&format!("{} = {bad}{partner}", number.key))?;
                let e = keys
                    .validate()
                    .err()
                    .ok_or("out of range accepted")?
                    .to_string();
                assert!(e.contains(&format!("[vcon_forward] {}", number.key)), "{e}");
                assert!(
                    number.parse(&bad.to_string()).is_err(),
                    "{} {bad}",
                    number.flag
                );
            }
            for text in ["", "x", "1.5", "-1", "0x10"] {
                assert!(number.parse(text).is_err(), "{} {text:?}", number.flag);
            }
        }
        Ok(())
    }

    /// The defaults the forwarder had as constants are the declared defaults.
    #[test]
    fn the_vcon_forward_defaults_are_the_former_constants() {
        assert_eq!(FORWARD_INTERVAL.default, 5);
        assert_eq!(FORWARD_TIMEOUT.default, 30);
        assert_eq!(FORWARD_BACKOFF_FIRST.default, 2);
        assert_eq!(FORWARD_BACKOFF_CAP.default, 300);
        assert_eq!(FORWARD_MAX_RESPONSE_HEAD.default, 64 * 1024);
        assert_eq!(FORWARD_MAX_ERROR_BODY.default, 8 * 1024);
        for number in FORWARD_NUMBERS {
            assert!(number.check(number.default).is_ok(), "{}", number.key);
        }
    }

    /// A first back-off longer than the cap is refused, naming both keys, or
    /// the key and the default it is measured against.
    #[test]
    fn a_vcon_forward_first_backoff_longer_than_the_cap_is_refused() -> Outcome {
        let e = forward_keys("backoff_first = 10\nbackoff_cap = 5")?
            .validate()
            .err()
            .ok_or("10 > 5 accepted")?
            .to_string();
        assert!(
            e.contains("[vcon_forward] backoff_first") && e.contains("[vcon_forward] backoff_cap"),
            "{e}"
        );
        let e = forward_keys("backoff_first = 301")?
            .validate()
            .err()
            .ok_or("301 > the default 300 accepted")?
            .to_string();
        assert!(
            e.contains("[vcon_forward] backoff_first") && e.contains("300"),
            "{e}"
        );
        assert!(forward_keys("backoff_first = 300")?.validate().is_ok());
        assert!(forward_keys("backoff_cap = 2")?.validate().is_ok());
        let e = forward_keys("backoff_cap = 1")?
            .validate()
            .err()
            .ok_or("1 < the default 2 accepted")?
            .to_string();
        assert!(e.contains("[vcon_forward] backoff_cap"), "{e}");
        Ok(())
    }

    /// `kind` accepts exactly the names its flag accepts.
    #[test]
    fn the_vcon_forward_names_are_the_flags_names() -> Outcome {
        for name in FORWARD_KINDS {
            assert!(
                forward_keys(&format!("kind = {name:?}"))?
                    .validate()
                    .is_ok(),
                "kind {name}"
            );
        }
        for bad in ["x", "", "VCON-STORE", "off"] {
            let e = forward_keys(&format!("kind = {bad:?}"))?
                .validate()
                .err()
                .ok_or("unknown name accepted")?
                .to_string();
            assert!(e.contains("[vcon_forward] kind"), "{e}");
        }
        Ok(())
    }

    /// An empty path in a `[vcon_forward]` path key is refused by name, as
    /// its flag refuses an empty path.
    #[test]
    fn an_empty_vcon_forward_path_is_refused() -> Outcome {
        for key in ["auth_file", "ca", "done", "failed"] {
            let config = Config {
                vcon_forward: forward_keys(&format!("{key} = \"\""))?,
                ..Config::default()
            };
            let e = config
                .validate_paths()
                .err()
                .ok_or("empty path accepted")?
                .to_string();
            assert!(e.contains(&format!("[vcon_forward] {key}")), "{e}");
        }
        Ok(())
    }

    /// Every listener's TLS keys parse and are known: `[api]`, `[mcp]` and
    /// `[metrics]` take a certificate and key, `[hep]` the sender's trust
    /// (`tls_ca` or `tls_extra_ca`) and the listener's pair.
    #[test]
    fn the_listener_tls_keys_parse_and_are_known() -> Result<(), TestError> {
        let text = "[api]\ntls_cert = \"/etc/sipnab/api.pem\"\ntls_key = \"/etc/sipnab/api.key\"\n\
                    [mcp]\ntls_cert = \"/etc/sipnab/mcp.pem\"\ntls_key = \"/etc/sipnab/mcp.key\"\n\
                    [metrics]\ntls_cert = \"/etc/sipnab/metrics.pem\"\n\
                    tls_key = \"/etc/sipnab/metrics.key\"\n\
                    [hep]\ntls_ca = \"/etc/sipnab/collector-ca.pem\"\n\
                    tls_extra_ca = \"/etc/sipnab/extra-ca.pem\"\n\
                    tls_cert = \"/etc/sipnab/hep.pem\"\ntls_key = \"/etc/sipnab/hep.key\"\n";
        assert_eq!(
            Config::unknown_keys(text).map_err(|e| format!("parses: {e:?}"))?,
            Vec::<String>::new()
        );
        let c: Config = toml::from_str(text).map_err(|e| format!("deserializes: {e:?}"))?;
        assert_eq!(c.api.tls_cert.as_deref(), Some("/etc/sipnab/api.pem"));
        assert_eq!(c.api.tls_key.as_deref(), Some("/etc/sipnab/api.key"));
        assert_eq!(c.mcp.tls_cert.as_deref(), Some("/etc/sipnab/mcp.pem"));
        assert_eq!(c.mcp.tls_key.as_deref(), Some("/etc/sipnab/mcp.key"));
        assert_eq!(
            c.metrics.tls_cert.as_deref(),
            Some("/etc/sipnab/metrics.pem")
        );
        assert_eq!(
            c.metrics.tls_key.as_deref(),
            Some("/etc/sipnab/metrics.key")
        );
        assert_eq!(
            c.hep.tls_ca.as_deref(),
            Some(std::path::Path::new("/etc/sipnab/collector-ca.pem"))
        );
        assert_eq!(
            c.hep.tls_extra_ca.as_deref(),
            Some(std::path::Path::new("/etc/sipnab/extra-ca.pem"))
        );
        assert_eq!(
            c.hep.tls_cert.as_deref(),
            Some(std::path::Path::new("/etc/sipnab/hep.pem"))
        );
        assert_eq!(
            c.hep.tls_key.as_deref(),
            Some(std::path::Path::new("/etc/sipnab/hep.key"))
        );
        Ok(())
    }

    /// The client-certificate keys of `[api]` and `[mcp]` are known, parse,
    /// and an empty client CA path is refused by name.
    #[test]
    fn the_client_certificate_keys_parse_and_an_empty_ca_is_refused() -> Result<(), TestError> {
        let text = "[api]\ntls_client_ca = \"/etc/sipnab/clients.pem\"\n\
                    tls_client_auth = \"optional\"\n\
                    [mcp]\ntls_client_ca = \"/etc/sipnab/agents.pem\"\n\
                    tls_client_auth = \"required\"\n";
        assert_eq!(
            Config::unknown_keys(text).map_err(|e| format!("parses: {e:?}"))?,
            Vec::<String>::new(),
            "the four client-certificate keys are known, so none is warned about"
        );
        let c: Config = toml::from_str(text).map_err(|e| format!("deserializes: {e:?}"))?;
        assert_eq!(
            c.api.tls_client_ca.as_deref(),
            Some("/etc/sipnab/clients.pem"),
            "[api] tls_client_ca deserializes to its path"
        );
        assert_eq!(
            c.api.tls_client_auth,
            Some(ClientAuthMode::Optional),
            "[api] tls_client_auth deserializes to its mode"
        );
        assert_eq!(
            c.mcp.tls_client_ca.as_deref(),
            Some("/etc/sipnab/agents.pem"),
            "[mcp] tls_client_ca deserializes to its path"
        );
        assert_eq!(
            c.mcp.tls_client_auth,
            Some(ClientAuthMode::Required),
            "[mcp] tls_client_auth deserializes to its mode"
        );
        assert!(
            toml::from_str::<Config>("[api]\ntls_client_auth = \"sometimes\"\n").is_err(),
            "an unknown mode is refused"
        );
        for (section, text) in [
            ("api", "[api]\ntls_client_ca = \"\"\n"),
            ("mcp", "[mcp]\ntls_client_ca = \"\"\n"),
        ] {
            let c: Config = toml::from_str(text).map_err(|e| format!("deserializes: {e:?}"))?;
            let e = c
                .validate_paths()
                .err()
                .ok_or("empty path accepted")?
                .to_string();
            assert!(e.contains(&format!("[{section}] tls_client_ca")), "{e}");
        }
        Ok(())
    }

    /// A misspelled TLS key is warned at, not silently dropped: the operator
    /// who wrote `tls_crt` must not believe the listener serves HTTPS.
    #[test]
    fn a_misspelled_tls_key_is_reported() -> Result<(), TestError> {
        let text = "[metrics]\ntls_crt = \"/etc/sipnab/metrics.pem\"\n[hep]\nca = \"x\"\n";
        let unknown = Config::unknown_keys(text).map_err(|e| format!("parses: {e:?}"))?;
        assert!(
            unknown.iter().any(|k| k.contains("tls_crt"))
                && unknown.iter().any(|k| k.contains("ca")),
            "both typos are reported: {unknown:?}"
        );
        Ok(())
    }

    #[test]
    fn the_mcp_section_parses_and_its_keys_are_known() -> Result<(), TestError> {
        let text = "[mcp]\ntools = [\"core\", \"voice\"]\noutput_schemas = true\n\n\
                    [mcp.bundles]\nvoice = [\"media\", \"rtp_stats\"]\n";
        assert_eq!(
            Config::unknown_keys(text).map_err(|e| format!("parses: {e:?}"))?,
            Vec::<String>::new()
        );
        let c: Config = toml::from_str(text).map_err(|e| format!("deserializes: {e:?}"))?;
        assert_eq!(
            c.mcp.tools,
            Some(vec!["core".to_string(), "voice".to_string()])
        );
        assert_eq!(c.mcp.output_schemas, Some(true));
        assert_eq!(
            c.mcp.bundles.get("voice"),
            Some(&vec!["media".to_string(), "rtp_stats".to_string()])
        );
        assert_eq!(
            Config::unknown_keys("[mcp]\ntool = [\"core\"]\n")
                .map_err(|e| format!("parses: {e:?}"))?,
            vec!["mcp.tool".to_string()],
            "a misspelled key is reported"
        );
        Ok(())
    }

    #[test]
    fn max_capture_sources_is_a_known_key_and_zero_is_refused() -> Result<(), TestError> {
        assert!(
            Config::unknown_keys("[limits]\nmax_capture_sources = 5000\n")
                .map_err(|e| format!("scan: {e:?}"))?
                .is_empty(),
            "max_capture_sources must be registered, or every user of it is warned"
        );
        let ok: Config = toml::from_str("[limits]\nmax_capture_sources = 1\n")
            .map_err(|e| format!("parses: {e:?}"))?;
        assert!(
            ok.limits.validate().is_ok(),
            "1 is the smallest valid value"
        );
        assert_eq!(ok.limits.max_capture_sources, Some(1));
        let zero: Config = toml::from_str("[limits]\nmax_capture_sources = 0\n")
            .map_err(|e| format!("parses: {e:?}"))?;
        let err = zero.limits.validate().err().ok_or("0 must be rejected")?;
        assert!(
            err.to_string().contains("max_capture_sources"),
            "error must name the key: {err}"
        );
        assert!(
            toml::from_str::<Config>("[limits]\nmax_capture_sources = -1\n").is_err(),
            "a negative value is refused when the file is read"
        );
        assert!(
            toml::from_str::<Config>("[limits]\nmax_capture_sources = \"many\"\n").is_err(),
            "a string is refused when the file is read"
        );
        Ok(())
    }

    #[test]
    fn limits_valid_values() -> Result<(), TestError> {
        let limits = LimitsConfig {
            dialog_limit: Some(50000),
            max_streams: Some(10000),
            max_reassembly: Some(5000),
            reassembly_ttl_secs: Some(30),
            hep_rate_limit: Some(25000),
            max_header_line: Some(8192),
            max_headers_per_message: Some(200),
            max_messages_per_dialog: Some(500),
            idle_compact_after_secs: Some(600),
            keep_messages_per_idle_dialog: Some(20),
            max_audio_frames: Some(1500),
            max_audio_bytes: Some(1024 * 1024 * 1024),
            mcp_max_rows: Some(1000),
            lint_max_per_rule: Some(25),
            exec_queue_depth: Some(100),
            mcp_max_body_bytes: Some(4096),
            mcp_max_response_bytes: Some(1_048_576),
            mcp_max_wait_seconds: Some(120),
            mcp_max_findings: Some(1000),
            mcp_sweep_max_files: Some(40),
            mcp_sweep_deadline_ms: Some(60_000),
            mcp_sweep_max_running: Some(8),
            mcp_sweep_max_held_results: Some(32),
            mcp_sweep_result_retention_secs: Some(1800),
            max_lost_sequences: Some(1000),
            quality_interval_secs: Some(5),
            max_groups: Some(10_000),
            max_grouped_messages: Some(200_000),
            max_metadata_file_bytes: Some(2 * 1024 * 1024 * 1024),
            max_gunzip_bytes: Some(1 << 30),
            max_tcp_buffer: Some(65536),
            api_max_rows: Some(1000),
            api_rate_limit_per_peer: Some(100),
            max_tracked_peers: Some(4096),
            metrics_max_conn: Some(16),
            max_capture_sources: None,
        };
        assert!(limits.validate().is_ok());
        Ok(())
    }

    /// Every truncation/refusal cap added for #94 parses, is registered, and
    /// refuses 0 by name.
    ///
    /// Registration is the half that fails silently: an unregistered key still
    /// parses and still works, and warns "Unknown config key" on every start —
    /// which is how an operator learns to ignore the warning that matters.
    #[test]
    fn truncation_caps_parse_are_registered_and_reject_zero() -> Result<(), TestError> {
        for key in [
            "mcp_max_body_bytes",
            "mcp_max_response_bytes",
            "mcp_max_wait_seconds",
            "mcp_sweep_max_files",
            "mcp_sweep_deadline_ms",
            "mcp_sweep_max_running",
            "mcp_sweep_max_held_results",
            "mcp_sweep_result_retention_secs",
            "max_lost_sequences",
            "max_groups",
            "max_grouped_messages",
            "max_metadata_file_bytes",
            "max_gunzip_bytes",
        ] {
            let set = format!("[limits]\n{key} = 64\n");
            let cfg: Config = toml::from_str(&set).map_err(|e| format!("valid: {e:?}"))?;
            assert!(
                Config::unknown_keys(&set)
                    .map_err(|e| format!("scan: {e:?}"))?
                    .is_empty(),
                "{key} must be registered in KNOWN_KEYS, or a file that sets it \
                 warns on every start"
            );
            assert!(cfg.limits.validate().is_ok(), "{key} = 64 must validate");
            let zeroed = format!("[limits]\n{key} = 0\n");
            let zero: Config = toml::from_str(&zeroed).map_err(|e| format!("parses: {e:?}"))?;
            let err = zero.limits.validate().err().ok_or("0 must be rejected")?;
            assert!(
                err.to_string().contains(key),
                "the refusal must name {key}, got: {err}"
            );
        }
        Ok(())
    }

    /// Each sweep ceiling is refused one past its maximum, by name, and the
    /// maximum itself validates.
    ///
    /// The flag is refused by clap from the same constants; this is the file
    /// half, so neither door is the lenient one.
    #[test]
    fn sweep_ceilings_refuse_a_value_above_their_maximum() -> Result<(), TestError> {
        for (key, max) in [
            ("mcp_sweep_max_files", MAX_MCP_SWEEP_MAX_FILES),
            ("mcp_sweep_deadline_ms", MAX_MCP_SWEEP_DEADLINE_MS),
            ("mcp_sweep_max_running", MAX_MCP_SWEEP_MAX_RUNNING),
            ("mcp_sweep_max_held_results", MAX_MCP_SWEEP_MAX_HELD_RESULTS),
            (
                "mcp_sweep_result_retention_secs",
                MAX_MCP_SWEEP_RESULT_RETENTION_SECS,
            ),
        ] {
            let at: Config = toml::from_str(&format!("[limits]\n{key} = {max}\n"))
                .map_err(|e| format!("parses: {e:?}"))?;
            assert!(at.limits.validate().is_ok(), "{key} = {max} must validate");
            let over: Config = toml::from_str(&format!("[limits]\n{key} = {}\n", max + 1))
                .map_err(|e| format!("parses: {e:?}"))?;
            let err = over
                .limits
                .validate()
                .err()
                .ok_or("one past the maximum must be refused")?;
            assert!(
                err.to_string().contains(key) && err.to_string().contains(&max.to_string()),
                "the refusal must name {key} and its maximum {max}, got: {err}"
            );
        }
        Ok(())
    }

    /// The deadline key accepts twelve hours and refuses one millisecond more.
    ///
    /// Written as numbers rather than through the constant, so a change to
    /// the constant is a change this test sees.
    #[test]
    fn the_sweep_deadline_key_accepts_twelve_hours_and_no_more() -> Result<(), TestError> {
        let at: Config = toml::from_str("[limits]\nmcp_sweep_deadline_ms = 43200000\n")
            .map_err(|e| format!("parses: {e:?}"))?;
        at.limits
            .validate()
            .map_err(|e| format!("43200000 ms is twelve hours and must validate: {e}"))?;
        let over: Config = toml::from_str("[limits]\nmcp_sweep_deadline_ms = 43200001\n")
            .map_err(|e| format!("parses: {e:?}"))?;
        let err = over
            .limits
            .validate()
            .err()
            .ok_or("43200001 ms is past twelve hours and must be refused")?;
        assert!(
            err.to_string().contains("mcp_sweep_deadline_ms"),
            "the refusal names the key: {err}"
        );
        Ok(())
    }

    /// `[security] fraud_destination` parses, is registered, and reaches the
    /// field.
    ///
    /// It was unregistered until 2026-09-06: the field existed,
    /// `Cli::fraud_destinations` read it, and setting it worked while logging
    /// `Unknown config key: security.fraud_destination` on every start. All
    /// three halves are asserted here, because registration alone would pass
    /// with a field nothing reads and parsing alone would pass with the warning
    /// still firing.
    #[test]
    fn fraud_destination_parses_is_registered_and_reaches_the_field() -> Result<(), TestError> {
        let set = "[security]\nfraud_destination = \"CU,KP\"\n";
        let cfg: Config = toml::from_str(set).map_err(|e| format!("valid: {e:?}"))?;
        assert_eq!(
            cfg.security.fraud_destination.as_deref(),
            Some("CU,KP"),
            "the value must reach the field a consumer reads"
        );
        assert!(
            Config::unknown_keys(set)
                .map_err(|e| format!("scan: {e:?}"))?
                .is_empty(),
            "an unregistered key warns on every start"
        );
        Ok(())
    }

    /// `[theme] status_bg` parses, is registered, and reaches the field.
    ///
    /// The second key the derived gate found. A different section and a
    /// different consumer — `tui::theme::apply_color` rather than the CLI — so
    /// it is not the same test twice.
    #[test]
    fn theme_status_bg_parses_is_registered_and_reaches_the_field() -> Result<(), TestError> {
        let set = "[theme]\nstatus_bg = \"blue\"\n";
        let cfg: Config = toml::from_str(set).map_err(|e| format!("valid: {e:?}"))?;
        assert_eq!(cfg.theme.status_bg.as_deref(), Some("blue"));
        assert!(
            Config::unknown_keys(set)
                .map_err(|e| format!("scan: {e:?}"))?
                .is_empty(),
            "an unregistered key warns on every start"
        );
        Ok(())
    }

    /// Every section named in `KNOWN_KEYS` is a real section of `Config`.
    ///
    /// The section-level phantom check, complementing the field-level one.
    /// A section registered under a name `Config` does not carry accepts keys
    /// that deserialize into nothing: the file parses, no warning fires, and
    /// every value in it is silently dropped — which is worse than the warning,
    /// because the operator gets no signal at all.
    ///
    /// The `""` entry is not a section. It is the list of legal top-level
    /// SECTION NAMES, which `collect_unknown_keys` checks the root against, and
    /// [`the_root_section_list_matches_the_config`] gates it separately. This
    /// test's first run reported `""` as a phantom, which was this test being
    /// wrong rather than the table.
    #[test]
    fn every_registered_section_exists_on_the_config() -> Result<(), TestError> {
        let all = serde_json::to_value(Config::default())
            .map_err(|e| format!("Config serializes: {e:?}"))?;
        let sections = all.as_object().ok_or("a table of sections")?;
        let phantom: Vec<&str> = KNOWN_KEYS
            .keys()
            .filter(|name| !name.is_empty())
            .filter(|name| !sections.contains_key(**name))
            .copied()
            .collect();
        assert!(
            phantom.is_empty(),
            "KNOWN_KEYS names sections Config does not have, so a file setting \
             them parses to nothing with no warning: {phantom:?}"
        );
        Ok(())
    }

    /// The root entry lists exactly the sections `Config` carries.
    ///
    /// `KNOWN_KEYS[""]` is what decides whether a `[section]` header is known
    /// at all, and it is written by hand beside a struct that is not. The two
    /// fail in opposite directions and both are silent: a section on `Config`
    /// and missing from the list warns `Unknown config key` on a file that is
    /// entirely correct, and a name in the list with no section behind it
    /// accepts a whole block of settings and drops every one without a word.
    #[test]
    fn the_root_section_list_matches_the_config() -> Result<(), TestError> {
        let all = serde_json::to_value(Config::default())
            .map_err(|e| format!("Config serializes: {e:?}"))?;
        let mut actual: Vec<&str> = all
            .as_object()
            .ok_or("a table of sections")?
            .keys()
            .map(String::as_str)
            .collect();
        actual.sort_unstable();

        let listed = KNOWN_KEYS
            .get("")
            .ok_or("the root entry names the legal section headers")?;
        let mut listed: Vec<&str> = listed.to_vec();
        listed.sort_unstable();

        assert_eq!(
            listed, actual,
            "the root section list and Config's sections must agree"
        );
        Ok(())
    }

    /// The `[actions]` keys are exactly the action targets sipnab knows.
    #[test]
    fn the_actions_keys_are_the_action_targets() -> Result<(), TestError> {
        let mut registered: Vec<&str> = KNOWN_KEYS["actions"].to_vec();
        registered.sort_unstable();
        let mut targets: Vec<&str> = crate::security::actions::ActionTarget::ALL
            .iter()
            .map(|t| t.name())
            .collect();
        targets.sort_unstable();
        assert_eq!(registered, targets);
        Ok(())
    }

    /// Every field of every config section is registered in `KNOWN_KEYS`.
    ///
    /// The per-key tests around this one each enumerate their own list by hand,
    /// so a field added to a struct without a matching entry passes all of them
    /// and warns `Unknown config key` on every start — which is how an operator
    /// learns to ignore the warning that matters. Two arrived that way:
    /// `security.fraud_destination` and `theme.status_bg`, both read by working
    /// code and both unregistered.
    ///
    /// This one derives the field set from the structs instead of restating it,
    /// so the enumeration cannot fall behind the code. No section uses
    /// `skip_serializing_if`, so serializing the default value yields every
    /// field, `Option::None` included.
    #[test]
    fn every_config_field_is_registered() -> Result<(), TestError> {
        let all = serde_json::to_value(Config::default())
            .map_err(|e| format!("Config serializes: {e:?}"))?;
        let sections = all.as_object().ok_or("Config is a table of sections")?;

        let mut unregistered: Vec<String> = Vec::new();
        let mut phantom: Vec<String> = Vec::new();
        for (section, body) in sections {
            let fields = body
                .as_object()
                .ok_or_else(|| format!("[{section}] must be a table"))?;
            if FREE_FORM_SECTIONS.contains(&section.as_str()) {
                assert!(
                    !KNOWN_KEYS.contains_key(section.as_str()),
                    "[{section}] is free-form and must have no KNOWN_KEYS entry"
                );
                continue;
            }
            let registered = KNOWN_KEYS
                .get(section.as_str())
                .ok_or_else(|| format!("[{section}] is a section with no KNOWN_KEYS entry"))?;
            for key in fields.keys() {
                if !registered.contains(&key.as_str()) {
                    unregistered.push(format!("{section}.{key}"));
                }
            }
            // The other direction: a registered name no field answers to means
            // a rename landed on one side only, and the config file that sets
            // the old name goes on parsing to a default nobody reads.
            for key in registered.iter() {
                if !fields.contains_key(*key) {
                    phantom.push(format!("{section}.{key}"));
                }
            }
        }
        assert!(
            unregistered.is_empty() && phantom.is_empty(),
            "KNOWN_KEYS and the config structs disagree.\n  \
             fields with no registration (warn on every start): {unregistered:?}\n  \
             registrations with no field (silently ignored):    {phantom:?}"
        );
        Ok(())
    }

    /// Every `[security] scanner_*` trigger point parses, is REGISTERED, and
    /// refuses 0 by name.
    ///
    /// Registration is the half nothing else catches. An unregistered key still
    /// parses, still deserializes, and still reaches the detector — it only
    /// warns "Unknown config key" on every start, which is how an operator
    /// learns to ignore the warning that matters. The end-to-end wiring tests
    /// in `tests/threshold_wiring_test.rs` pass either way, so they cannot
    /// stand in for this: that is #81's defect class exactly.
    /// `[hep] send_queue_mib` and `send_timeout_secs` are registered, accept
    /// the ranges their flags accept, and are refused, by name, outside them.
    #[test]
    fn the_hep_send_keys_are_registered_and_held_to_their_flags_ranges() -> Result<(), TestError> {
        for (key, lo, hi) in [
            ("send_queue_mib", 1u64, 4096u64),
            ("send_timeout_secs", 1, 300),
        ] {
            for good in [lo, hi] {
                let set = format!("[hep]\n{key} = {good}\n");
                let cfg: Config = toml::from_str(&set).map_err(|e| format!("valid: {e:?}"))?;
                assert!(
                    Config::unknown_keys(&set)
                        .map_err(|e| format!("scan: {e:?}"))?
                        .is_empty(),
                    "{key} must be registered in KNOWN_KEYS"
                );
                assert!(cfg.hep.validate().is_ok(), "{key} = {good} must validate");
            }
            for bad in [0, hi + 1] {
                let set = format!("[hep]\n{key} = {bad}\n");
                let cfg: Config = toml::from_str(&set).map_err(|e| format!("parses: {e:?}"))?;
                let err = cfg
                    .hep
                    .validate()
                    .err()
                    .ok_or_else(|| format!("{key} = {bad} must be rejected"))?;
                assert!(
                    err.to_string().contains(key),
                    "the refusal must name {key}, got: {err}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn scanner_thresholds_parse_are_registered_and_reject_zero() -> Result<(), TestError> {
        for key in [
            "scanner_behavioral_probes",
            "scanner_enumeration_targets",
            "scanner_rejected_probes",
            "scanner_unanswered_probes",
            "scanner_window_secs",
            "scanner_established_factor",
            "scanner_answer_grace_ms",
        ] {
            let set = format!("[security]\n{key} = 60\n");
            let cfg: Config = toml::from_str(&set).map_err(|e| format!("valid: {e:?}"))?;
            assert!(
                Config::unknown_keys(&set)
                    .map_err(|e| format!("scan: {e:?}"))?
                    .is_empty(),
                "{key} must be registered in KNOWN_KEYS, or a file that sets it \
                 warns on every start"
            );
            assert!(cfg.security.validate().is_ok(), "{key} = 60 must validate");
            let zeroed = format!("[security]\n{key} = 0\n");
            let zero: Config = toml::from_str(&zeroed).map_err(|e| format!("parses: {e:?}"))?;
            let err = zero.security.validate().err().ok_or("0 must be rejected")?;
            assert!(
                err.to_string().contains(key),
                "the refusal must name {key}, got: {err}"
            );
        }
        Ok(())
    }

    /// The two `[security] reg_flood_*` policy keys parse, are REGISTERED, and
    /// refuse zero and absurd values by name, with the range in the message.
    ///
    /// The bounds come from the detector's own constants, the ones the clap
    /// flags use, so the file and the flag cannot disagree about what is
    /// absurd.
    #[test]
    fn reg_flood_policy_keys_parse_are_registered_and_refuse_absurd_values() -> Result<(), TestError>
    {
        use crate::security::reg_flood::{
            MAX_TRANSACTION_TIMEOUT_MS, MAX_WINDOW_SECS, MIN_TRANSACTION_TIMEOUT_MS,
        };
        let cases: [(&str, u64, &[u64]); 2] = [
            ("reg_flood_window_secs", 10, &[0, MAX_WINDOW_SECS + 1]),
            (
                "reg_flood_transaction_timeout_ms",
                64_000,
                &[
                    0,
                    MIN_TRANSACTION_TIMEOUT_MS - 1,
                    MAX_TRANSACTION_TIMEOUT_MS + 1,
                ],
            ),
        ];
        for (key, good, bad) in cases {
            let set = format!("[security]\n{key} = {good}\n");
            let cfg: Config = toml::from_str(&set).map_err(|e| format!("valid: {e:?}"))?;
            assert!(
                Config::unknown_keys(&set)
                    .map_err(|e| format!("scan: {e:?}"))?
                    .is_empty(),
                "{key} must be registered in KNOWN_KEYS, or a file that sets it \
                 warns on every start"
            );
            assert!(
                cfg.security.validate().is_ok(),
                "{key} = {good} must validate"
            );
            for &v in bad {
                let text = format!("[security]\n{key} = {v}\n");
                let cfg: Config = toml::from_str(&text).map_err(|e| format!("parses: {e:?}"))?;
                let err = cfg
                    .security
                    .validate()
                    .err()
                    .ok_or("an absurd value must be refused")?;
                let msg = err.to_string();
                assert!(
                    msg.contains(key) && msg.contains(&v.to_string()),
                    "the refusal of {key} = {v} must name the key and the value, got: {msg}"
                );
            }
        }
        Ok(())
    }

    /// Both `[security]` fraud WINDOWS parse, are REGISTERED, and refuse 0 by
    /// name.
    ///
    /// The counts were registered by #68 and the windows were not, which is
    /// the half that fails silently: an unregistered key still parses, still
    /// deserializes, and still reaches the detector, warning only "Unknown
    /// config key" on every start.
    #[test]
    fn fraud_windows_parse_are_registered_and_reject_zero() -> Result<(), TestError> {
        for key in ["fraud_volume_window_secs", "fraud_wangiri_window_secs"] {
            let set = format!("[security]\n{key} = 900\n");
            let cfg: Config = toml::from_str(&set).map_err(|e| format!("valid: {e:?}"))?;
            assert!(
                Config::unknown_keys(&set)
                    .map_err(|e| format!("scan: {e:?}"))?
                    .is_empty(),
                "{key} must be registered in KNOWN_KEYS, or a file that sets it \
                 warns on every start"
            );
            assert!(cfg.security.validate().is_ok(), "{key} = 900 must validate");
            let zeroed = format!("[security]\n{key} = 0\n");
            let zero: Config = toml::from_str(&zeroed).map_err(|e| format!("parses: {e:?}"))?;
            let err = zero.security.validate().err().ok_or("0 must be rejected")?;
            assert!(
                err.to_string().contains(key),
                "the refusal must name {key}, got: {err}"
            );
        }
        Ok(())
    }

    /// `[sip] leg_correlation_window_ms` parses, is REGISTERED, and refuses 0
    /// by name.
    ///
    /// `--leg-correlation-window` refuses 0 through clap, so the file has to
    /// refuse it too or it becomes the lenient way in — the rule
    /// `kill_rate_limit` already follows.
    #[test]
    fn leg_correlation_window_parses_is_registered_and_rejects_zero() -> Result<(), TestError> {
        let set = "[sip]\nleg_correlation_window_ms = 8000\n";
        let cfg: Config = toml::from_str(set).map_err(|e| format!("valid: {e:?}"))?;
        assert_eq!(cfg.sip.leg_correlation_window_ms, Some(8000));
        assert!(
            Config::unknown_keys(set)
                .map_err(|e| format!("scan: {e:?}"))?
                .is_empty(),
            "leg_correlation_window_ms must be registered in KNOWN_KEYS, or a \
             file that sets it warns on every start"
        );
        assert!(cfg.sip.validate().is_ok(), "8000 must validate");

        let zero: Config = toml::from_str("[sip]\nleg_correlation_window_ms = 0\n")
            .map_err(|e| format!("parses: {e:?}"))?;
        let err = zero.sip.validate().err().ok_or("0 must be rejected")?;
        assert!(
            err.to_string().contains("leg_correlation_window_ms"),
            "the refusal must name the key, got: {err}"
        );
        Ok(())
    }

    /// T9 (config): the three `[sip] th_callid_*` keys parse, are registered,
    /// and the refusals never echo a value given as a secret.
    #[test]
    fn th_callid_keys_parse_register_and_refuse() -> Result<(), TestError> {
        let set = "[sip]\nth_callid_secret_file = \"/etc/sipnab/th.secret\"\n\
                   th_callid_prefix = \"SIPSSERT_\"\n";
        let cfg: Config = toml::from_str(set).map_err(|e| format!("valid: {e:?}"))?;
        assert_eq!(
            cfg.sip.th_callid_secret_file.as_deref(),
            Some(std::path::Path::new("/etc/sipnab/th.secret")),
            "th_callid_secret_file must parse as the path written"
        );
        assert_eq!(
            cfg.sip.th_callid_prefix.as_deref(),
            Some("SIPSSERT_"),
            "th_callid_prefix must parse as the prefix written"
        );
        let both =
            "[sip]\nth_callid_secret_file = \"/x\"\nth_callid_secret = \"opensips-default\"\n";
        for text in [set, both] {
            assert!(
                Config::unknown_keys(text)
                    .map_err(|e| format!("scan: {e:?}"))?
                    .is_empty(),
                "th_callid keys must be registered in KNOWN_KEYS"
            );
        }
        let refuse = |text: &str, needle: &str| -> Result<(), TestError> {
            let cfg: Config = toml::from_str(text).map_err(|e| format!("parses: {e:?}"))?;
            let err = cfg
                .sip
                .validate()
                .err()
                .ok_or_else(|| format!("must be refused: {text:?}"))?
                .to_string();
            assert!(err.contains(needle), "{err:?} lacks {needle:?}");
            assert!(!err.contains("hunter2-0100"), "{err:?} echoes the secret");
            Ok(())
        };
        #[cfg(feature = "tls")]
        {
            assert!(
                cfg.sip.validate().is_ok(),
                "a secret file with a prefix is a valid [sip] table"
            );
            let default_only: Config =
                toml::from_str("[sip]\nth_callid_secret = \"opensips-default\"\n")
                    .map_err(|e| format!("parses: {e:?}"))?;
            assert!(
                default_only.sip.validate().is_ok(),
                "the opensips-default opt-in alone is a valid [sip] table"
            );
            refuse(both, "not both")?;
            refuse(
                "[sip]\nth_callid_secret = \"hunter2-0100\"\n",
                "th_callid_secret_file",
            )?;
            refuse(
                "[sip]\nth_callid_secret_file = \"/x\"\nth_callid_prefix = \"\"\n",
                "th_callid_prefix",
            )?;
            refuse(
                "[sip]\nth_callid_prefix = \"X_\"\n",
                "needs th_callid_secret_file",
            )?;
            refuse(
                "[sip]\nth_callid_secret_file = \"\"\n",
                "th_callid_secret_file must not be empty",
            )?;
        }
        #[cfg(not(feature = "tls"))]
        refuse(set, "tls")?;
        // A secret typed into the config is never written back out.
        let typed: Config = toml::from_str("[sip]\nth_callid_secret = \"hunter2-0100\"\n")
            .map_err(|e| format!("parses: {e:?}"))?;
        let shown = toml::to_string(&typed)?;
        assert!(!shown.contains("hunter2-0100"), "{shown}");
        assert!(
            !format!("{typed:?}").contains("hunter2-0100"),
            "Debug of a config must not show a secret typed into th_callid_secret"
        );
        Ok(())
    }

    /// The two `[sip] th_mapping_*` keys parse and are registered, and 0,
    /// which would hold no mapping or keep none, is refused naming the key.
    #[test]
    fn th_mapping_keys_parse_register_and_refuse_zero() -> Result<(), TestError> {
        let text = "[sip]\nth_mapping_max = 5000\nth_mapping_ttl_secs = 120\n";
        let cfg: Config = toml::from_str(text).map_err(|e| format!("valid: {e:?}"))?;
        assert_eq!(cfg.sip.th_mapping_max, Some(5000), "th_mapping_max parses");
        assert_eq!(
            cfg.sip.th_mapping_ttl_secs,
            Some(120),
            "th_mapping_ttl_secs parses"
        );
        assert!(cfg.sip.validate().is_ok(), "both in range are valid");
        assert!(
            Config::unknown_keys(text)
                .map_err(|e| format!("scan: {e:?}"))?
                .is_empty(),
            "th_mapping keys must be registered in KNOWN_KEYS"
        );
        for (text, key) in [
            ("[sip]\nth_mapping_max = 0\n", "th_mapping_max"),
            ("[sip]\nth_mapping_ttl_secs = 0\n", "th_mapping_ttl_secs"),
        ] {
            let cfg: Config = toml::from_str(text).map_err(|e| format!("parses: {e:?}"))?;
            let err = cfg
                .sip
                .validate()
                .err()
                .ok_or_else(|| format!("0 must be refused: {text:?}"))?
                .to_string();
            assert!(err.contains(key), "{err:?} does not name {key}");
        }
        Ok(())
    }

    /// `dialog_limit = 0` is rejected, naming the key.
    #[test]
    fn limits_zero_dialog_limit_rejected() -> Result<(), TestError> {
        let limits = LimitsConfig {
            dialog_limit: Some(0),
            ..Default::default()
        };
        let err = limits
            .validate()
            .err()
            .ok_or("validate() must refuse this")?;
        assert!(err.to_string().contains("dialog_limit"));
        Ok(())
    }

    /// `[names] dns_cache_entries = 0` is rejected, naming the key: the flag
    /// `--dns-cache-entries` already refuses 0, so the file must too. `[names]`
    /// had no validator wired into startup at all.
    #[test]
    fn names_zero_dns_cache_entries_rejected() -> Result<(), TestError> {
        let names = NamesConfig {
            dns_cache_entries: Some(0),
            ..Default::default()
        };
        let err = names
            .validate()
            .err()
            .ok_or("validate() must refuse this")?;
        assert!(err.to_string().contains("dns_cache_entries"));
        Ok(())
    }

    /// A positive `dns_cache_entries` validates.
    #[test]
    fn names_positive_dns_cache_entries_ok() -> Result<(), TestError> {
        let names = NamesConfig {
            dns_cache_entries: Some(4096),
            ..Default::default()
        };
        assert!(names.validate().is_ok());
        Ok(())
    }

    /// `max_streams = 0` is rejected, naming the key.
    #[test]
    fn limits_zero_max_streams_rejected() -> Result<(), TestError> {
        let limits = LimitsConfig {
            max_streams: Some(0),
            ..Default::default()
        };
        let err = limits
            .validate()
            .err()
            .ok_or("validate() must refuse this")?;
        assert!(err.to_string().contains("max_streams"));
        Ok(())
    }

    /// `max_reassembly = 0` is rejected, naming the key.
    #[test]
    fn limits_zero_max_reassembly_rejected() -> Result<(), TestError> {
        let limits = LimitsConfig {
            max_reassembly: Some(0),
            ..Default::default()
        };
        let err = limits
            .validate()
            .err()
            .ok_or("validate() must refuse this")?;
        assert!(err.to_string().contains("max_reassembly"));
        Ok(())
    }

    /// `max_header_line` below the 256-byte floor is rejected.
    #[test]
    fn limits_small_max_header_line_rejected() -> Result<(), TestError> {
        let limits = LimitsConfig {
            max_header_line: Some(255),
            ..Default::default()
        };
        let err = limits
            .validate()
            .err()
            .ok_or("validate() must refuse this")?;
        assert!(err.to_string().contains("max_header_line"));
        Ok(())
    }

    /// `max_header_line = 256` (the boundary) is accepted.
    #[test]
    fn limits_min_max_header_line_accepted() -> Result<(), TestError> {
        let limits = LimitsConfig {
            max_header_line: Some(256),
            ..Default::default()
        };
        assert!(limits.validate().is_ok());
        Ok(())
    }

    /// `max_headers_per_message = 0` is rejected, naming the key.
    #[test]
    fn limits_zero_max_headers_per_message_rejected() -> Result<(), TestError> {
        let limits = LimitsConfig {
            max_headers_per_message: Some(0),
            ..Default::default()
        };
        let err = limits
            .validate()
            .err()
            .ok_or("validate() must refuse this")?;
        assert!(err.to_string().contains("max_headers_per_message"));
        Ok(())
    }

    /// `max_messages_per_dialog = 0` is rejected, naming the key.
    #[test]
    fn limits_zero_max_messages_per_dialog_rejected() -> Result<(), TestError> {
        let limits = LimitsConfig {
            max_messages_per_dialog: Some(0),
            ..Default::default()
        };
        let err = limits
            .validate()
            .err()
            .ok_or("validate() must refuse this")?;
        assert!(err.to_string().contains("max_messages_per_dialog"));
        Ok(())
    }

    /// `max_audio_bytes` below 1 MiB, zero included, is rejected naming the
    /// key and the minimum; 1 MiB itself is accepted.
    #[test]
    fn limits_max_audio_bytes_below_the_minimum_rejected() -> Result<(), TestError> {
        for bad in [0u64, 1, 1024 * 1024 - 1] {
            let limits = LimitsConfig {
                max_audio_bytes: Some(bad),
                ..Default::default()
            };
            let err = limits
                .validate()
                .err()
                .ok_or_else(|| format!("validate() must refuse {bad}"))?;
            let text = err.to_string();
            assert!(text.contains("max_audio_bytes"), "{text}");
            assert!(text.contains("1048576"), "names the minimum: {text}");
        }
        let ok = LimitsConfig {
            max_audio_bytes: Some(1024 * 1024),
            ..Default::default()
        };
        ok.validate()?;
        Ok(())
    }

    /// `max_audio_frames = 0` is rejected, naming the key.
    #[test]
    fn limits_zero_max_audio_frames_rejected() -> Result<(), TestError> {
        let limits = LimitsConfig {
            max_audio_frames: Some(0),
            ..Default::default()
        };
        let err = limits
            .validate()
            .err()
            .ok_or("validate() must refuse this")?;
        assert!(err.to_string().contains("max_audio_frames"));
        Ok(())
    }

    /// The shipped starter config lists the paths sipnab actually searches.
    ///
    /// It listed `./sipnab.toml` first — which `default_config_paths` never
    /// probes — and omitted `/etc/sipnab/sipnab.toml`, which it does. A reader
    /// following the comment copied the file where sipnab would never look,
    /// and the loader is lenient: a config it does not find produces no
    /// warning, so the run silently used defaults.
    ///
    /// Compares the paths in the header comment against the real list, in both
    /// directions and in order, so neither a stale entry nor a missing one
    /// survives.
    #[test]
    fn the_starter_config_lists_the_paths_that_are_searched() -> Result<(), TestError> {
        let example = include_str!("../contrib/sipnabrc.example");
        let listed: Vec<String> = example
            .lines()
            .skip_while(|l| !l.contains("locations sipnab searches"))
            .skip(1)
            .take_while(|l| l.starts_with("#   "))
            .map(|l| l.trim_start_matches('#').trim().to_string())
            .collect();
        assert!(
            listed.len() >= 2,
            "no search paths found in the starter config's header; the scan \
             stopped matching and this gate checks nothing: {listed:?}"
        );

        // `~` in the comment against the real home in the path list.
        let home = home_dir().ok_or("a home directory to compare against")?;
        let real: Vec<String> = default_config_paths()
            .iter()
            .map(|p| {
                p.strip_prefix(&home).map_or_else(
                    |_| p.display().to_string(),
                    |rest| format!("~/{}", rest.display()),
                )
            })
            .collect();

        assert_eq!(
            listed, real,
            "the starter config advertises a different search order from the \
             one `default_config_paths` uses. A reader copies the file where \
             the comment says, and a lenient loader never tells them it was \
             not read."
        );
        Ok(())
    }

    /// The working directory is not searched, and the example does not claim it.
    ///
    /// Named separately because it is the specific wrong entry that shipped,
    /// and because the order comparison above would also pass if BOTH the code
    /// and the comment gained `./sipnab.toml` — this says the behavior itself
    /// is what it is.
    #[test]
    fn there_is_no_working_directory_config_search() -> Result<(), TestError> {
        assert!(
            !default_config_paths()
                .iter()
                .any(|p| p == std::path::Path::new("sipnab.toml")
                    || p == std::path::Path::new("./sipnab.toml")),
            "a working-directory search would make a config's effect depend on \
             where the operator happened to be standing"
        );
        Ok(())
    }

    /// A path in a config file can be written relative to whoever is running.
    ///
    /// The motivating case is `sudo -i`: a saved capture belongs in the
    /// invoking user's directory, not root's, and only `${SUDO_USER}` can say
    /// which one that is at the moment the file is read.
    #[test]
    fn a_config_value_expands_a_set_variable() -> Result<(), TestError> {
        let env = |name: &str| match name {
            "SUDO_USER" => Some("norm".to_string()),
            _ => None,
        };
        assert_eq!(
            expand_env_vars("/home/${SUDO_USER}/captures", &env)?,
            "/home/norm/captures"
        );
        // More than one, and adjacent to each other, with no separator to
        // accidentally delimit them.
        let env2 = |name: &str| match name {
            "A" => Some("x".to_string()),
            "B" => Some("y".to_string()),
            _ => None,
        };
        assert_eq!(expand_env_vars("${A}${B}", &env2)?, "xy");
        Ok(())
    }

    /// An unset variable REFUSES rather than expanding to nothing.
    ///
    /// Empty is the dangerous answer for the setting this feature exists to
    /// serve: `/home/${SUDO_USER}/captures` with `SUDO_USER` unset becomes
    /// `/home//captures`, which is a real, writable, wrong directory. A
    /// refusal names the variable and stops; an empty expansion writes the
    /// operator's capture somewhere they will not look for it.
    #[test]
    fn an_unset_variable_is_refused_not_emptied() -> Result<(), TestError> {
        let env = |_: &str| None;
        let err = expand_env_vars("/home/${SUDO_USER}/x", &env)
            .err()
            .ok_or("an unset variable must not expand")?;
        assert!(
            err.contains("SUDO_USER"),
            "the refusal must name the variable, got {err:?}"
        );
        Ok(())
    }

    /// `$$` is the escape, and it collapses everywhere rather than only in
    /// front of a brace. A rule with an exception is a rule nobody can apply
    /// from memory.
    #[test]
    fn a_literal_dollar_is_written_twice() -> Result<(), TestError> {
        let env = |_: &str| Some("EXPANDED".to_string());
        assert_eq!(expand_env_vars("$${HOME}", &env)?, "${HOME}");
        assert_eq!(expand_env_vars("cost: $$5", &env)?, "cost: $5");
        assert_eq!(expand_env_vars("$$$$", &env)?, "$$");
        Ok(())
    }

    /// A lone `$` that opens nothing is data, not syntax. Shell-style bare
    /// `$NAME` is deliberately NOT expanded: braces are the whole syntax, so
    /// there is no second form to remember and no ambiguity about where a
    /// name ends.
    #[test]
    fn a_bare_dollar_name_is_left_alone() -> Result<(), TestError> {
        let env = |_: &str| Some("EXPANDED".to_string());
        assert_eq!(expand_env_vars("$HOME/x", &env)?, "$HOME/x");
        assert_eq!(expand_env_vars("100$", &env)?, "100$");
        Ok(())
    }

    /// An unterminated `${` is a typo, and reading it as literal text would
    /// hide the typo in a path that then silently does not exist.
    #[test]
    fn an_unterminated_expansion_is_refused() -> Result<(), TestError> {
        let env = |_: &str| Some("EXPANDED".to_string());
        for bad in ["${HOME", "${", "a${B"] {
            assert!(
                expand_env_vars(bad, &env).is_err(),
                "{bad:?} is unterminated and must be refused"
            );
        }
        Ok(())
    }

    /// An empty or non-identifier name is refused rather than looked up. A
    /// lookup of `""` would consult the environment for a variable that
    /// cannot exist, and `${A-B}` is shell default-value syntax that this is
    /// deliberately not implementing — accepting it silently would be worse
    /// than saying so.
    #[test]
    fn a_malformed_variable_name_is_refused() -> Result<(), TestError> {
        let env = |_: &str| Some("EXPANDED".to_string());
        for bad in ["${}", "${1ABC}", "${A-B}", "${A B}", "${A:-x}"] {
            assert!(
                expand_env_vars(bad, &env).is_err(),
                "{bad:?} is not an identifier and must be refused"
            );
        }
        Ok(())
    }

    /// The expansion reaches every string in the document, at any depth, and
    /// touches nothing that is not a string.
    ///
    /// A rule applied to the top level only would work in exactly the cases a
    /// test author thinks of and fail on the nested tables that make up most
    /// of this config.
    #[test]
    fn expansion_reaches_nested_tables_and_arrays() -> Result<(), TestError> {
        let env = |name: &str| match name {
            "U" => Some("norm".to_string()),
            _ => None,
        };
        let mut value: toml::Value = toml::from_str(
            r#"
            top = "/home/${U}"
            port = 5060
            enabled = true
            list = ["${U}", "plain"]

            [outer]
            nested = "${U}"

            [[outer.rows]]
            deep = "x/${U}"
            "#,
        )
        .map_err(|e| format!("fixture parses: {e:?}"))?;
        expand_env_in_value(&mut value, &env)
            .map_err(|e| format!("all variables are set: {e:?}"))?;

        assert_eq!(value["top"].as_str(), Some("/home/norm"));
        assert_eq!(value["list"][0].as_str(), Some("norm"));
        assert_eq!(value["list"][1].as_str(), Some("plain"));
        assert_eq!(value["outer"]["nested"].as_str(), Some("norm"));
        assert_eq!(value["outer"]["rows"][0]["deep"].as_str(), Some("x/norm"));
        // Non-strings are untouched, and still the type they were.
        assert_eq!(value["port"].as_integer(), Some(5060));
        assert_eq!(value["enabled"].as_bool(), Some(true));
        Ok(())
    }

    /// The refusal says WHICH setting refused, not merely which variable.
    ///
    /// A config carries dozens of strings. "SUDO_USER is not set" sends the
    /// operator hunting; "crash.report_dir: ..." does not.
    ///
    /// `report_dir` is a `PathBuf`, not a `String`, which also pins that the
    /// expansion happens on the parsed document and not on fields that
    /// happen to deserialize as strings.
    #[test]
    fn the_refusal_names_the_setting_it_came_from() -> Result<(), TestError> {
        let env = |_: &str| None;
        let mut value: toml::Value = toml::from_str(
            r#"
            [crash]
            report_dir = "/home/${SUDO_USER}/x"
            "#,
        )
        .map_err(|e| format!("fixture parses: {e:?}"))?;
        let err = expand_env_in_value(&mut value, &env).err().ok_or("unset")?;
        assert!(
            err.contains("crash.report_dir"),
            "the refusal must name the key path, got {err:?}"
        );
        assert!(err.contains("SUDO_USER"), "and the variable, got {err:?}");
        Ok(())
    }

    /// The expander is wired into the load path, not merely present.
    ///
    /// A pure function with its own tests proves the rule; only this proves
    /// that a config file on disk goes through it.
    #[test]
    fn a_loaded_config_expands_a_variable_in_a_string_setting() -> Result<(), TestError> {
        let env = |name: &str| match name {
            "IFACE" => Some("eth0".to_string()),
            _ => None,
        };
        let cfg = Config::parse_toml_with_env("[capture]\ndevice = \"${IFACE}\"\n", None, &env)
            .map_err(|e| format!("the variable is set: {e:?}"))?;
        assert_eq!(cfg.capture.device.as_deref(), Some("eth0"));
        Ok(())
    }

    /// The refusal reaches the operator as a config error naming the file,
    /// the setting and the variable — not as a parse failure about TOML,
    /// which the file is.
    #[test]
    fn a_loaded_config_refuses_an_unset_variable() -> Result<(), TestError> {
        let env = |_: &str| None;
        let err = Config::parse_toml_with_env(
            "[capture]\ndevice = \"${IFACE}\"\n",
            Some(std::path::Path::new("/etc/sipnab/sipnab.toml")),
            &env,
        )
        .err()
        .ok_or("an unset variable must not load")?;
        let msg = err.to_string();
        assert!(matches!(err, crate::Error::ConfigInvalid(_)), "got {err:?}");
        for expected in ["/etc/sipnab/sipnab.toml", "capture.device", "IFACE"] {
            assert!(
                msg.contains(expected),
                "the refusal must name {expected:?}, got {msg:?}"
            );
        }
        Ok(())
    }

    /// A value the environment supplies is DATA, and cannot introduce syntax.
    ///
    /// If `${A}` expanded to `${B}` and that were expanded in turn, an
    /// operator's environment could reach a variable the config never named —
    /// and a self-referential pair would not terminate at all.
    #[test]
    fn an_expansion_is_not_itself_expanded() -> Result<(), TestError> {
        let env = |name: &str| match name {
            "A" => Some("${B}".to_string()),
            "B" => Some("should not appear".to_string()),
            _ => None,
        };
        assert_eq!(expand_env_vars("${A}", &env)?, "${B}");
        Ok(())
    }

    // ── [crash] report_dir default ────────────────────────────────────

    /// The packaged unit runs as `sipnab`, whose home is `/nonexistent`, and
    /// grants `StateDirectory=sipnab`. systemd exports that grant as
    /// `$STATE_DIRECTORY`, and it is the one writable directory the service
    /// has, so the default is that directory and not the home.
    #[test]
    fn a_service_writes_crash_reports_to_its_state_directory() {
        let dir = default_report_dir(
            Some(std::ffi::OsStr::new("/var/lib/sipnab")),
            Some(Path::new("/nonexistent")),
            Path::new("/tmp/sipnab"),
        );
        assert_eq!(
            dir,
            PathBuf::from("/var/lib/sipnab"),
            "the state directory wins over the home"
        );
    }

    /// An interactive run has no `$STATE_DIRECTORY`, and keeps the XDG state
    /// directory under the home.
    #[test]
    fn an_interactive_run_writes_crash_reports_under_its_home() {
        let dir = default_report_dir(None, Some(Path::new("/home/u")), Path::new("/tmp/sipnab"));
        assert_eq!(
            dir,
            PathBuf::from("/home/u/.local/state/sipnab"),
            "no state directory: the XDG directory under the home"
        );
    }

    /// systemd separates several `StateDirectory=` entries with `:`. The
    /// first is the one the unit names first.
    #[test]
    fn the_first_of_several_state_directories_is_used() {
        let dir = default_report_dir(
            Some(std::ffi::OsStr::new("/var/lib/sipnab:/var/lib/other")),
            None,
            Path::new("/tmp/sipnab"),
        );
        assert_eq!(
            dir,
            PathBuf::from("/var/lib/sipnab"),
            "the first of several entries"
        );
    }

    /// An empty or relative `$STATE_DIRECTORY` did not come from systemd,
    /// which always exports absolute paths, and a relative one would depend
    /// on the working directory. Both fall through to the home.
    #[test]
    fn an_empty_or_relative_state_directory_is_ignored() {
        for value in ["", "relative/dir", ":/var/lib/sipnab"] {
            let dir = default_report_dir(
                Some(std::ffi::OsStr::new(value)),
                Some(Path::new("/home/u")),
                Path::new("/tmp/sipnab"),
            );
            assert_eq!(
                dir,
                PathBuf::from("/home/u/.local/state/sipnab"),
                "STATE_DIRECTORY={value:?}"
            );
        }
    }

    /// With neither variable, reports go to a `sipnab` directory under the
    /// system temporary directory.
    #[test]
    fn with_no_home_and_no_state_directory_reports_go_to_temp() {
        let dir = default_report_dir(None, None, Path::new("/tmp/sipnab"));
        assert_eq!(
            dir,
            PathBuf::from("/tmp/sipnab"),
            "neither variable: the temporary directory"
        );
    }
}

#[cfg(test)]
mod config_preservation_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// **A read failure must never become an empty configuration.**
    ///
    /// Both save paths read the existing file, merge one section into it, and
    /// write the result atomically. `unwrap_or_default()` turned every read
    /// failure -- permission denied, invalid UTF-8, a directory -- into an
    /// empty string, so the merge produced a file containing ONLY the section
    /// being saved and the atomic write committed it faithfully. Saving TUI
    /// columns could therefore erase every unrelated setting, and atomicity
    /// guaranteed the erasure was clean.
    ///
    /// Invalid UTF-8 is the deterministic case: no privilege tricks, no
    /// filesystem setup, and a real thing to find in a config someone edited
    /// with the wrong encoding.
    #[test]
    fn a_config_that_cannot_be_read_is_not_replaced_by_an_empty_one() -> Result<(), TestError> {
        for label in ["display columns", "manual mappings"] {
            let dir = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
            let path = dir.path().join("sipnabrc");
            // Valid TOML in the file, but not valid UTF-8.
            let original: Vec<u8> =
                b"[display]\nvisible_columns = [\"from\"]\n# \xff\xfe\n".to_vec();
            std::fs::write(&path, &original).map_err(|e| format!("write fixture: {e:?}"))?;

            let result = if label == "display columns" {
                write_display_columns_file(&path, &["from".to_string()])
            } else {
                write_manual_mappings_file(&path, &[("a".to_string(), "b".to_string())])
            };
            let after =
                std::fs::read(&path).map_err(|e| format!("still readable as bytes: {e:?}"))?;

            assert!(
                result.is_err(),
                "{label}: an unreadable config must be reported, not silently replaced"
            );
            assert_eq!(
                after, original,
                "{label}: the original bytes must survive a failed save"
            );
        }
        Ok(())
    }

    /// The ordinary case still works: no file yet means start from empty.
    #[test]
    fn a_missing_config_is_still_created() -> Result<(), TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("temp dir: {e:?}"))?;
        let path = dir.path().join("nested/sipnabrc");
        write_display_columns_file(&path, &["from".to_string(), "to".to_string()])
            .map_err(|e| format!("a missing file is created, not an error: {e:?}"))?;
        let written = std::fs::read_to_string(&path).map_err(|e| format!("created: {e:?}"))?;
        assert!(written.contains("visible_columns"), "wrote: {written}");
        Ok(())
    }
}

#[cfg(test)]
mod save_target_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    fn home() -> PathBuf {
        PathBuf::from("/home/u")
    }

    fn user() -> PathBuf {
        home().join(".config/sipnab/sipnab.toml")
    }

    #[test]
    fn a_run_that_loaded_the_xdg_file_saves_into_it() -> Result<(), TestError> {
        let f = home().join(".config/sipnab/sipnab.toml");
        assert_eq!(save_target(Some(&f), Some(&user())), Ok(f));
        Ok(())
    }

    #[test]
    fn a_run_that_loaded_sipnabrc_saves_into_sipnabrc() -> Result<(), TestError> {
        let f = home().join(".sipnabrc");
        assert_eq!(
            save_target(Some(&f), Some(&user())),
            Ok(f),
            "writing ~/.config/sipnab/sipnab.toml instead creates a file that \
             shadows ~/.sipnabrc on every later run"
        );
        Ok(())
    }

    #[test]
    fn a_run_given_an_explicit_file_saves_into_that_file() -> Result<(), TestError> {
        let f = PathBuf::from("/srv/voip/sipnab.toml");
        assert_eq!(save_target(Some(&f), Some(&user())), Ok(f));
        Ok(())
    }

    #[test]
    fn a_run_that_loaded_the_system_file_refuses_to_save() -> Result<(), TestError> {
        let err = save_target(Some(Path::new(SYSTEM_CONFIG_PATH)), Some(&user()))
            .err()
            .ok_or("a user file would shadow every setting in /etc")?;
        assert!(err.contains(SYSTEM_CONFIG_PATH), "{err}");
        assert!(
            err.contains("~/.config/sipnab/sipnab.toml"),
            "names where to copy it: {err}"
        );
        Ok(())
    }

    #[test]
    fn a_run_with_no_file_saves_into_the_user_file() -> Result<(), TestError> {
        assert_eq!(
            save_target(None, Some(&user())),
            Ok(home().join(".config/sipnab/sipnab.toml"))
        );
        Ok(())
    }

    #[test]
    fn a_run_with_no_file_and_no_home_refuses_to_save() -> Result<(), TestError> {
        let err = save_target(None, None).err().ok_or("nowhere to write")?;
        assert!(err.contains("$HOME"), "{err}");
        Ok(())
    }
}

#[cfg(test)]
mod config_locations_tests {
    use super::*;
    use std::ffi::OsStr;

    type TestError = Box<dyn std::error::Error>;

    fn home() -> PathBuf {
        PathBuf::from("/home/u")
    }

    // ── $XDG_CONFIG_HOME ─────────────────────────────────────────────

    #[test]
    fn xdg_config_home_moves_the_user_file() -> Result<(), TestError> {
        let paths = config_search_paths(Some(&home()), Some(OsStr::new("/srv/xdg")));
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/srv/xdg/sipnab/sipnab.toml"),
                home().join(".sipnabrc"),
                PathBuf::from(SYSTEM_CONFIG_PATH),
            ]
        );
        Ok(())
    }

    #[test]
    fn without_xdg_config_home_the_user_file_is_under_dot_config() -> Result<(), TestError> {
        let paths = config_search_paths(Some(&home()), None);
        assert_eq!(paths[0], home().join(".config/sipnab/sipnab.toml"));
        Ok(())
    }

    #[test]
    fn an_empty_xdg_config_home_counts_as_unset() -> Result<(), TestError> {
        // XDG Base Directory spec: "If $XDG_CONFIG_HOME is either not set or
        // empty, a default equal to $HOME/.config should be used."
        let paths = config_search_paths(Some(&home()), Some(OsStr::new("")));
        assert_eq!(paths[0], home().join(".config/sipnab/sipnab.toml"));
        Ok(())
    }

    #[test]
    fn a_relative_xdg_config_home_is_ignored() -> Result<(), TestError> {
        // The spec: "All paths set in these environment variables must be
        // absolute. If an implementation encounters a relative path ... it
        // should consider the path invalid and ignore it."
        let paths = config_search_paths(Some(&home()), Some(OsStr::new("relative/dir")));
        assert_eq!(paths[0], home().join(".config/sipnab/sipnab.toml"));
        Ok(())
    }

    #[test]
    fn with_no_home_and_no_xdg_only_the_system_file_is_searched() -> Result<(), TestError> {
        assert_eq!(
            config_search_paths(None, None),
            vec![PathBuf::from(SYSTEM_CONFIG_PATH)]
        );
        Ok(())
    }

    #[test]
    fn xdg_config_home_without_home_still_names_the_user_file() -> Result<(), TestError> {
        let paths = config_search_paths(None, Some(OsStr::new("/srv/xdg")));
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/srv/xdg/sipnab/sipnab.toml"),
                PathBuf::from(SYSTEM_CONFIG_PATH)
            ]
        );
        Ok(())
    }

    #[test]
    fn the_user_file_follows_xdg_config_home() -> Result<(), TestError> {
        assert_eq!(
            user_config_file(Some(&home()), Some(OsStr::new("/srv/xdg"))),
            Some(PathBuf::from("/srv/xdg/sipnab/sipnab.toml"))
        );
        assert_eq!(user_config_file(None, None), None);
        Ok(())
    }

    // ── first found, and what it shadows ─────────────────────────────

    #[test]
    fn the_first_existing_candidate_is_used_and_the_rest_are_reported() -> Result<(), TestError> {
        let c = config_search_paths(Some(&home()), None);
        let (used, shadowed) = pick_config(&c, |p| p != Path::new(SYSTEM_CONFIG_PATH) || true);
        assert_eq!(used, Some(c[0].clone()));
        assert_eq!(shadowed, vec![c[1].clone(), c[2].clone()]);
        Ok(())
    }

    #[test]
    fn a_lone_file_shadows_nothing() -> Result<(), TestError> {
        let c = config_search_paths(Some(&home()), None);
        let rc = c[1].clone();
        let (used, shadowed) = pick_config(&c, |p| p == rc);
        assert_eq!(used, Some(rc));
        assert!(shadowed.is_empty());
        Ok(())
    }

    #[test]
    fn no_file_uses_nothing_and_shadows_nothing() -> Result<(), TestError> {
        let c = config_search_paths(Some(&home()), None);
        let (used, shadowed) = pick_config(&c, |_| false);
        assert_eq!(used, None);
        assert!(shadowed.is_empty());
        Ok(())
    }

    #[test]
    fn the_shadowing_note_names_the_file_read_and_every_file_ignored() -> Result<(), TestError> {
        let note = shadowing_note(
            Path::new("/home/u/.config/sipnab/sipnab.toml"),
            &[
                PathBuf::from("/home/u/.sipnabrc"),
                PathBuf::from(SYSTEM_CONFIG_PATH),
            ],
        );
        assert_eq!(
            note,
            "Reading /home/u/.config/sipnab/sipnab.toml. Also present and NOT read: \
             /home/u/.sipnabrc, /etc/sipnab/sipnab.toml. sipnab reads only the first \
             config file it finds; merge them or remove the ones you do not want."
        );
        Ok(())
    }

    #[test]
    fn a_shadowed_load_has_a_notice_and_a_clean_one_has_none() -> Result<(), TestError> {
        let used = PathBuf::from("/home/u/.config/sipnab/sipnab.toml");
        let rc = PathBuf::from("/home/u/.sipnabrc");
        assert_eq!(
            config_notice(Some(&used), std::slice::from_ref(&rc)),
            Some(shadowing_note(&used, &[rc]))
        );
        assert_eq!(config_notice(Some(&used), &[]), None);
        assert_eq!(config_notice(None, &[]), None);
        Ok(())
    }

    // ── [media] listening_context ────────────────────────────────────

    fn media(lc: &str) -> MediaConfig {
        MediaConfig {
            listening_context: Some(lc.to_string()),
            ..MediaConfig::default()
        }
    }

    #[test]
    fn both_listening_contexts_are_accepted() -> Result<(), TestError> {
        assert!(media("monotic").validate().is_ok());
        assert!(media("diotic").validate().is_ok());
        assert!(MediaConfig::default().validate().is_ok());
        Ok(())
    }

    #[test]
    fn a_misspelled_listening_context_is_refused_by_name() -> Result<(), TestError> {
        let err = media("diotc")
            .validate()
            .err()
            .ok_or("a typo must not silently become monotic")?;
        let msg = err.to_string();
        for want in [
            "[media] listening_context",
            "\"diotc\"",
            "\"monotic\"",
            "\"diotic\"",
        ] {
            assert!(msg.contains(want), "missing {want}: {msg}");
        }
        Ok(())
    }

    /// Validation and use share one parser, `ListeningContext::parse`, which
    /// ignores case and surrounding spaces: what loads is what is applied.
    #[test]
    fn validation_accepts_exactly_what_the_run_applies() -> Result<(), TestError> {
        for spelled in ["Diotic", " monotic ", "DIOTIC"] {
            assert!(media(spelled).validate().is_ok(), "{spelled:?}");
            assert!(crate::rtp::emodel_wb::ListeningContext::parse(spelled).is_some());
        }
        Ok(())
    }
}

/// [`upsert_named_filter`] and [`write_named_filter_file`]: a save of one
/// `[filters]` entry from the terminal UI.
#[cfg(test)]
mod named_filter_write_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// The `[filters]` table of `text`, as a run would load it.
    fn filters_of(text: &str) -> Result<std::collections::BTreeMap<String, String>, TestError> {
        Ok(toml::from_str::<Config>(text)?.filters)
    }

    // ── success ────────────────────────────────────────────────────────

    /// An empty file gains a `[filters]` table with the entry.
    #[test]
    fn an_empty_file_gains_the_table() -> Result<(), TestError> {
        let out = upsert_named_filter("", "sales", "to.user == '7000'")?;
        assert_eq!(
            filters_of(&out)?.get("sales").map(String::as_str),
            Some("to.user == '7000'"),
            "the entry loads back: {out}"
        );
        Ok(())
    }

    /// An existing `[filters]` table gains the entry beside its others.
    #[test]
    fn an_existing_table_keeps_its_entries() -> Result<(), TestError> {
        let before = "[filters]\nwest = \"src.ip == '192.0.2.1'\"\n";
        let out = upsert_named_filter(before, "sales", "to.user == '7000'")?;
        let loaded = filters_of(&out)?;
        assert_eq!(loaded.len(), 2, "both entries: {out}");
        assert_eq!(
            loaded.get("west").map(String::as_str),
            Some("src.ip == '192.0.2.1'"),
            "west kept"
        );
        Ok(())
    }

    /// Comments anywhere in the file survive the save.
    #[test]
    fn comments_are_kept() -> Result<(), TestError> {
        let before = "# top comment\n[display]\n# columns note\nvisible_columns = [\"method\"]\n\n[filters]\n# west office\nwest = \"src.ip == '192.0.2.1'\"\n";
        let out = upsert_named_filter(before, "sales", "to.user == '7000'")?;
        for comment in ["# top comment", "# columns note", "# west office"] {
            assert!(out.contains(comment), "{comment} kept in:\n{out}");
        }
        Ok(())
    }

    /// Other sections and keys keep their values and order.
    #[test]
    fn other_sections_are_unchanged() -> Result<(), TestError> {
        let before =
            "[capture]\ninterface = \"eth0\"\n\n[display]\nvisible_columns = [\"method\"]\n";
        let out = upsert_named_filter(before, "sales", "to.user == '7000'")?;
        assert!(out.starts_with(before), "the old text is a prefix:\n{out}");
        Ok(())
    }

    /// A value holding both quote kinds is written so it loads back equal.
    #[test]
    fn a_value_with_quotes_round_trips() -> Result<(), TestError> {
        let expr = "to.user == 'a' OR from.user == \"b\"";
        let out = upsert_named_filter("", "q", expr)?;
        assert_eq!(
            filters_of(&out)?.get("q").map(String::as_str),
            Some(expr),
            "{out}"
        );
        Ok(())
    }

    /// A value with a backslash (a regex escape) loads back equal.
    #[test]
    fn a_value_with_a_backslash_round_trips() -> Result<(), TestError> {
        let expr = "ua =~ 'Phone\\.1'";
        let out = upsert_named_filter("", "phones", expr)?;
        assert_eq!(
            filters_of(&out)?.get("phones").map(String::as_str),
            Some(expr),
            "{out}"
        );
        Ok(())
    }

    /// A name with `-` is written as a key that loads back.
    #[test]
    fn a_dashed_name_round_trips() -> Result<(), TestError> {
        let out = upsert_named_filter("", "west-sales", "@west AND @sales")?;
        assert_eq!(
            filters_of(&out)?.get("west-sales").map(String::as_str),
            Some("@west AND @sales"),
            "{out}"
        );
        Ok(())
    }

    /// An inline `filters = { ... }` table gains the entry too.
    #[test]
    fn an_inline_table_gains_the_entry() -> Result<(), TestError> {
        let before = "filters = { west = \"src.ip == '192.0.2.1'\" }\n";
        let out = upsert_named_filter(before, "sales", "to.user == '7000'")?;
        assert_eq!(filters_of(&out)?.len(), 2, "both entries: {out}");
        Ok(())
    }

    /// The file write creates the file and its parent directory.
    #[test]
    fn the_file_write_creates_file_and_parent() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sub").join("sipnab.toml");
        write_named_filter_file(&path, "sales", "to.user == '7000'")?;
        let text = std::fs::read_to_string(&path)?;
        assert_eq!(filters_of(&text)?.len(), 1, "one entry: {text}");
        Ok(())
    }

    /// The file write keeps what the file held.
    #[test]
    fn the_file_write_keeps_the_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "# mine\n[capture]\ninterface = \"eth0\"\n")?;
        write_named_filter_file(&path, "sales", "to.user == '7000'")?;
        let text = std::fs::read_to_string(&path)?;
        assert!(
            text.starts_with("# mine\n[capture]\ninterface = \"eth0\"\n"),
            "the old content stays:\n{text}"
        );
        Ok(())
    }

    /// The file write leaves no temporary file in the directory.
    #[test]
    fn the_file_write_leaves_no_temp_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        write_named_filter_file(&path, "sales", "to.user == '7000'")?;
        let names: Vec<String> = std::fs::read_dir(dir.path())?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["sipnab.toml"], "only the config file");
        Ok(())
    }

    /// Two saves in a row keep both entries.
    #[test]
    fn two_saves_keep_both() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        write_named_filter_file(&path, "a1", "src.port == 1")?;
        write_named_filter_file(&path, "a2", "src.port == 2")?;
        assert_eq!(
            filters_of(&std::fs::read_to_string(&path)?)?.len(),
            2,
            "two"
        );
        Ok(())
    }

    // ── failure ────────────────────────────────────────────────────────

    /// A name the file's `[filters]` already defines is refused.
    #[test]
    fn a_name_already_in_the_file_is_refused() -> Result<(), TestError> {
        let before = "[filters]\nsales = \"to.user == '7000'\"\n";
        let err = upsert_named_filter(before, "sales", "method == 'INVITE'")
            .err()
            .ok_or("must be refused")?;
        assert!(
            err.to_string().contains("already defines 'sales'"),
            "reason: {err}"
        );
        Ok(())
    }

    /// The refused file write leaves the file byte for byte as it was.
    #[test]
    fn a_refused_file_write_changes_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        let before = "[filters]\nsales = \"to.user == '7000'\" # keep\n";
        std::fs::write(&path, before)?;
        assert!(
            write_named_filter_file(&path, "sales", "x == 1").is_err(),
            "refused"
        );
        assert_eq!(std::fs::read_to_string(&path)?, before, "file untouched");
        Ok(())
    }

    /// A file that is not TOML is refused, not replaced.
    #[test]
    fn invalid_toml_is_refused() -> Result<(), TestError> {
        let err = upsert_named_filter("[filters\n", "sales", "x == 1").err();
        assert!(
            err.is_some_and(|e| e.to_string().contains("not valid TOML")),
            "invalid TOML refused"
        );
        Ok(())
    }

    /// `filters` that is a value, not a table, is refused.
    #[test]
    fn a_filters_value_that_is_not_a_table_is_refused() -> Result<(), TestError> {
        let err = upsert_named_filter("filters = 3\n", "sales", "x == 1").err();
        assert!(
            err.is_some_and(|e| e.to_string().contains("[filters] is not a table")),
            "non-table refused"
        );
        Ok(())
    }

    /// An unreadable path (a directory) is refused and nothing is written.
    #[test]
    fn a_directory_at_the_path_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let err = write_named_filter_file(dir.path(), "sales", "x == 1").err();
        assert!(
            err.is_some_and(|e| e.to_string().contains("Refusing to save")),
            "a directory is not an empty config"
        );
        Ok(())
    }

    /// A file write onto invalid TOML keeps the file as it was.
    #[test]
    fn a_file_write_onto_invalid_toml_changes_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[filters\n")?;
        assert!(
            write_named_filter_file(&path, "s", "x == 1").is_err(),
            "refused"
        );
        assert_eq!(std::fs::read_to_string(&path)?, "[filters\n", "untouched");
        Ok(())
    }

    // ── edge ───────────────────────────────────────────────────────────

    /// A name differing only in case is a new key.
    #[test]
    fn a_name_differing_in_case_is_a_new_key() -> Result<(), TestError> {
        let before = "[filters]\nsales = \"to.user == '7000'\"\n";
        let out = upsert_named_filter(before, "Sales", "x == 1")?;
        assert_eq!(filters_of(&out)?.len(), 2, "two keys: {out}");
        Ok(())
    }

    /// A multibyte value is written and loads back equal.
    #[test]
    fn a_multibyte_value_round_trips() -> Result<(), TestError> {
        let expr = "to.user == 'caf\u{e9}'";
        let out = upsert_named_filter("", "cafe", expr)?;
        assert_eq!(
            filters_of(&out)?.get("cafe").map(String::as_str),
            Some(expr),
            "{out}"
        );
        Ok(())
    }

    /// A `[filters]` table after other sections gains the entry in place,
    /// not a second `[filters]` heading.
    #[test]
    fn the_table_is_not_written_twice() -> Result<(), TestError> {
        let before = "[filters]\nwest = \"src.port == 1\"\n\n[display]\nvisible_columns = []\n";
        let out = upsert_named_filter(before, "sales", "x == 1")?;
        assert_eq!(out.matches("[filters]").count(), 1, "one heading:\n{out}");
        Ok(())
    }

    /// A file with no trailing newline still produces valid TOML.
    #[test]
    fn a_file_without_a_final_newline_is_handled() -> Result<(), TestError> {
        let out = upsert_named_filter("[capture]\ninterface = \"eth0\"", "s", "x == 1")?;
        assert_eq!(filters_of(&out)?.len(), 1, "{out}");
        Ok(())
    }

    /// A `[filters.sub]` dotted table counts as an existing `[filters]`, so
    /// a name equal to that sub-table's key is refused, not overwritten.
    #[test]
    fn a_sub_table_key_is_not_overwritten() -> Result<(), TestError> {
        let before = "[filters.sales]\nx = 1\n";
        assert!(
            upsert_named_filter(before, "sales", "x == 1").is_err(),
            "an existing key of any kind is refused"
        );
        Ok(())
    }

    /// A symlink at the path is replaced, not written through.
    #[test]
    #[cfg(all(unix, feature = "native"))]
    fn the_file_write_does_not_follow_a_symlink() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let victim = dir.path().join("victim.toml");
        std::fs::write(&victim, "# do not touch\n")?;
        let link = dir.path().join("sipnab.toml");
        std::os::unix::fs::symlink(&victim, &link)?;
        write_named_filter_file(&link, "sales", "x == 1")?;
        assert_eq!(
            std::fs::read_to_string(&victim)?,
            "# do not touch\n",
            "the link target is untouched"
        );
        Ok(())
    }
}

/// A save from the terminal UI where the config file may not be written:
/// the three writers share one read-check-write path, and every failure
/// that is about permission is [`crate::Error::ConfigUnwritable`], naming
/// the path, the cause and what to do; nothing is written or left behind.
#[cfg(all(test, unix, feature = "native"))]
pub(crate) mod save_permission_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    type TestError = Box<dyn std::error::Error>;

    /// The probe of the `non-root` prerequisite for these cases: whether a
    /// mode the case sets denies this process. Root, or a process holding
    /// `CAP_DAC_OVERRIDE`, writes into a mode 0500 directory anyway, so the
    /// case cannot be built.
    ///
    /// # Errors
    /// When the process wrote where the mode denies it.
    pub(crate) fn chmod_probe() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| format!("probe dir: {e}"))?;
        let locked = Locked::new(dir.path().join("locked"), 0o500, true)
            .map_err(|e| format!("probe chmod: {e}"))?;
        let wrote = std::fs::write(locked.path.join("probe"), "x").is_ok();
        drop(locked);
        if wrote {
            Err(
                "this test process wrote into a mode 0500 directory: it runs as root \
                 or holds CAP_DAC_OVERRIDE, so the permission the case denies is granted"
                    .to_owned(),
            )
        } else {
            Ok(())
        }
    }

    /// The `if` form: `true` to run.
    fn denied() -> bool {
        crate::test_prereq::present("non-root", crate::test_prereq::NON_ROOT, chmod_probe())
    }

    /// A file or directory set to a mode for one case; owner rwx (dirs) or
    /// rw (files) again on drop, so the temp directory can be removed.
    pub(crate) struct Locked {
        /// The locked path.
        pub(crate) path: PathBuf,
        /// Whether it is a directory.
        dir: bool,
    }

    impl Locked {
        /// Create `path` (a directory when `dir`, else keep the existing
        /// file) and set its mode.
        pub(crate) fn new(path: PathBuf, mode: u32, dir: bool) -> std::io::Result<Self> {
            if dir && !path.exists() {
                std::fs::create_dir(&path)?;
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            Ok(Self { path, dir })
        }
    }

    impl Drop for Locked {
        fn drop(&mut self) {
            let mode = if self.dir { 0o700 } else { 0o600 };
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(mode));
        }
    }

    /// The names in `dir` that a write left behind as temp files.
    pub(crate) fn temp_files(dir: &Path) -> Result<Vec<String>, TestError> {
        let mut left = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.starts_with(".sipnab-tmp-") {
                left.push(name);
            }
        }
        Ok(left)
    }

    /// The step and path of an unwritable error, or a test error naming
    /// what came back.
    fn unwritable(
        result: Result<(), crate::Error>,
    ) -> Result<(&'static str, String, std::io::ErrorKind), TestError> {
        match result {
            Err(crate::Error::ConfigUnwritable {
                action,
                path,
                source,
            }) => Ok((action, path, source.kind())),
            other => Err(format!("expected ConfigUnwritable, got {other:?}").into()),
        }
    }

    /// A writer under test, by name.
    type Writer = fn(&Path) -> Result<(), crate::Error>;

    fn filters_writer(p: &Path) -> Result<(), crate::Error> {
        write_named_filter_file(p, "sales", "to.user == '7000'")
    }
    fn columns_writer(p: &Path) -> Result<(), crate::Error> {
        write_display_columns_file(p, &["from".to_owned()])
    }
    fn names_writer(p: &Path) -> Result<(), crate::Error> {
        write_manual_mappings_file(p, &[("192.0.2.1".to_owned(), "pbx".to_owned())])
    }

    const WRITERS: [(&str, Writer); 3] = [
        ("filters", filters_writer),
        ("columns", columns_writer),
        ("names", names_writer),
    ];

    // ── failure ────────────────────────────────────────────────────────

    /// An ancestor that may not be written: the directory cannot be
    /// created, and the error names it.
    #[test]
    fn an_unwritable_ancestor_is_unwritable_at_create() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let _locked = Locked::new(dir.path().join("home"), 0o500, true)?;
        let path = dir.path().join("home/.config/sipnab/sipnab.toml");
        let (action, at, kind) = unwritable(filters_writer(&path))?;
        assert_eq!(action, "create", "the directory step failed");
        assert_eq!(
            at,
            dir.path().join("home/.config/sipnab").display().to_string(),
            "names the directory"
        );
        assert_eq!(kind, std::io::ErrorKind::PermissionDenied, "the cause");
        assert!(!dir.path().join("home/.config").exists(), "nothing created");
        Ok(())
    }

    /// A directory that exists but may not be written: no temp file can be
    /// made, and none is left.
    #[test]
    fn an_unwritable_directory_is_unwritable_at_write() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let locked = Locked::new(dir.path().join("conf"), 0o500, true)?;
        let path = locked.path.join("sipnab.toml");
        let (action, at, _) = unwritable(filters_writer(&path))?;
        assert_eq!(action, "write", "the write step failed");
        assert_eq!(at, path.display().to_string(), "names the file");
        assert!(!path.exists(), "no file");
        assert!(temp_files(&locked.path)?.is_empty(), "no temp file");
        Ok(())
    }

    /// A read-only file in a writable directory is not replaced by the
    /// rename, which the directory's mode alone would allow.
    #[test]
    fn a_read_only_file_is_not_replaced() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "# mine\n")?;
        let _locked = Locked::new(path.clone(), 0o400, false)?;
        let (action, at, _) = unwritable(filters_writer(&path))?;
        assert_eq!(action, "write", "refused before the rename");
        assert_eq!(at, path.display().to_string(), "names the file");
        assert_eq!(
            std::fs::read_to_string(&path)?,
            "# mine\n",
            "file unchanged"
        );
        assert!(temp_files(dir.path())?.is_empty(), "no temp file");
        Ok(())
    }

    /// The refusal leaves the read-only file's mode as it was.
    #[test]
    fn a_read_only_file_keeps_its_mode() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "")?;
        let _locked = Locked::new(path.clone(), 0o444, false)?;
        unwritable(filters_writer(&path))?;
        let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o444, "mode unchanged");
        Ok(())
    }

    /// A symlink to a file this user may not write is not replaced, and the
    /// file it points to is unchanged.
    #[test]
    fn a_symlink_to_a_read_only_file_is_not_replaced() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("shared.toml");
        std::fs::write(&target, "# shared\n")?;
        let _locked = Locked::new(target.clone(), 0o444, false)?;
        let link = dir.path().join("sipnab.toml");
        std::os::unix::fs::symlink(&target, &link)?;
        let (action, _, _) = unwritable(filters_writer(&link))?;
        assert_eq!(action, "write", "refused before the rename");
        assert!(
            std::fs::symlink_metadata(&link)?.file_type().is_symlink(),
            "still a link"
        );
        assert_eq!(
            std::fs::read_to_string(&target)?,
            "# shared\n",
            "target unchanged"
        );
        assert!(temp_files(dir.path())?.is_empty(), "no temp file");
        Ok(())
    }

    /// A file this user may not read is unwritable at the read step: what
    /// it holds cannot be merged, so nothing is written.
    #[test]
    fn an_unreadable_file_is_unwritable_at_read() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[filters]\nsales = \"x == 1\"\n")?;
        let locked = Locked::new(path.clone(), 0o000, false)?;
        let (action, at, kind) = unwritable(filters_writer(&path))?;
        assert_eq!(action, "read", "the read step failed");
        assert_eq!(at, path.display().to_string(), "names the file");
        assert_eq!(kind, std::io::ErrorKind::PermissionDenied, "the cause");
        drop(locked);
        assert_eq!(
            std::fs::read_to_string(&path)?,
            "[filters]\nsales = \"x == 1\"\n",
            "file unchanged"
        );
        Ok(())
    }

    /// A writable file in a directory that may not be written: the temp
    /// file cannot be made, the file is unchanged.
    #[test]
    fn a_writable_file_in_an_unwritable_directory_is_unwritable() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let conf = dir.path().join("conf");
        std::fs::create_dir(&conf)?;
        let path = conf.join("sipnab.toml");
        std::fs::write(&path, "# mine\n")?;
        let locked = Locked::new(conf, 0o500, true)?;
        let (action, _, _) = unwritable(filters_writer(&path))?;
        assert_eq!(action, "write", "the temp file step failed");
        assert_eq!(
            std::fs::read_to_string(&path)?,
            "# mine\n",
            "file unchanged"
        );
        assert!(temp_files(&locked.path)?.is_empty(), "no temp file");
        Ok(())
    }

    /// The column layout and the names saves share the path: a read-only
    /// file is not replaced by either.
    #[test]
    fn every_writer_leaves_a_read_only_file() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        for (label, writer) in WRITERS {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("sipnab.toml");
            std::fs::write(&path, "# mine\n")?;
            let _locked = Locked::new(path.clone(), 0o444, false)?;
            let (action, _, _) = unwritable(writer(&path)).map_err(|e| format!("{label}: {e}"))?;
            assert_eq!(action, "write", "{label}: refused before the rename");
            assert_eq!(
                std::fs::read_to_string(&path)?,
                "# mine\n",
                "{label}: unchanged"
            );
        }
        Ok(())
    }

    /// Every writer reports an unwritable ancestor the same way.
    #[test]
    fn every_writer_reports_an_unwritable_ancestor() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        for (label, writer) in WRITERS {
            let dir = tempfile::tempdir()?;
            let _locked = Locked::new(dir.path().join("home"), 0o500, true)?;
            let path = dir.path().join("home/sipnab/sipnab.toml");
            let (action, _, _) = unwritable(writer(&path)).map_err(|e| format!("{label}: {e}"))?;
            assert_eq!(action, "create", "{label}: the directory step");
        }
        Ok(())
    }

    /// Every writer reports an unwritable directory, and leaves no temp.
    #[test]
    fn every_writer_reports_an_unwritable_directory() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        for (label, writer) in WRITERS {
            let dir = tempfile::tempdir()?;
            let locked = Locked::new(dir.path().join("conf"), 0o500, true)?;
            let path = locked.path.join("sipnab.toml");
            let (action, _, _) = unwritable(writer(&path)).map_err(|e| format!("{label}: {e}"))?;
            assert_eq!(action, "write", "{label}: the write step");
            assert!(
                temp_files(&locked.path)?.is_empty(),
                "{label}: no temp file"
            );
        }
        Ok(())
    }

    /// A read-only file that already holds the name is a duplicate, not an
    /// unwritable file: the name is taken.
    #[test]
    fn a_read_only_file_holding_the_name_is_a_duplicate() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[filters]\nsales = \"x == 1\"\n")?;
        let _locked = Locked::new(path.clone(), 0o444, false)?;
        let err = filters_writer(&path).err().ok_or("refused")?;
        assert!(
            matches!(&err, crate::Error::ConfigInvalid(m) if m.contains("already defines 'sales'")),
            "a duplicate: {err:?}"
        );
        Ok(())
    }

    /// A read-only file that is not valid TOML is refused as invalid.
    #[test]
    fn a_read_only_invalid_file_is_refused_as_invalid() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[filters\n")?;
        let _locked = Locked::new(path.clone(), 0o444, false)?;
        let err = filters_writer(&path).err().ok_or("refused")?;
        assert!(
            matches!(&err, crate::Error::ConfigInvalid(m) if m.contains("not valid TOML")),
            "invalid TOML: {err:?}"
        );
        Ok(())
    }

    /// The message names the path, the cause, and what to do.
    #[test]
    fn the_message_names_the_path_the_cause_and_what_to_do() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let locked = Locked::new(dir.path().join("conf"), 0o500, true)?;
        let path = locked.path.join("sipnab.toml");
        let text = filters_writer(&path).err().ok_or("refused")?.to_string();
        assert!(text.contains(&path.display().to_string()), "path: {text}");
        assert!(
            text.to_lowercase().contains("permission denied"),
            "cause: {text}"
        );
        assert!(
            text.contains("--config <writable file>"),
            "--config: {text}"
        );
        assert!(text.contains("$SIPNAB_CONFIG"), "env: {text}");
        assert!(text.contains("fix the permissions"), "permissions: {text}");
        assert!(!text.contains(".sipnab-tmp-"), "no temp file name: {text}");
        Ok(())
    }

    // ── edge ───────────────────────────────────────────────────────────

    /// Permission denied is a permission failure.
    #[test]
    fn permission_denied_is_unwritable() -> Result<(), TestError> {
        let e = save_io_error(
            "write",
            Path::new("/x/sipnab.toml"),
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert!(
            matches!(
                e,
                crate::Error::ConfigUnwritable {
                    action: "write",
                    ..
                }
            ),
            "{e:?}"
        );
        Ok(())
    }

    /// A read-only file system is a permission failure.
    #[test]
    fn a_read_only_file_system_is_unwritable() -> Result<(), TestError> {
        let e = save_io_error(
            "create",
            Path::new("/x"),
            std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem),
        );
        assert!(
            matches!(
                e,
                crate::Error::ConfigUnwritable {
                    action: "create",
                    ..
                }
            ),
            "{e:?}"
        );
        Ok(())
    }

    /// A full disk is not about permission: it stays an ordinary failure.
    #[test]
    fn a_full_disk_is_not_unwritable() -> Result<(), TestError> {
        let e = save_io_error(
            "write",
            Path::new("/x/sipnab.toml"),
            std::io::Error::from(std::io::ErrorKind::StorageFull),
        );
        assert!(
            matches!(&e, crate::Error::ConfigInvalid(m) if m.starts_with("write /x/sipnab.toml:")),
            "{e:?}"
        );
        Ok(())
    }

    /// Any other I/O failure stays an ordinary failure naming step and path.
    #[test]
    fn other_io_failures_are_not_unwritable() -> Result<(), TestError> {
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::Other,
            std::io::ErrorKind::IsADirectory,
        ] {
            let e = save_io_error("create", Path::new("/x"), std::io::Error::from(kind));
            assert!(
                matches!(&e, crate::Error::ConfigInvalid(m) if m.starts_with("create /x:")),
                "{kind:?}: {e:?}"
            );
            let e = save_io_error("write", Path::new("/x"), std::io::Error::from(kind));
            assert!(
                matches!(&e, crate::Error::ConfigInvalid(m) if m.starts_with("write /x:")),
                "{kind:?}: {e:?}"
            );
        }
        Ok(())
    }

    /// The I/O error is reachable as the source.
    #[test]
    fn the_cause_is_the_source() -> Result<(), TestError> {
        let e = save_io_error(
            "write",
            Path::new("/x"),
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        let source = std::error::Error::source(&e).ok_or("no source")?;
        assert!(source.to_string().contains("ermission denied"), "{source}");
        Ok(())
    }

    /// A directory at the path is still refused as unreadable, not as a
    /// permission failure.
    #[test]
    fn a_directory_at_the_path_is_not_unwritable() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let err = filters_writer(dir.path()).err().ok_or("refused")?;
        assert!(
            matches!(&err, crate::Error::ConfigInvalid(m) if m.contains("Refusing to save")),
            "{err:?}"
        );
        Ok(())
    }

    /// A dangling symlink is replaced by the new file, as before.
    #[test]
    fn a_dangling_symlink_is_replaced() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let link = dir.path().join("sipnab.toml");
        std::os::unix::fs::symlink(dir.path().join("gone.toml"), &link)?;
        filters_writer(&link)?;
        assert!(
            std::fs::symlink_metadata(&link)?.is_file(),
            "a regular file now"
        );
        assert!(
            !dir.path().join("gone.toml").exists(),
            "the link target is not created"
        );
        Ok(())
    }

    /// The advice names both ways to choose a file and the permissions.
    #[test]
    fn the_advice_names_every_remedy() -> Result<(), TestError> {
        for needle in [
            "--config <writable file>",
            "$SIPNAB_CONFIG",
            "fix the permissions",
        ] {
            assert!(SAVE_ADVICE.contains(needle), "{needle}: {SAVE_ADVICE}");
        }
        Ok(())
    }

    /// The entry line round-trips definitions that need escaping.
    #[test]
    fn the_entry_line_round_trips_every_definition() -> Result<(), TestError> {
        for def in [
            "to.user == '7000'",
            r#"from.user == "alice""#,
            r"payload ~ 'a\\d+'",
            "from.display == 'Zoë'",
            "x == 'tab\there'",
            "a == 'it''s' && b == \"q\\\"\"",
        ] {
            let line = named_filter_entry_line("sales", def)?;
            let doc: toml::Table = toml::from_str(&line)?;
            assert_eq!(
                doc.get("sales").and_then(toml::Value::as_str),
                Some(def),
                "{def:?} as {line:?}"
            );
        }
        Ok(())
    }

    /// A name that TOML must quote round-trips as the key.
    #[test]
    fn the_entry_line_quotes_a_name_that_needs_it() -> Result<(), TestError> {
        let line = named_filter_entry_line("a.b", "x == 1")?;
        let doc: toml::Table = toml::from_str(&line)?;
        assert_eq!(
            doc.get("a.b").and_then(toml::Value::as_str),
            Some("x == 1"),
            "{line:?}"
        );
        Ok(())
    }

    // ── success ────────────────────────────────────────────────────────

    /// The entry line is the one line a `[filters]` table holds.
    #[test]
    fn the_entry_line_is_name_equals_quoted_definition() -> Result<(), TestError> {
        assert_eq!(
            named_filter_entry_line("sales", "to.user == '7000'")?,
            "sales = \"to.user == '7000'\"",
            "one line, no header"
        );
        Ok(())
    }

    /// Under `[filters]` the entry line loads as the definition.
    #[test]
    fn the_entry_line_loads_under_filters() -> Result<(), TestError> {
        let line = named_filter_entry_line("sales", "to.user == '7000'")?;
        let config: Config = toml::from_str(&format!("[filters]\n{line}\n"))?;
        assert_eq!(
            config.filters.get("sales").map(String::as_str),
            Some("to.user == '7000'"),
            "loads"
        );
        Ok(())
    }

    /// A definition holding a line break (the dialog's field cannot type
    /// one; a `[filters]` entry can) still round-trips: the entry is every
    /// line the file would hold, not only the first.
    #[test]
    fn a_definition_with_a_line_break_round_trips() -> Result<(), TestError> {
        let line = named_filter_entry_line("sales", "a == 'x'\n|| b == 'y'")?;
        assert!(!line.starts_with('['), "no header: {line:?}");
        let doc: toml::Table = toml::from_str(&line)?;
        assert_eq!(
            doc.get("sales").and_then(toml::Value::as_str),
            Some("a == 'x'\n|| b == 'y'"),
            "{line:?}"
        );
        Ok(())
    }

    /// A writable existing file is still updated, by every writer.
    #[test]
    fn every_writer_updates_a_writable_file() -> Result<(), TestError> {
        for (label, writer) in WRITERS {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("sipnab.toml");
            std::fs::write(&path, "# mine\n")?;
            writer(&path).map_err(|e| format!("{label}: {e}"))?;
            let text = std::fs::read_to_string(&path)?;
            assert!(
                text.contains("# mine\n"),
                "{label}: kept the comment: {text}"
            );
            assert!(text.len() > "# mine\n".len(), "{label}: added: {text}");
            assert!(temp_files(dir.path())?.is_empty(), "{label}: no temp file");
        }
        Ok(())
    }

    /// A missing file in a writable directory is created, by every writer.
    #[test]
    fn every_writer_creates_a_missing_file() -> Result<(), TestError> {
        for (label, writer) in WRITERS {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("a/b/sipnab.toml");
            writer(&path).map_err(|e| format!("{label}: {e}"))?;
            assert!(path.is_file(), "{label}: created");
        }
        Ok(())
    }

    /// An owner-only file is the user's: it is updated.
    #[test]
    fn an_owner_only_file_is_updated() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        filters_writer(&path)?;
        assert!(std::fs::read_to_string(&path)?.contains("sales"), "written");
        Ok(())
    }

    /// A symlink to a writable file is replaced by a regular file and the
    /// target is untouched, as before the writability check.
    #[test]
    fn a_symlink_to_a_writable_file_is_still_replaced() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("shared.toml");
        std::fs::write(&target, "# shared\n")?;
        let link = dir.path().join("sipnab.toml");
        std::os::unix::fs::symlink(&target, &link)?;
        filters_writer(&link)?;
        assert!(std::fs::symlink_metadata(&link)?.is_file(), "replaced");
        assert_eq!(
            std::fs::read_to_string(&target)?,
            "# shared\n",
            "target untouched"
        );
        Ok(())
    }

    /// The probe itself runs: this process can make and lock a directory.
    #[test]
    fn the_probe_answers() -> Result<(), TestError> {
        let answer = chmod_probe();
        assert!(
            answer.is_ok() || answer.as_ref().is_err_and(|why| why.contains("root")),
            "{answer:?}"
        );
        Ok(())
    }

    // ── a save keeps the file's mode ───────────────────────────────────

    /// The permission bits of `path` itself, not of a symlink's target.
    fn own_mode(path: &Path) -> Result<u32, TestError> {
        Ok(std::fs::symlink_metadata(path)?.permissions().mode() & 0o7777)
    }

    /// A config of mode `mode` holding a comment, saved by `writer`: the
    /// mode afterwards; the comment must still be there.
    fn mode_after_save(writer: Writer, mode: u32) -> Result<u32, TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "# mine\n")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
        writer(&path)?;
        assert!(
            std::fs::read_to_string(&path)?.contains("# mine"),
            "the comment is kept"
        );
        assert!(temp_files(dir.path())?.is_empty(), "no temp file");
        own_mode(&path)
    }

    /// The live case: an F2 save into a group-writable config keeps 0664.
    #[test]
    fn a_filter_save_keeps_0664() -> Result<(), TestError> {
        assert_eq!(mode_after_save(filters_writer, 0o664)?, 0o664, "mode kept");
        Ok(())
    }

    /// A filter save keeps a group-readable 0640.
    #[test]
    fn a_filter_save_keeps_0640() -> Result<(), TestError> {
        assert_eq!(mode_after_save(filters_writer, 0o640)?, 0o640, "mode kept");
        Ok(())
    }

    /// A filter save keeps a world-readable 0644.
    #[test]
    fn a_filter_save_keeps_0644() -> Result<(), TestError> {
        assert_eq!(mode_after_save(filters_writer, 0o644)?, 0o644, "mode kept");
        Ok(())
    }

    /// A filter save keeps an owner-only 0600.
    #[test]
    fn a_filter_save_keeps_0600() -> Result<(), TestError> {
        assert_eq!(mode_after_save(filters_writer, 0o600)?, 0o600, "mode kept");
        Ok(())
    }

    /// The column layout (F10) and the name edits keep the mode as the
    /// filter save does: they share the one write path.
    #[test]
    fn every_writer_keeps_the_mode() -> Result<(), TestError> {
        for (label, writer) in WRITERS {
            for mode in [0o600, 0o640, 0o644, 0o664] {
                assert_eq!(
                    mode_after_save(writer, mode).map_err(|e| format!("{label}: {e}"))?,
                    mode,
                    "{label}: mode {mode:o} kept"
                );
            }
        }
        Ok(())
    }

    /// A save through a symlink replaces the link with a regular file of
    /// the target's mode; the target is untouched.
    #[test]
    fn a_save_through_a_symlink_takes_the_targets_mode() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("shared.toml");
        std::fs::write(&target, "# shared\n")?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o664))?;
        let link = dir.path().join("sipnab.toml");
        std::os::unix::fs::symlink(&target, &link)?;
        filters_writer(&link)?;
        assert!(std::fs::symlink_metadata(&link)?.is_file(), "replaced");
        assert_eq!(own_mode(&link)?, 0o664, "the target's mode");
        assert_eq!(own_mode(&target)?, 0o664, "target mode unchanged");
        Ok(())
    }

    /// A config the save creates is owner-only: it can hold credentials.
    #[test]
    fn every_writer_creates_a_0600_file() -> Result<(), TestError> {
        for (label, writer) in WRITERS {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("sipnab.toml");
            writer(&path).map_err(|e| format!("{label}: {e}"))?;
            assert_eq!(own_mode(&path)?, 0o600, "{label}: owner-only");
        }
        Ok(())
    }

    /// A refused duplicate name writes nothing: mode and contents stay.
    #[test]
    fn a_refused_duplicate_leaves_the_mode() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        let text = "[filters]\nsales = \"msg_count > 1\"\n";
        std::fs::write(&path, text)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664))?;
        assert!(filters_writer(&path).is_err(), "the duplicate is refused");
        assert_eq!(std::fs::read_to_string(&path)?, text, "contents unchanged");
        assert_eq!(own_mode(&path)?, 0o664, "mode unchanged");
        Ok(())
    }

    /// A config that is not TOML is refused: mode and contents stay.
    #[test]
    fn a_refused_invalid_file_leaves_the_mode() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[filters\n")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))?;
        for (label, writer) in WRITERS {
            assert!(writer(&path).is_err(), "{label}: refused");
            assert_eq!(own_mode(&path)?, 0o640, "{label}: mode unchanged");
        }
        Ok(())
    }

    /// An unwritable directory with a group-writable config in it: the
    /// save is refused before any temp file, and the mode stays.
    #[test]
    fn an_unwritable_directory_leaves_the_files_mode() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let conf = dir.path().join("conf");
        std::fs::create_dir(&conf)?;
        let path = conf.join("sipnab.toml");
        std::fs::write(&path, "# mine\n")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664))?;
        let locked = Locked::new(conf, 0o500, true)?;
        let (action, _, _) = unwritable(filters_writer(&path))?;
        assert_eq!(action, "write", "refused at the write step");
        assert_eq!(own_mode(&path)?, 0o664, "mode unchanged");
        assert!(temp_files(&locked.path)?.is_empty(), "no temp file");
        Ok(())
    }

    /// A 0444 file in a writable directory is still refused (the check
    /// before the write), and it keeps 0444 for every writer.
    #[test]
    fn a_0444_file_is_still_refused_by_every_writer() -> Result<(), TestError> {
        if !denied() {
            return Ok(());
        }
        for (label, writer) in WRITERS {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("sipnab.toml");
            std::fs::write(&path, "# mine\n")?;
            let _locked = Locked::new(path.clone(), 0o444, false)?;
            let (action, _, _) = unwritable(writer(&path))?;
            assert_eq!(action, "write", "{label}: refused");
            assert_eq!(own_mode(&path)?, 0o444, "{label}: mode unchanged");
            assert_eq!(
                std::fs::read_to_string(&path)?,
                "# mine\n",
                "{label}: unchanged"
            );
        }
        Ok(())
    }
}

/// A renamed config key still loads under its old name.
#[cfg(test)]
mod alias_tests {
    use super::{Config, KEY_ALIASES, KeyAlias, has_key, known_keys, migrate_aliases};

    type TestError = Box<dyn std::error::Error>;

    /// A file that sets `path` (`section` or `section.key`) to `example`.
    fn file_setting(path: &str, example: &str) -> String {
        match path.split_once('.') {
            Some((section, key)) => format!("[{section}]\n{key} = {example}\n"),
            None => format!("[{path}]\n{example}\n"),
        }
    }

    fn parse(text: &str, aliases: &[KeyAlias]) -> Result<Config, crate::Error> {
        Config::parse_toml_with_aliases(text, None, &|_| None, aliases)
    }

    /// Whether `--dump-config`'s TOML for `config` sets `path`.
    fn dump_sets(config: &Config, path: &str) -> Result<bool, TestError> {
        let dumped: toml::Value = toml::from_str(&config.dump()?)?;
        Ok(has_key(&dumped, path))
    }

    const SNAPLEN: KeyAlias = KeyAlias {
        old: "capture.snap_length",
        new: "capture.snaplen",
        example: "1500",
    };

    #[test]
    fn an_old_key_is_read_as_its_new_name() -> Result<(), TestError> {
        let config = parse("[capture]\nsnap_length = 1500\n", &[SNAPLEN])?;
        assert_eq!(
            config.capture.snaplen,
            Some(1500),
            "the old name set snaplen"
        );
        assert!(
            dump_sets(&config, "capture.snaplen")?,
            "--dump-config shows the new name"
        );
        assert!(
            !dump_sets(&config, "capture.snap_length")?,
            "--dump-config does not show the old name"
        );
        Ok(())
    }

    #[test]
    fn the_warning_names_the_new_key() -> Result<(), TestError> {
        let mut value: toml::Value = toml::from_str("[capture]\nsnap_length = 1500\n")?;
        let warnings = migrate_aliases(&mut value, &[SNAPLEN]);
        assert_eq!(
            warnings,
            [
                "Config key capture.snap_length is deprecated: sipnab reads it as capture.snaplen; rename it in the file"
            ],
            "one warning, naming both keys"
        );
        Ok(())
    }

    #[test]
    fn the_new_name_wins_when_a_file_sets_both() -> Result<(), TestError> {
        let text = "[capture]\nsnap_length = 1500\nsnaplen = 9000\n";
        let config = parse(text, &[SNAPLEN])?;
        assert_eq!(
            config.capture.snaplen,
            Some(9000),
            "the new name's value is read"
        );
        let mut value: toml::Value = toml::from_str(text)?;
        let warnings = migrate_aliases(&mut value, &[SNAPLEN]);
        assert_eq!(warnings.len(), 1, "one warning: {warnings:?}");
        assert!(
            warnings[0].contains("is ignored"),
            "the old key is said to be ignored: {warnings:?}"
        );
        Ok(())
    }

    #[test]
    fn a_renamed_section_is_read_whole() -> Result<(), TestError> {
        let alias = KeyAlias {
            old: "capturing",
            new: "capture",
            example: "snaplen = 1500",
        };
        let config = parse("[capturing]\nsnaplen = 1500\n", &[alias])?;
        assert_eq!(
            config.capture.snaplen,
            Some(1500),
            "the old section set snaplen"
        );
        assert!(
            !dump_sets(&config, "capturing")?,
            "--dump-config does not show the old section"
        );
        Ok(())
    }

    #[test]
    fn a_file_without_old_names_is_untouched() -> Result<(), TestError> {
        let mut value: toml::Value = toml::from_str("[capture]\nsnaplen = 9000\n")?;
        let before = value.clone();
        assert!(
            migrate_aliases(&mut value, &[SNAPLEN]).is_empty(),
            "no warning"
        );
        assert_eq!(value, before, "the file is read as written");
        Ok(())
    }

    /// Each row of [`KEY_ALIASES`]: the old name is no known key of its own,
    /// the new one is; a file setting the old name loads as the same file
    /// setting the new name, is not reported unknown, and `--dump-config`
    /// shows the new name.
    #[test]
    fn every_alias_loads_its_old_name_as_the_new_one() -> Result<(), TestError> {
        let known = known_keys();
        let is_known = |path: &str| match path.split_once('.') {
            Some((section, key)) => known.get(section).is_some_and(|keys| keys.contains(&key)),
            None => known
                .get("")
                .is_some_and(|sections| sections.contains(&path)),
        };
        for alias in KEY_ALIASES {
            assert!(
                !is_known(alias.old),
                "{}: the old name is still a known key",
                alias.old
            );
            assert!(
                is_known(alias.new),
                "{}: the new name {} is no known key",
                alias.old,
                alias.new
            );
            let old_file = file_setting(alias.old, alias.example);
            let new_file = file_setting(alias.new, alias.example);
            assert_eq!(
                Config::unknown_keys(&old_file)?,
                Vec::<String>::new(),
                "{}: the old name is reported unknown",
                alias.old
            );
            let old = parse(&old_file, KEY_ALIASES)?;
            let new = parse(&new_file, KEY_ALIASES)?;
            assert_eq!(
                old.dump()?,
                new.dump()?,
                "{}: loads as {} does",
                alias.old,
                alias.new
            );
            assert!(
                dump_sets(&old, alias.new)?,
                "{}: --dump-config shows {}",
                alias.old,
                alias.new
            );
        }
        Ok(())
    }
}
