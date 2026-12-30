// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Where a capture run writes, and what it reads again, once its path
//! sandbox (`--sandbox`) is in force: the one list the ruleset is made from.
//!
//! A run's settings name its paths, and a path left out of the ruleset fails
//! where nobody looks: a fleet member's heartbeats were denied while the
//! capture went on. So the tests below hold this list to the settings
//! themselves. Every flag and config key that names a path must be sorted
//! there into one the run writes under the sandbox, which is then checked
//! against [`written`], one it reads under it, which is checked against the
//! ruleset, or neither, with the reason. A new setting that is in no place
//! fails them.

use std::path::{Path, PathBuf};

use crate::cli::Cli;
use crate::config::Config;

/// How a directory that is not there yet comes to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Create {
    /// The writer needs it to exist, and refuses the run or the write
    /// without it.
    Never,
    /// The writer creates it, as any directory.
    Shared,
    /// The writer creates it for the run's user alone (`0700`).
    Private,
}

/// A directory a run writes into while its sandbox is in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The setting that names it.
    pub setting: &'static str,
    /// The directory: a rule on a file would not reach the file that takes
    /// its place, nor the ones written beside it.
    pub dir: PathBuf,
    /// Who creates it. A rule needs a directory that exists, so one the
    /// writer would create later is created before the ruleset is made.
    pub create: Create,
}

/// The directory the file `path` is in: the working directory for a bare
/// name.
fn dir_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Every directory the settings of this run have it write into once its
/// sandbox is in force. The crash reports' directory and the archive
/// extractions' are not settings of an output, and the caller adds them.
#[must_use]
pub fn written(cli: &Cli, config: &Config) -> Vec<Written> {
    let mut out = Vec::new();
    // `-` is standard output, which is no file.
    let mut beside = |setting: &'static str, file: Option<&Path>| {
        if let Some(file) = file.filter(|file| *file != Path::new("-")) {
            out.push(Written {
                setting,
                dir: dir_of(file),
                create: Create::Never,
            });
        }
    };
    let (output, security) = (&cli.output_args, &cli.security_args);
    // The writer opens its file on the first packet, and `--split` adds
    // siblings.
    beside(
        "--output",
        cli.capture_args.output.as_deref().map(Path::new),
    );
    beside("--save-calls", cli.capture_args.save_calls.as_deref());
    beside("--vcon-out", output.vcon_out.as_deref());
    beside("--redact-map", output.redact_map.as_deref());
    beside(
        "--evidence-out",
        security.evidence_out.as_deref().map(Path::new),
    );
    // Both trails are opened again when a log rotation moves them.
    beside(
        "--mcp-audit-file",
        cli.mcp_args.mcp_audit_file.as_deref().map(Path::new),
    );
    beside(
        "--tui-audit-file",
        security.tui_audit_file.as_deref().map(Path::new),
    );
    if cli.call_query_args.export_audio.is_some() {
        // Without the flag the file is named after the call, in the working
        // directory.
        beside(
            "--export-audio-out",
            Some(
                cli.call_query_args
                    .export_audio_out
                    .as_deref()
                    .unwrap_or(Path::new("export.wav")),
            ),
        );
    }
    let tui = crate::app::bootstrap::runs_the_tui(cli);
    if tui {
        beside("--notes", cli.name_args.notes.as_deref().map(Path::new));
    }

    let mut dir = |setting: &'static str, dir: Option<&Path>, create: Create| {
        if let Some(dir) = dir {
            out.push(Written {
                setting,
                dir: dir.to_path_buf(),
                create,
            });
        }
    };
    dir(
        "--export-vcon-dir",
        output.export_vcon_dir.as_deref(),
        Create::Shared,
    );
    dir(
        "--export-mermaid-dir",
        cli.call_query_args.export_mermaid_dir.as_deref(),
        Create::Shared,
    );
    for rule in &config.vcon.rule {
        dir("[[vcon.rule]] dir", rule.dir.as_deref(), Create::Shared);
    }
    // The MCP file tools open, write and create directories under it.
    dir(
        "--mcp-file-root",
        cli.mcp_args.mcp_file_root.as_deref().map(Path::new),
        Create::Never,
    );
    if cli
        .action_policy(config)
        .is_ok_and(|policy| !policy.is_empty())
    {
        dir(
            "--journal-dir",
            Some(&cli.journal_dir(config)),
            Create::Private,
        );
    }
    if fleet_report_url(cli, config).is_some() {
        let spool = cli
            .listener_args
            .fleet_spool_dir
            .as_deref()
            .or(config.fleet.spool_dir.as_deref());
        dir("--fleet-spool-dir", spool, Create::Private);
    }
    if tui {
        let config_file = crate::config::tui_save_file(
            cli.config_args.config.as_deref(),
            cli.config_args.no_config,
        );
        dir(
            "--config",
            config_file.as_deref().map(dir_of).as_deref(),
            Create::Shared,
        );
    }
    out
}

/// The directories a read of `file` needs once the sandbox is in force: the
/// one its name is in and, where the name is a link, the one it leads to.
/// certbot keeps a certificate so, in `live/` with the file in `archive/`.
pub(crate) fn dirs_of(file: &Path) -> Vec<PathBuf> {
    let own = dir_of(file);
    let real = std::fs::canonicalize(file)
        .ok()
        .and_then(|real| real.parent().map(Path::to_path_buf));
    let elsewhere = real.filter(|dir| std::fs::canonicalize(&own).ok().as_ref() != Some(dir));
    let mut dirs = vec![own];
    dirs.extend(elsewhere);
    dirs
}

/// The center this run reports to, when it is a fleet member.
fn fleet_report_url<'a>(cli: &'a Cli, config: &'a Config) -> Option<&'a str> {
    cli.listener_args
        .fleet_report_url
        .as_deref()
        .or(config.fleet.report_url.as_deref())
}

/// What a run opens for reading after its sandbox is in force: the files it
/// reads late, and the directories of the files it reads again when they are
/// renewed. A renewal puts a new file in the old one's place, which a rule on
/// the old file would not reach.
#[must_use]
pub fn read_late(cli: &Cli, config: &Config) -> Vec<PathBuf> {
    let listener = &cli.listener_args;
    let mut out: Vec<PathBuf> = Vec::new();
    // Read when the lint or the display starts.
    out.extend(cli.names_files(config).into_iter().map(PathBuf::from));
    out.extend(cli.output_args.lint_suppress_file.iter().map(PathBuf::from));
    // Read when the first G.729 stream is decoded.
    let tables =
        cli.g729_table_location(config, crate::rtp::g729_tables::default_table_file_here());
    out.extend(
        [tables.flag, tables.key, tables.default]
            .into_iter()
            .flatten(),
    );
    out.extend(listener.api_file_root.iter().map(PathBuf::from));
    // The verifiers read a revocation list again when it changes, and refuse
    // every token until they have read it once.
    let revoked = [
        listener.api_revoked_file.as_deref(),
        cli.mcp_args.mcp_revoked_file.as_deref(),
    ];
    out.extend(
        revoked
            .into_iter()
            .flatten()
            .flat_map(|f| dirs_of(Path::new(f))),
    );
    let keys = &config.fleet;
    if fleet_report_url(cli, config).is_some() {
        let renewed = [
            (&listener.fleet_report_token_file, &keys.report_token_file),
            (
                &listener.fleet_report_client_cert_file,
                &keys.report_client_cert_file,
            ),
            (
                &listener.fleet_report_client_key_file,
                &keys.report_client_key_file,
            ),
        ];
        out.extend(
            renewed
                .into_iter()
                .filter_map(|(flag, key)| flag.as_deref().or(key.as_deref()))
                .flat_map(dirs_of),
        );
    }
    if let Some(file) = keys.mcp_center_file() {
        out.extend(dirs_of(file));
        #[cfg(feature = "api")]
        out.extend(center_files(file).iter().flat_map(|file| dirs_of(file)));
    }
    let fetch = &cli.vcon_fetch_args;
    if listener.api_allow_vcon_fetch || cli.mcp_args.mcp_allow_vcon_fetch {
        let renewed = [
            (
                &fetch.vcon_fetch_client_cert,
                &config.vcon_fetch.client_cert,
            ),
            (&fetch.vcon_fetch_client_key, &config.vcon_fetch.client_key),
        ];
        out.extend(
            renewed
                .into_iter()
                .filter_map(|(flag, key)| flag.as_deref().or(key.as_deref()))
                .flat_map(dirs_of),
        );
    }
    out
}

/// The files the center file `file` names; none when it cannot be read or is
/// no center file, which the MCP server that opens it reports.
#[cfg(feature = "api")]
fn center_files(file: &Path) -> Vec<PathBuf> {
    std::fs::read_to_string(file)
        .ok()
        .and_then(|text| crate::app::fleet::parse_hosts(&text).ok())
        .unwrap_or_default()
        .into_iter()
        .flat_map(|host| {
            [
                Some(host.token_file),
                host.ca_file,
                host.client_cert_file,
                host.client_key_file,
            ]
        })
        .flatten()
        .collect()
}

/// Whether this run looks up a host name after its sandbox is in force: a
/// reverse lookup, or a URL it connects to that names a host.
#[must_use]
pub fn resolves_names(cli: &Cli, config: &Config) -> bool {
    let named = |url: &str| {
        // The host between `//` and the port, path or query. An address
        // needs no lookup; anything unclear is taken for a name.
        let authority = url
            .split_once("//")
            .map_or(url, |(_, rest)| rest)
            .split(['/', '?'])
            .next()
            .unwrap_or_default();
        let host = match authority.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or_default(),
            None => authority
                .rsplit_once(':')
                .map_or(authority, |(host, _)| host),
        };
        host.parse::<std::net::IpAddr>().is_err()
    };
    let mut urls: Vec<&str> = fleet_report_url(cli, config).into_iter().collect();
    urls.extend(cli.hep_args.hep_send.as_deref());
    urls.extend(config.vcon.enrich.iter().filter_map(|e| e.url.as_deref()));
    if cli.listener_args.api_allow_vcon_fetch || cli.mcp_args.mcp_allow_vcon_fetch {
        urls.extend(
            cli.vcon_fetch_args
                .vcon_fetch_url
                .as_deref()
                .or(config.vcon_fetch.url.as_deref()),
        );
    }
    cli.reverse_dns(config)
        || config.fleet.mcp_center_file().is_some()
        || urls.into_iter().any(named)
}

/// Whether this run may unpack an archive after its sandbox is in force: one
/// opened from the terminal UI, or through a server's file tools.
#[must_use]
pub fn opens_archives_later(cli: &Cli) -> bool {
    crate::app::bootstrap::runs_the_tui(cli)
        || cli.mcp_args.mcp_file_root.is_some()
        || cli.listener_args.api_file_root.is_some()
}

/// The settings of this run that have it start another program, which the
/// ruleset lets it do for none: a program inherits the sandbox, and would
/// reach neither its libraries nor its own files.
#[must_use]
pub fn programs(cli: &Cli, config: &Config) -> Vec<&'static str> {
    [
        (
            cli.security_args.alert_exec.is_some() || config.security.alert_exec.is_some(),
            "--alert-exec",
        ),
        (cli.exec_args.on_dialog_exec.is_some(), "--on-dialog-exec"),
        (cli.exec_args.on_quality_exec.is_some(), "--on-quality-exec"),
        (
            cli.action_policy(config)
                .is_ok_and(|policy| !policy.is_empty()),
            "--allow-action (tfps_ctl)",
        ),
        (
            config.vcon.enrich.iter().any(|e| e.command.is_some()),
            "[[vcon.enrich]] command",
        ),
    ]
    .into_iter()
    .filter_map(|(asked, setting)| asked.then_some(setting))
    .collect()
}

/// Create the directories of `written` that their writers would create, so
/// that the ruleset can name them.
///
/// A directory that cannot be created is left to its writer, which says so
/// with the setting's name when it writes.
///
/// # Side effects
///
/// Creates directories.
pub fn create_missing(written: &[Written]) {
    for one in written {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        match one.create {
            Create::Never => continue,
            Create::Shared => {}
            #[cfg(unix)]
            Create::Private => {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            #[cfg(not(unix))]
            Create::Private => {}
        }
        if let Err(e) = builder.create(&one.dir) {
            tracing::warn!(
                "--sandbox: the directory of {}, '{}', could not be created: {e}",
                one.setting,
                one.dir.display()
            );
        }
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;
    use crate::settings::{FILE_ONLY, FLAGS, FileOnly, Link};
    use std::collections::BTreeSet;

    type TestError = Box<dyn std::error::Error>;

    /// The names clap shows for a value that is a path on this host.
    const PATH_VALUES: &[&str] = &[
        "FILE",
        "DIR",
        "PATH",
        "PATH|-",
        "OUTPUT",
        "SPOOL_DIR",
        "FILE|system",
        "FILE|DIR|GLOB",
    ];

    /// The names clap shows for a value that is no path.
    const OTHER_VALUES: &[&str] = &[
        "A",
        "ADDR",
        "ADDR:PORT",
        "ADDR[:PORT-RANGE]",
        "ALGS",
        "AUDIENCE",
        "B",
        "BOOL",
        "BY",
        "BYTES",
        "CALL-ID",
        "CALL-ID-A",
        "CALL-ID-B",
        "CALL-ID|all",
        "CALLS",
        "CHANNEL",
        "CMD",
        "CODE",
        "CONDITION",
        "CONTROL-PORT",
        "DIALECT",
        "DIMENSION",
        "DIMENSIONS",
        "DURATION",
        "ENC",
        "EXPR",
        "FIELD",
        "GLOB",
        "HEADER",
        "HEX",
        "HOST",
        "ID",
        "IFACE",
        "IP",
        "IP:PORT",
        "ISO,...",
        "KEY",
        "KIND",
        "LIST",
        "MEDIA LOW-HIGH CONTROL",
        "METHOD",
        "MIB",
        "MODE",
        "MOS",
        "MS",
        "N",
        "NAME",
        "N|auto|off",
        "PASSWORD",
        "PATTERN",
        "PATTERNS",
        "PCT",
        "PER_HOUR",
        "POINTER",
        "PORTS",
        "PROFILE",
        "RANGE",
        "RATIO",
        "RECORDS",
        "RFC3339",
        "SCOPE",
        "SECONDS",
        "SECS",
        "SEVERITY",
        "SHELL",
        "SIZE",
        "SSRC",
        "START-END",
        "TAG",
        "TARGET:SURFACE[,SURFACE]",
        "TEMPLATE",
        "TOKEN",
        "TRANSPORT",
        "TYPE",
        "URI",
        "URL",
        "USER",
        "USER:PASS",
        "UUID",
        "VERDICT",
        "WHEN",
        "[HOMER-ID] LISTEN-NG",
        "all|ACTION_ID",
        "plain|hmac",
        "udp|tcp|tls",
    ];

    /// The flags whose path a run writes under its sandbox: the flag, the
    /// path it is given, the directory that must be writable, and what else
    /// the command line needs for the run to write there.
    const WRITTEN: &[(&str, &str, &str, &[&str])] = &[
        ("output", "/w/run.pcap", "/w", &["-N"]),
        ("save-calls", "/w/calls.pcapng", "/w", &["-I", "/in.pcap"]),
        (
            "vcon-out",
            "/w/call.vcon.json",
            "/w",
            &["-N", "--export-vcon", "a@b"],
        ),
        ("redact-map", "/w/map.tsv", "/w", &["-N", "--redact"]),
        ("evidence-out", "/w/evidence.jsonl", "/w", &["-N"]),
        ("mcp-audit-file", "/w/audit.jsonl", "/w", &["-N"]),
        ("tui-audit-file", "/w/audit.jsonl", "/w", &[]),
        (
            "export-audio-out",
            "/w/call.wav",
            "/w",
            &["-N", "--export-audio", "a@b"],
        ),
        (
            "export-vcon-dir",
            "/w/spool",
            "/w/spool",
            &["-N", "--export-vcon-when", "true"],
        ),
        (
            "export-mermaid-dir",
            "/w/drawn",
            "/w/drawn",
            &["-N", "--export-mermaid", "a@b"],
        ),
        ("mcp-file-root", "/w/root", "/w/root", &["-N", "--mcp"]),
        (
            "journal-dir",
            "/w/journal",
            "/w/journal",
            &["-N", "--allow-action", "tfps:rest"],
        ),
        (
            "fleet-spool-dir",
            "/w/fleet",
            "/w/fleet",
            &["-N", "--fleet-report-url", "http://127.0.0.1:8444"],
        ),
        ("notes", "/w/notes.jsonl", "/w", &[]),
        ("config", "/w/sipnab.toml", "/w", &[]),
    ];

    /// The flags whose path a run reads under its sandbox: the flag, the path
    /// it is given, and what else the command line needs for the run to read
    /// it. The ruleset grants the path or its directory.
    const READ_LATE: &[(&str, &str, &[&str])] = &[
        ("input", "/r/a.pcap", &["-N"]),
        ("api-file-root", "/r/root", &["-N"]),
        ("api-revoked-file", "/r/revoked", &["-N"]),
        ("mcp-revoked-file", "/r/revoked", &["-N"]),
        ("fleet-report-token-file", "/r/token", REPORTING),
        ("fleet-report-client-cert-file", "/r/m.pem", REPORTING),
        ("fleet-report-client-key-file", "/r/m.key", REPORTING),
        ("vcon-fetch-client-cert", "/r/f.pem", FETCHING),
        ("vcon-fetch-client-key", "/r/f.key", FETCHING),
        ("g729-tables", "/r/tables.bin", &["-N"]),
        ("lint-suppress-file", "/r/lint", &["-N", "--lint"]),
        ("names", "/r/names", &["-N"]),
        #[cfg(feature = "plugins")]
        ("plugin", "/r/p.wasm", &["-N"]),
        #[cfg(feature = "tls")]
        ("keylog", "/r/keys.log", &["-N"]),
        #[cfg(feature = "tls")]
        ("tls-key", "/r/server.pem", &["-N"]),
    ];
    /// A fleet member's command line.
    const REPORTING: &[&str] = &["-N", "--fleet-report-url", "https://192.0.2.10:8444"];
    /// The command line of a run whose MCP clients may fetch a vCon.
    const FETCHING: &[&str] = &["-N", "--mcp", "--mcp-allow-vcon-fetch"];

    /// The flags that name a path a run neither writes nor reads under its
    /// sandbox, by why it does not.
    const NOT_WRITTEN: &[(&str, &[&str])] = &[
        (
            "the run reads it once, before its sandbox is in force",
            &[
                "api-signing-key-file",
                "api-tls-cert",
                "api-tls-client-ca",
                "api-tls-key",
                "archive-password-file",
                "bpf-file",
                "dtls-keylog",
                "expect",
                "fleet-report-ca-file",
                "hep-auth-file",
                "hep-tls-ca",
                "hep-tls-cert",
                "hep-tls-extra-ca",
                "hep-tls-key",
                "mcp-signing-key-file",
                "mcp-tls-cert",
                "mcp-tls-client-ca",
                "mcp-tls-key",
                "mcp-token-file",
                "metrics-auth-file",
                "metrics-tls-cert",
                "metrics-tls-key",
                "redact-key-file",
                "srtp-keys",
                "uprobe-library",
                "vcon-fetch-auth-file",
                "vcon-fetch-ca",
                "vcon-fetch-decrypt-key",
                "vcon-fetch-extra-ca",
                "vcon-fetch-signer-ca",
                "vcon-key",
                "vcon-signer-ca",
                "vcon-x5u-ca",
            ],
        ),
        (
            "the run writes it before its sandbox is in force",
            &["run-provenance-file"],
        ),
        #[cfg(not(feature = "plugins"))]
        ("this build has no plugin host", &["plugin"]),
        #[cfg(not(feature = "tls"))]
        ("this build decrypts no TLS", &["keylog", "tls-key"]),
        (
            "it is a directory the run moves into, not one it writes",
            &["chroot"],
        ),
        (
            "the run starts it, which `programs` answers for",
            &["tfps-ctl"],
        ),
        (
            "a command that captures nothing takes it, and has no sandbox",
            &[
                "find-in-files",
                "strip-secrets",
                "write-annotated",
                "vcon-audio-fetch",
                "vcon-audio-fetch-ca",
                "vcon-audio-fetch-extra-ca",
                "vcon-audio-fetch-out",
                "vcon-fetch-out",
                "vcon-forward",
                "vcon-forward-auth-file",
                "vcon-forward-ca",
                "vcon-forward-client-cert",
                "vcon-forward-client-key",
                "vcon-forward-done",
                "vcon-forward-extra-ca",
                "vcon-forward-failed",
                "vcon-forward-scitt-auth-file",
                "vcon-forward-scitt-ca",
                "vcon-forward-scitt-sign-cert",
                "vcon-forward-scitt-sign-key",
                "vcon-resign",
                "vcon-resign-cert",
                "vcon-resign-key",
                "vcon-resign-out",
                "vcon-spool-status",
                "vcon-validate",
            ],
        ),
    ];

    /// The config keys without a flag whose path a run writes under its
    /// sandbox: `the_keys_that_name_a_written_path_are_granted` checks each.
    const WRITTEN_KEYS: &[&str] = &["crash.report_dir", "vcon.rule"];

    /// The config keys without a flag whose path a run reads under its
    /// sandbox: the key, a configuration that names it, and the path.
    const LATE_KEYS: &[(&str, &str, &str)] = &[(
        "fleet.center_file",
        "[fleet]\ncenter_file = \"/r/center.toml\"\nmcp_tools = true\n",
        "/r/center.toml",
    )];

    /// The config keys without a flag that name a path the run reads once,
    /// before its sandbox is in force.
    const READ_KEYS: &[&str] = &[
        "fleet.spool_key_file",
        "sip.th_callid_secret_file",
        "vcon.encrypt_to",
        "vcon.enrich",
        "vcon.sign_cert",
        "vcon.sign_key",
        // `tfps_ctl` opens it, which `programs` answers for.
        "tfps.db",
    ];

    /// The config keys without a flag that name no path. The terminal UI's
    /// own (`FileOnly::Tui`) are colors, keys and layout, and name none.
    const OTHER_KEYS: &[&str] = &[
        "action_limits.address_cooldown_secs",
        "action_limits.default_ban_secs",
        "action_limits.max_ban_secs",
        "action_limits.per_caller_per_minute",
        "action_limits.per_minute",
        "capture.recording_law_acknowledged",
        "crash.backtrace",
        "crash.core",
        "crash.reports",
        "fleet.advertise_url",
        "fleet.allow_http",
        "fleet.answer_asks",
        "fleet.call_push",
        "fleet.drill_history",
        "fleet.drill_max_mib",
        "fleet.exception_max_per_sec",
        "fleet.heartbeat_secs",
        "fleet.history_hours",
        "fleet.mcp_tools",
        "fleet.rollup_secs",
        "fleet.spool_max_files",
        "g729.auto_install",
        "limits.idle_compact_after_secs",
        "limits.keep_messages_per_idle_dialog",
        "limits.max_audio_bytes",
        "limits.max_audio_frames",
        "limits.max_header_line",
        "limits.max_headers_per_message",
        "limits.max_messages_per_dialog",
        "limits.max_tracked_peers",
        "mcp.bundles",
        "media.codec_ie",
        "media.listening_context",
        "names.manual",
        "pbx.addresses",
        "sip.th_callid_prefix",
        "sip.th_callid_secret",
        "sip.th_mapping_max",
        "sip.th_mapping_ttl_secs",
        "sip.xcid_headers",
        "vcon.compress",
        "vcon.syntax",
        "vcon.uuid_domain",
        "vcon_fetch.allow_http",
        "vcon_forward.allow_http",
        "vcon_input.supported_critical",
    ];

    /// The command line `args`, as a run reads it.
    fn cli(args: &[&str]) -> Result<Cli, TestError> {
        use clap::Parser as _;
        Ok(Cli::try_parse_from(["sipnab"].iter().chain(args).copied())?)
    }

    /// The directories the ruleset of this run makes writable.
    fn granted(cli: &Cli, config: &Config) -> Vec<PathBuf> {
        let paths = crate::app::bootstrap::sandbox_paths(cli, config, &[], None);
        let mut dirs = paths.output_dirs;
        dirs.extend(paths.crash_dir);
        dirs
    }

    /// Every flag that takes a path is in exactly one of [`WRITTEN`] and
    /// [`NOT_WRITTEN`]: a new one must be sorted before it can land.
    #[test]
    fn every_flag_that_names_a_path_is_sorted() {
        use clap::CommandFactory as _;
        let mut paths = BTreeSet::new();
        let mut unknown = Vec::new();
        for arg in Cli::command().get_arguments() {
            let Some(flag) = arg.get_long() else { continue };
            for value in arg.get_value_names().unwrap_or_default() {
                let value = value.as_str();
                if PATH_VALUES.contains(&value) {
                    paths.insert(flag.to_string());
                } else if arg.get_action().takes_values() && !OTHER_VALUES.contains(&value) {
                    unknown.push(format!("--{flag} <{value}>"));
                }
            }
        }
        assert!(
            unknown.is_empty(),
            "say in PATH_VALUES or OTHER_VALUES whether these values name a path: {unknown:?}"
        );
        let mut sorted = BTreeSet::new();
        let late = READ_LATE.iter().map(|row| row.0);
        let names = WRITTEN.iter().map(|row| row.0).chain(late).chain(
            NOT_WRITTEN
                .iter()
                .flat_map(|(_, flags)| flags.iter().copied()),
        );
        for name in names {
            assert!(sorted.insert(name.to_string()), "--{name} is sorted twice");
        }
        assert_eq!(
            paths, sorted,
            "left: the flags that name a path; right: the ones sorted here. A flag whose path a \
             run writes belongs in `written` and in WRITTEN, one it reads under the sandbox in \
             `read_late` and in READ_LATE, any other in NOT_WRITTEN"
        );
    }

    /// Every config key without a flag is sorted into the ones that name a
    /// path a run writes, one it reads, or none.
    #[test]
    fn every_key_without_a_flag_is_sorted() {
        let keys: BTreeSet<String> = FILE_ONLY
            .iter()
            .filter(|(_, _, why)| *why != FileOnly::Tui)
            .map(|(section, key, _)| format!("{section}.{key}"))
            .collect();
        let sorted: BTreeSet<String> = [WRITTEN_KEYS, READ_KEYS, OTHER_KEYS]
            .concat()
            .into_iter()
            .chain(LATE_KEYS.iter().map(|row| row.0))
            .map(str::to_string)
            .collect();
        assert_eq!(
            keys, sorted,
            "left: the keys without a flag; right: the ones sorted here"
        );
    }

    /// Every flag in [`WRITTEN`], and the config key that sets the same
    /// thing, puts its directory in the ruleset.
    #[test]
    fn every_path_a_run_writes_is_granted() -> Result<(), TestError> {
        for (flag, path, dir, with) in WRITTEN {
            let dir = PathBuf::from(dir);
            let long = format!("--{flag}");
            let mut args = with.to_vec();
            args.extend([long.as_str(), path]);
            let got = granted(&cli(&args)?, &Config::default());
            assert!(got.contains(&dir), "{long} {path}: {got:?}");
            // Clap refuses some of these command lines without the flag.
            if let Ok(without) = cli(with) {
                let without = granted(&without, &Config::default());
                assert!(!without.contains(&dir), "{long} is what grants it");
            }

            let key = FLAGS.iter().find(|(name, _)| name == flag);
            if let Some((_, Link::Key(section, key, _))) = key {
                let config: Config = toml::from_str(&format!("[{section}]\n{key} = {path:?}\n"))?;
                let got = granted(&cli(with)?, &config);
                assert!(got.contains(&dir), "[{section}] {key}: {got:?}");
            }
        }
        Ok(())
    }

    /// Every flag in [`READ_LATE`] and key in [`LATE_KEYS`] puts its path, or
    /// the directory a renewed file appears in, in the ruleset to read.
    #[test]
    fn every_path_a_run_reads_late_is_granted() -> Result<(), TestError> {
        let readable = |cli: &Cli, config: &Config| {
            let paths = crate::app::bootstrap::sandbox_paths(cli, config, &[], None);
            [paths.inputs, paths.read_files, paths.plugins].concat()
        };
        let granted = |got: &[PathBuf], path: &str| {
            let path = Path::new(path);
            got.iter()
                .any(|p| p == path || Some(p.as_path()) == path.parent())
        };
        for (flag, path, with) in READ_LATE {
            let long = format!("--{flag}");
            let mut args = with.to_vec();
            args.extend([long.as_str(), path]);
            let got = readable(&cli(&args)?, &Config::default());
            assert!(granted(&got, path), "--{flag}: {got:?}");
        }
        for (key, text, path) in LATE_KEYS {
            let got = readable(&cli(&["-N", "--mcp"])?, &toml::from_str(text)?);
            assert!(granted(&got, path), "{key}: {got:?}");
        }
        Ok(())
    }

    /// A renewed file that is a link, as certbot keeps a certificate, is
    /// granted by the directory of the link and by the one it leads to.
    #[cfg(unix)]
    #[test]
    fn a_link_grants_the_directory_it_leads_to() -> Result<(), TestError> {
        let root = tempfile::tempdir()?;
        let (live, archive) = (root.path().join("live"), root.path().join("archive"));
        for dir in [&live, &archive] {
            std::fs::create_dir(dir)?;
        }
        for name in ["cert.pem", "revoked"] {
            std::fs::write(archive.join(name), "x")?;
            std::os::unix::fs::symlink(Path::new("../archive").join(name), live.join(name))?;
        }
        let (cert, revoked) = (live.join("cert.pem"), live.join("revoked"));
        let arg = |p: &Path| p.to_str().map(str::to_owned).ok_or("utf-8");
        for (flag, file) in [
            ("--fleet-report-client-cert-file", &cert),
            ("--api-revoked-file", &revoked),
        ] {
            let mut args = REPORTING.to_vec();
            let file = arg(file)?;
            args.extend([flag, &file]);
            let got = read_late(&cli(&args)?, &Config::default());
            assert!(got.contains(&live), "{flag}: {got:?}");
            assert!(
                got.contains(&archive.canonicalize()?),
                "{flag} leads to {archive:?}: {got:?}"
            );
        }
        assert_eq!(dirs_of(&archive.join("revoked")), [archive], "a plain file");
        Ok(())
    }

    /// The directory of every vCon rule and the crash reports' are granted.
    #[test]
    fn the_keys_that_name_a_written_path_are_granted() -> Result<(), TestError> {
        let config: Config = toml::from_str(
            "[crash]\nreport_dir = \"/w/crash\"\n\
             [[vcon.rule]]\nname = \"a\"\nwhen = \"true\"\ndir = \"/w/a\"\n\
             [[vcon.rule]]\nname = \"b\"\nwhen = \"true\"\ndir = \"/w/b\"\n",
        )?;
        let got = granted(&cli(&["-N"])?, &config);
        for dir in ["/w/crash", "/w/a", "/w/b"] {
            assert!(got.contains(&PathBuf::from(dir)), "{dir}: {got:?}");
        }
        Ok(())
    }

    /// A setting that this run does not act on grants nothing: a journal
    /// with no action enabled, a spool with no center, and standard output.
    #[test]
    fn a_setting_the_run_does_not_use_grants_nothing() -> Result<(), TestError> {
        let args = [
            "-N",
            "--journal-dir",
            "/w/journal",
            "--fleet-spool-dir",
            "/w/fleet",
            "--evidence-out",
            "-",
        ];
        assert_eq!(
            written(&cli(&args)?, &Config::default()),
            [],
            "no setting of this run is acted on"
        );
        Ok(())
    }

    /// A file a run reads again when it is renewed is granted by its
    /// directory, since the renewal is a new file.
    #[test]
    fn a_renewed_file_is_granted_by_its_directory() -> Result<(), TestError> {
        let args = cli(&[
            "-N",
            "--fleet-report-url",
            "https://192.0.2.10:8444",
            "--fleet-report-token-file",
            "/r/token/m",
            "--fleet-report-client-cert-file",
            "/r/cert/m.pem",
            "--fleet-report-client-key-file",
            "/r/key/m.key",
            "--api-revoked-file",
            "/r/api/revoked",
        ])?;
        let got = read_late(&args, &Config::default());
        for dir in ["/r/token", "/r/cert", "/r/key", "/r/api"] {
            assert!(got.contains(&PathBuf::from(dir)), "{dir}: {got:?}");
        }
        let dir = tempfile::tempdir()?;
        let center = dir.path().join("center.toml");
        std::fs::write(
            &center,
            "[[host]]\nname = \"c\"\nurl = \"https://192.0.2.10\"\ntoken_file = \"/r/t/x\"\n\
             client_cert_file = \"/r/c/x\"\nclient_key_file = \"/r/k/x\"\n",
        )?;
        let mut config = Config::default();
        config.fleet.center_file = Some(center);
        config.fleet.mcp_tools = true;
        let got = read_late(&cli(&["-N", "--mcp"])?, &config);
        for want in [
            dir.path(),
            Path::new("/r/t"),
            Path::new("/r/c"),
            Path::new("/r/k"),
        ] {
            assert!(got.iter().any(|d| d == want), "{want:?}: {got:?}");
        }
        Ok(())
    }

    /// The resolver's files are asked for when a host is named, and not for
    /// an address.
    #[test]
    fn a_host_name_needs_the_resolver_and_an_address_does_not() -> Result<(), TestError> {
        for (url, want) in [
            ("https://center.example.net:8444", true),
            ("https://center.example.net", true),
            ("https://192.0.2.10:8444/fleet", false),
            ("https://192.0.2.10", false),
            ("https://[2001:db8::10]:8444", false),
        ] {
            let args = cli(&["-N", "--fleet-report-url", url])?;
            assert_eq!(resolves_names(&args, &Config::default()), want, "{url}");
        }
        assert!(
            !resolves_names(&cli(&["-N"])?, &Config::default()),
            "a run that connects nowhere looks nothing up"
        );
        Ok(())
    }

    /// The directories a writer would create are created, a private one for
    /// its owner alone; the one a writer needs to exist is not.
    #[cfg(unix)]
    #[test]
    fn missing_directories_are_created_as_their_writers_would() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir()?;
        let one = |name: &str, create| Written {
            setting: "--test",
            dir: root.path().join(name).join("deep"),
            create,
        };
        let all = [
            one("never", Create::Never),
            one("shared", Create::Shared),
            one("private", Create::Private),
        ];
        create_missing(&all);
        create_missing(&all);
        assert!(
            !all[0].dir.exists() && all[1].dir.is_dir(),
            "only what the writer creates is created"
        );
        let mode = std::fs::metadata(&all[2].dir)?.permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "for the run's user alone");
        Ok(())
    }
}
