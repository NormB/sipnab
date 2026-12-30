// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Command-line argument parsing for sipnab.
//!
//! Uses clap derive to define the full unified flag set, combining the flags of
//! the established terminal SIP tools with sipnab-specific additions for
//! security analysis,
//! RTP quality monitoring, and event-driven automation.

use clap::Parser;

mod aggregate_args;
pub mod argv_order;
mod call_query_args;
pub mod cert_args;
pub mod completions_args;
mod file_job_args;
pub mod fleet_args;
pub mod g729_args;
mod gate_args;
pub mod given;
pub mod one_shot;

pub use aggregate_args::AggregateArgs;
pub use call_query_args::{CallQueryArgs, EVERY_CALL};
pub use file_job_args::FileJobArgs;
pub use gate_args::GateArgs;
pub use one_shot::OneShot;

/// The flag that names the relay's control port, as an operator spells it.
///
/// Exported so a message can name it without the spelling being duplicated --
/// and so layers forbidden from naming a relay implementation can still tell an
/// operator which flag to set. The flag's own name is the one place that
/// spelling belongs.
pub const RELAY_CONTROL_FLAG: &str = "--rtpengine-control";

/// The flag that lists the engines sipnab may ask about a call whose engine
/// it learned from ng control traffic, exported for the same reason as
/// [`RELAY_CONTROL_FLAG`].
pub const RELAY_NG_ENGINE_FLAG: &str = "--rtpengine-ng-engine";

/// Every flag that takes a secret as its value, by long name. The run
/// provenance record (`--run-provenance-file`) redacts the values of these,
/// and `tests/secret_flags_test.rs` holds the list to what the parser
/// declares: a flag read from an environment variable, or one whose value is
/// named as a key, token, password, header or `user:pass` credential.
pub const SECRET_FLAGS: &[&str] = &[
    "api-key",
    "api-signing-key",
    "archive-password",
    "hep-auth",
    "mcp-signing-key",
    "mcp-token",
    "metrics-auth",
    "vcon-forward-auth",
];

/// Value of `--hep-rate-limit-per-peer`: disabled, a fixed cap, or `auto`
/// (derive a fair per-peer cap from the global ceiling and the number of
/// allowed sources at startup).
///
/// Defined here (not in the feature-gated `capture::hep` module) so the
/// always-compiled CLI struct can name it even in builds without the `hep`
/// feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerPeerLimit {
    /// No per-peer cap; only the global ceiling applies.
    Off,
    /// A fixed packets-per-second cap per source IP.
    Fixed(u64),
    /// Derive per-peer = `global / allowlist_len` at startup.
    Auto,
}

impl std::str::FromStr for PerPeerLimit {
    type Err = String;

    /// Parse a `--hep-rate-limit-per-peer` value: `auto`, `off`/`disabled`,
    /// or a packets-per-second number (`0` normalizes to `Off`).
    /// Case-insensitive; surrounding whitespace is ignored.
    ///
    /// # Errors
    /// Any other string yields a descriptive message naming the accepted
    /// forms and echoing the rejected input.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "off" | "disabled" => Ok(Self::Off),
            other => other
                .parse::<u64>()
                .map(|n| if n == 0 { Self::Off } else { Self::Fixed(n) })
                .map_err(|_| format!("expected a number, 'auto', or 'off', got '{s}'")),
        }
    }
}

impl PerPeerLimit {
    /// Resolve a concrete per-peer packets/second cap from the global ceiling
    /// and the number of source-allowlist entries.
    ///
    /// `Auto` divides the global ceiling evenly across the allowed sources so
    /// no single peer can exceed its fair share, flooring at 1 pps — integer
    /// division with more sources than the ceiling would otherwise yield 0,
    /// which means DISABLED and would silently drop the cap. With no
    /// allowlist there is no sender count to divide by, so it stays disabled
    /// (only the global ceiling applies). `Off` yields 0; `Fixed(n)` passes
    /// through.
    pub fn resolve(self, global: u64, allowlist_len: usize) -> u64 {
        match self {
            Self::Off => 0,
            Self::Fixed(n) => n,
            Self::Auto => {
                if allowlist_len == 0 {
                    0
                } else {
                    (global / allowlist_len as u64).max(1)
                }
            }
        }
    }
}

/// Authentication mode for the HEP `0x000e` chunk (`--hep-auth-mode`).
///
/// Defined here (not in the feature-gated `capture::hep` module) so the
/// always-compiled CLI struct can name it even without the `hep` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HepAuthMode {
    /// The chunk carries the shared secret verbatim (Homer-compatible, but
    /// the secret rides in cleartext and is replayable by an on-path sniffer).
    #[default]
    Plain,
    /// The chunk carries a timestamped, per-message HMAC token: resists
    /// on-path replay by binding the payload, a timestamp, and a nonce under
    /// HMAC-SHA256. sipnab-to-sipnab only — a stock Homer/Kamailio sender does
    /// not produce it.
    Hmac,
}

impl std::str::FromStr for HepAuthMode {
    type Err = String;

    /// Parse a `--hep-auth-mode` value: `plain` or `hmac`.
    /// Case-insensitive; surrounding whitespace is ignored.
    ///
    /// # Errors
    /// Any other string yields a message naming the two accepted modes.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "plain" => Ok(Self::Plain),
            "hmac" => Ok(Self::Hmac),
            other => Err(format!("expected 'plain' or 'hmac', got '{other}'")),
        }
    }
}

/// MiB of HEP packets `--hep-send` queues while its collector is unreachable,
/// when `--hep-send-queue` is not given. At a busy SBC's 500 SIP messages a
/// second of about a kilobyte each that is about two minutes of outage before
/// the oldest packets are dropped and counted.
///
/// Here, beside the flag, and read by `capture::hep` too, so the CLI default
/// and the library default are one number.
pub const DEFAULT_HEP_SEND_QUEUE_MIB: usize = 64;

/// What a run says on stderr when it prints as `-N` does only because the
/// build has no TUI. One line. See [`Cli::no_tui_build_notice`].
pub const NO_TUI_BUILD_NOTICE: &str = "sipnab: this build has no terminal UI (the 'tui' feature is \
     not compiled in), so it prints each message as -N does. Give -N to run without this notice.";

/// How long one `--hep-send` TCP dial or stalled write may take when
/// `--hep-send-timeout` is not given.
///
/// Three seconds, because a TCP sender's first retransmission timeout is one
/// second and doubles on each expiry (RFC 6298, sections 2.1 and 5.5): the
/// SYN goes at 0 s and again at 1 s, and the retransmitted SYN has two
/// seconds to be answered. A collector that answers neither is down or
/// filtered, and the delivery thread dials again on its backoff. Without a
/// bound a dropped SYN holds the dial for the operating system's own limit,
/// about 127 seconds on Linux with the default six SYN retries.
pub const DEFAULT_HEP_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Which transport carries HEP on one side of sipnab
/// (`--hep-send-transport`, `--hep-listen-transport`).
///
/// Homer's own agents and collectors offer all three, and the choice is the
/// operator's. UDP loses a copy rather than blocking when the far end falls
/// behind; TCP keeps the feed intact across a busy collector and orders it, at
/// the cost of a connection to maintain; TLS is that same stream encrypted,
/// for a path the operator does not control.
///
/// There is deliberately no single `--hep-transport`. sipnab is both agent and
/// collector, often in one process — a relay that takes HEP in on `-L` and
/// forwards it on `-H` — so a bare flag would have no answer to "which half?",
/// and an operator could not ask for TCP in and UDP out.
///
/// Defined here (not in the feature-gated `capture::hep` module) so the
/// always-compiled CLI struct can name it even without the `hep` feature,
/// exactly as [`HepAuthMode`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HepTransport {
    /// One datagram per HEP packet, fire and forget. What both sides of sipnab
    /// have always spoken, and the default so a run that names no transport is
    /// unchanged.
    #[default]
    Udp,
    /// One byte stream of HEP packets laid end to end. HEP v3 carries its own
    /// total length, so the stream needs no framing of sipnab's invention —
    /// and HEP v2, which does not, cannot travel this way.
    Tcp,
    /// The [`Tcp`](Self::Tcp) stream inside TLS.
    Tls,
}

impl std::str::FromStr for HepTransport {
    type Err = String;

    /// Parse a transport value: `udp`, `tcp` or `tls`. Case-insensitive;
    /// surrounding whitespace is ignored.
    ///
    /// # Errors
    /// Any other string yields a message naming all three accepted transports,
    /// so a typo does not send the operator to the source to learn the set.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            "tls" => Ok(Self::Tls),
            other => Err(format!("expected 'udp', 'tcp' or 'tls', got '{other}'")),
        }
    }
}

impl HepTransport {
    /// The spelling the operator typed, so a log line, a flag value and the
    /// `transport` every export counter reports all match.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
        }
    }
}

impl std::fmt::Display for HepTransport {
    /// The spelling the operator typed, so a log line and a flag value match.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Build a version string including git commit hash, optional tag,
/// and the list of compile-time features that were enabled.
///
/// Pure: assembled entirely from compile-time `env!` values baked in by
/// the build script (`SIPNAB_GIT_*`); with no recorded commit it falls
/// back to the bare crate version plus the feature list.
///
/// Examples:
/// - `0.3.1 (abc12345) features: native,tui,audio`
/// - `0.3.1 (v0.3.1 abc12345-dirty) features: native,tui,audio,tls,hep,api,mcp,mcp-http`
pub fn build_version() -> String {
    let version = env!("CARGO_PKG_VERSION");
    let commit = env!("SIPNAB_GIT_COMMIT");
    let tag = env!("SIPNAB_GIT_TAG");
    let dirty = env!("SIPNAB_GIT_DIRTY");

    let features = compiled_features();
    let features_part = if features.is_empty() {
        String::new()
    } else {
        format!(" features: {}", features.join(","))
    };

    if commit.is_empty() {
        return format!("{version}{features_part}").trim_end().to_string();
    }
    let mut parts = String::new();
    if !tag.is_empty() {
        parts.push_str(tag);
        parts.push(' ');
    }
    parts.push_str(commit);
    parts.push_str(dirty);
    format!("{version} ({parts}){features_part}")
}

/// `--version`'s long form: [`build_version`], then the libpcap this process
/// runs on a line of its own.
///
/// The build line is compile-time; the libpcap line is not, because a gnu
/// build or a package loads whatever libpcap the host has, so it is asked at
/// runtime through [`crate::capture::libpcap::running`] — the same report MCP
/// `server_capabilities`, REST `GET /v1/capabilities` and the TUI help give.
/// Its own line, so the build line every parser and doc sample reads stays
/// byte-for-byte what it was; `-V` keeps printing only that line.
///
/// Example:
/// - `0.5.183 (v0.5.183 b7a366b8) features: native,tui\nlibpcap version 1.10.6
///   (64-bit time_t, with TPACKET_V3 and netmap); alternate capture backends
///   named: netmap`
///
/// # Side effects
///
/// One call into libpcap (`pcap_lib_version()`).
#[must_use]
pub fn build_long_version() -> String {
    format!(
        "{}\n{}",
        build_version(),
        crate::capture::libpcap::running().summary_line()
    )
}

/// List of Cargo features compiled into this binary.
///
/// Walked statically, one `cfg!(feature = "<name>")` per feature. Every
/// feature declared in `Cargo.toml` other than the `default` and `full`
/// aggregates appears here, which
/// `compiled_features_names_every_feature_cargo_declares` enforces against
/// the manifest. Returns an empty vector when no listed feature is
/// enabled.
///
/// The list is not cosmetic. `--uprobe-backend bpf` refuses on a binary
/// without the feature, saying the binary does not carry it; until `bpf` was
/// reported here an operator had no way to find out which build they held
/// short of rebuilding. `plugins` had the same hole.
///
/// Public because the run provenance record (AUDIT1) writes the same list
/// into its startup line: which build produced a report is half of what
/// "which invocation produced it" means, and a second walk over `cfg!` in
/// another file would be a second answer to that question the day a
/// feature is added to one and not the other.
#[must_use]
pub fn compiled_features() -> Vec<&'static str> {
    let mut out = Vec::new();
    if cfg!(feature = "native") {
        out.push("native");
    }
    if cfg!(feature = "tui") {
        out.push("tui");
    }
    if cfg!(feature = "audio") {
        out.push("audio");
    }
    if cfg!(feature = "tls") {
        out.push("tls");
    }
    if cfg!(feature = "hep") {
        out.push("hep");
    }
    if cfg!(feature = "api") {
        out.push("api");
    }
    if cfg!(feature = "mcp") {
        out.push("mcp");
    }
    if cfg!(feature = "mcp-http") {
        out.push("mcp-http");
    }
    if cfg!(feature = "metrics") {
        out.push("metrics");
    }
    if cfg!(feature = "wasm") {
        out.push("wasm");
    }
    if cfg!(feature = "plugins") {
        out.push("plugins");
    }
    if cfg!(feature = "bpf") {
        out.push("bpf");
    }
    if cfg!(feature = "vcon") {
        out.push("vcon");
    }
    if cfg!(feature = "opus") {
        out.push("opus");
    }
    if cfg!(feature = "archive") {
        out.push("archive");
    }
    if cfg!(feature = "g729") {
        out.push("g729");
    }
    if cfg!(feature = "fleet-store") {
        out.push("fleet-store");
    }
    out
}

/// The layout of `-h` and `--help`: clap's own, with six common uses between
/// the usage line and the options, where a first look at the screen ends.
const HELP_TEMPLATE: &str = "{before-help}{about-with-newline}\n\
    {usage-heading} {usage}\n\n\
    Common uses:\n  \
    sudo sipnab -d eth0                      Watch the calls on eth0\n  \
    sipnab -I call.pcap                      Open a capture file\n  \
    sipnab -N -I call.pcap --report          List its calls, one line each\n  \
    sipnab -N -I call.pcap --analyze         Say what is wrong in it, worst first\n  \
    sipnab -N -I call.pcap --call-report ID  Report on one call\n  \
    sipnab -I call.pcap --problems --save-calls bad.pcapng\n                                           \
    Save the calls with problems\n\n\
    {all-args}{after-help}";

/// The examples `-h` and `--help` print after the options.
const EXAMPLES: &str = "EXAMPLES:\n  \
    sipnab -d eth0                    Capture on eth0\n  \
    sipnab -I capture.pcap           Read from pcap file\n  \
    sipnab -N --json                 Non-interactive JSON output\n  \
    sipnab --problems                Show problematic calls\n  \
    sipnab --kill-scanner            Detect SIP scanners\n  \
    sipnab --from alice --to bob     Filter by From/To headers\n  \
    sipnab -e 'INVITE sip:'          Grep SIP payload, follow the dialog\n  \
    sipnab 'host 10.0.0.1 and port 5060'   BPF capture filter";

/// Every environment variable sipnab reads for an operator, with what it does.
///
/// The one list: `--help` prints it after the examples, and the ENVIRONMENT
/// section of `man/sipnab.1` is generated from it. `tests/man_page_test.rs`
/// fails when `src/` reads a `SIPNAB_*` variable, or a flag reads one through
/// clap's `env`, that this table does not name. Names only: no value is ever
/// printed (`tests/help_env_values_test.rs`).
pub const ENVIRONMENT: &[(&str, &str)] = &[
    (
        "SIPNAB_CONFIG",
        "Path to the configuration file, read when `-f` is not given",
    ),
    (
        "XDG_CONFIG_HOME",
        "Directory holding the per-user configuration file \
         `$XDG_CONFIG_HOME/sipnab/sipnab.toml`. Unset, empty or relative means `~/.config`",
    ),
    (
        "SIPNAB_LOG",
        "Log filter, in the `tracing` `EnvFilter` syntax: a level such as `debug`, or \
         per-target directives",
    ),
    (
        "NO_COLOR",
        "A non-empty value turns color off in the TUI, in the log, and in the SIP \
         message lines under `--color auto`. The log colors only a terminal",
    ),
    (
        "SIPNAB_API_KEY",
        "Read as `--api-key` when the flag is not given",
    ),
    (
        "SIPNAB_API_SIGNING_KEY",
        "Read as `--api-signing-key` when the flag is not given",
    ),
    (
        "SIPNAB_MCP_TOKEN",
        "The bearer token for the HTTP MCP transport, read when neither `--mcp-token` \
         nor `--mcp-token-file` is given",
    ),
    (
        "SIPNAB_MCP_SIGNING_KEY",
        "Read as `--mcp-signing-key` when the flag is not given",
    ),
    (
        "SIPNAB_HEP_AUTH",
        "Read as `--hep-auth` when the flag is not given",
    ),
    (
        "SIPNAB_VCON_FORWARD_AUTH",
        "Read as `--vcon-forward-auth` when the flag is not given. A capture run ignores it",
    ),
    (
        "SSL_CERT_FILE",
        "The CA bundle the HEP TLS and vCon forwarder connections trust, in place of the \
         system bundle locations, when it names a file",
    ),
    (
        "SIPNAB_ARCHIVE_PASSWORD",
        "A password for encrypted ZIP members `-I` finds. Tried after \
         `--archive-password-file`, `--archive-password-command`, `--archive-password-stdin` \
         and the systemd credential, and before `--archive-password`",
    ),
    (
        "CREDENTIALS_DIRECTORY",
        "Set by systemd. sipnab reads the credential `archive-password` in it as an \
         archive password",
    ),
    (
        "SIPNAB_SECCOMP_ALLOWLIST",
        "Path to the syscall allowlist `--seccomp enforce` installs. That mode refuses to \
         run without it",
    ),
    (
        "SIPNAB_NO_MMAP",
        "Set to any value to read capture files without memory-mapping them, for a \
         filesystem where mapping misbehaves, such as a network mount",
    ),
    (
        "SIPNAB_AUDIO_PLUGIN",
        "Path to an audio playback plugin, tried after every trusted location. Honored \
         only for an unprivileged process and a file no other user can rewrite, and \
         announced when used",
    ),
    (
        "SIPNAB_RECORDING_LAW_ACKNOWLEDGED",
        "Set to `1` or `true` to acknowledge the notice that capturing or recording \
         calls is regulated, so that no run prints it (see LEGAL). It does not make a \
         capture or a recording lawful",
    ),
    (
        "SIPNAB_PERF_STATS",
        "Set to any value to print per-run work counters to stderr at the end of a \
         headless run",
    ),
];

/// What `-h` and `--help` say about the law, after everything else.
///
/// The man page's LEGAL section and `app::recording_law`'s run-time notice
/// say the same; `tests/recording_law_runtime_notice_test.rs` holds the three
/// together.
pub const LEGAL: &str = "LEGAL:\n  \
    Capturing or recording calls is regulated. You are responsible for\n  \
    determining that yours is lawful before you start:\n  \
    https://sipnab.com/docs/recording-law/\n  \
    That page is not legal advice.";

/// What `-h` prints after the options: the examples, then [`LEGAL`].
fn after_help() -> String {
    format!("{EXAMPLES}\n\n{LEGAL}")
}

/// What `--help` prints after the options: the examples, then
/// [`ENVIRONMENT`], then [`LEGAL`] with what a run prints and how to
/// acknowledge it.
fn after_long_help() -> String {
    let rows: Vec<String> = ENVIRONMENT
        .iter()
        .map(|(name, what)| format!("  {name}\n          {what}."))
        .collect();
    format!(
        "{EXAMPLES}\n\nENVIRONMENT:\n{}\n\n{LEGAL}\n  \
         A run that keeps, writes, decrypts or forwards call audio or call content\n  \
         prints a notice of this on stderr, once for each user. To acknowledge it,\n  \
         set SIPNAB_RECORDING_LAW_ACKNOWLEDGED=1, or recording_law_acknowledged = true\n  \
         under [capture] in the config file. An acknowledgment stops the notice. It\n  \
         does not make a capture or a recording lawful.",
        rows.join("\n")
    )
}

/// SIP & RTP capture, analysis, and security tool.
///
/// sipnab unifies the capabilities of the established terminal SIP tools into a single binary
/// with added security analysis, RTP quality monitoring, and machine-readable
/// output formats.
#[derive(Parser, Debug, Clone)]
#[command(
    name = "sipnab",
    version = build_version(),
    long_version = build_long_version(),
    about = "SIP & RTP capture, analysis, and security",
    long_about = "sipnab — SIP & RTP capture, analysis, and security tool.\n\n\
        Live capture, call-flow TUI and text search, with security analysis, RTP quality \
        monitoring, and machine-readable output.",
    help_template = HELP_TEMPLATE,
    after_help = after_help(),
    after_long_help = after_long_help()
)]
pub struct Cli {
    // ── Capture ──
    #[command(flatten)]
    pub capture_args: CaptureArgs,

    // ── Password-protected archives ──
    #[command(flatten)]
    pub archive_args: ArchiveArgs,

    // ── Mode ──
    #[command(flatten)]
    pub mode_args: ModeArgs,

    // ── Name resolution ──
    #[command(flatten)]
    pub name_args: NameResolutionArgs,

    // ── Matching ──
    #[command(flatten)]
    pub matching_args: MatchingArgs,

    // ── Diagnostic aliases ──
    #[command(flatten)]
    pub alias_args: DiagnosticAliasArgs,

    // ── Output ──
    #[command(flatten)]
    pub output_args: OutputArgs,

    // ── Dialog ──
    #[command(flatten)]
    pub dialog_args: DialogArgs,

    // ── RTP ──
    #[command(flatten)]
    pub rtp_args: RtpArgs,

    // ── Security ──
    #[command(flatten)]
    pub security_args: SecurityArgs,

    // ── Event execution ──
    #[command(flatten)]
    pub exec_args: EventExecArgs,

    // ── Network listeners ──
    #[command(flatten)]
    pub listener_args: ListenerArgs,

    // ── MCP (Model Context Protocol) ──
    #[command(flatten)]
    pub mcp_args: McpArgs,

    // ── HEP (Homer Encapsulation Protocol) ──
    #[command(flatten)]
    pub hep_args: HepArgs,

    // ── TLS / Decryption ──
    #[command(flatten)]
    pub tls_args: TlsArgs,

    // ── Privilege ──
    #[command(flatten)]
    pub privilege_args: PrivilegeArgs,

    // ── Resource limits ──
    #[command(flatten)]
    pub limits_args: LimitsArgs,

    // ── Token minting ──
    #[command(flatten)]
    pub token_args: TokenArgs,

    // ── vCon forwarder ──
    #[command(flatten)]
    pub vcon_forward_args: VconForwardArgs,

    // ── vCon fetcher ──
    #[command(flatten)]
    pub vcon_fetch_args: VconFetchArgs,

    // ── vCon archive ──
    #[command(flatten)]
    pub vcon_resign_args: VconResignArgs,

    // ── vCon audio by url ──
    #[command(flatten)]
    pub vcon_audio_fetch_args: VconAudioFetchArgs,

    // ── Config ──
    #[command(flatten)]
    pub config_args: ConfigArgs,

    // ── One-shot queries ──
    // Each group lives in its own file under `src/cli/` and declares its flags
    // to `normalize` and `validate` through `one_shots`, so a query flag is
    // added without editing this struct. See `docs/design/par5-cli-queries.md`.
    #[command(flatten)]
    pub aggregate_args: AggregateArgs,

    #[command(flatten)]
    pub call_query_args: CallQueryArgs,

    #[command(flatten)]
    pub file_job_args: FileJobArgs,

    #[command(flatten)]
    pub gate_args: GateArgs,

    /// One-shot declarations a unit test injects, so the registry plumbing in
    /// `normalize` and `validate` is proved before any real query flag exists.
    #[cfg(test)]
    #[arg(skip)]
    pub(crate) test_one_shots: Vec<OneShot>,

    // ── Positional ──
    /// BPF capture filter expression (trailing positional arguments), handed
    /// to libpcap as typed. Not the display filter (`--filter`). Replaces
    /// `[capture] bpf_filter`; applies to `-I` files as well as live capture.
    /// Options go before it: a word in it that starts with `-` and a letter
    /// is refused; quote the filter to pass one.
    #[arg(trailing_var_arg = true, value_name = "BPF_FILTER")]
    pub bpf_filter: Vec<String>,
}
/// Password flags for encrypted capture archives.
///
/// Every source an operator can put a password in, most preferred first. The
/// environment variable `SIPNAB_ARCHIVE_PASSWORD` and the systemd credential
/// `archive-password` are read too; neither is a flag. See
/// [`crate::capture::archive::password`].
#[derive(clap::Args, Debug, Clone, Default)]
pub struct ArchiveArgs {
    /// Read archive passwords from FILE, one per line, for encrypted ZIP
    /// members `-I` finds. Only the line ending is stripped: spaces are part
    /// of a password.
    ///
    /// A file you own must be private (`chmod 600`); sipnab refuses one that
    /// other users can read, the way ssh refuses a private key. A file another
    /// user owns, such as a Kubernetes secret mount, is accepted. Descriptor
    /// forms work: `/dev/fd/3`, or `<(pass show pcaps)`.
    ///
    /// Two sources are not flags: the environment variable
    /// `SIPNAB_ARCHIVE_PASSWORD` and the systemd credential `archive-password`
    /// (see ENVIRONMENT at the end of this help).
    #[arg(
        help_heading = "Archives",
        long = "archive-password-file",
        value_name = "FILE"
    )]
    pub archive_password_file: Option<std::path::PathBuf>,

    /// Run CMD and use the first line it prints as an archive password, like
    /// restic's `--password-command`. Run without a shell; its stderr passes
    /// through so a secret manager can prompt. A non-zero exit is an error,
    /// and its output is never shown.
    #[arg(
        help_heading = "Archives",
        long = "archive-password-command",
        value_name = "CMD"
    )]
    pub archive_password_command: Option<String>,

    /// Read an archive password from the first line of stdin, like
    /// `docker login --password-stdin`.
    #[arg(help_heading = "Archives", long = "archive-password-stdin")]
    pub archive_password_stdin: bool,

    /// An archive password on the command line. INSECURE: other local users
    /// can read it in `ps`, and it is saved in shell history, so sipnab warns
    /// on every use. Prefer --archive-password-stdin, --archive-password-file
    /// or --archive-password-command.
    #[arg(
        help_heading = "Archives",
        long = "archive-password",
        value_name = "PASSWORD"
    )]
    pub archive_password: Option<std::ffi::OsString>,

    /// Try archive passwords in this one encoding only: utf-8, cp437, cp850
    /// or cp1252. By default a non-ASCII password is also tried in NFC, NFD
    /// and those code pages, since ZIP never records which one its creator
    /// used.
    #[arg(
        help_heading = "Archives",
        long = "archive-password-encoding",
        value_name = "ENC",
        value_parser = parse_password_encoding
    )]
    pub archive_password_encoding: Option<String>,

    /// Never ask for an archive password on the terminal. Without it, a
    /// locked member no configured password opens is asked about on
    /// `/dev/tty` whenever there is one, whatever stdin is.
    #[arg(help_heading = "Archives", long = "no-password-prompt")]
    pub no_password_prompt: bool,
}

impl ArchiveArgs {
    /// Whether any archive password flag was given.
    #[must_use]
    pub fn any(&self) -> bool {
        self.archive_password_file.is_some()
            || self.archive_password_command.is_some()
            || self.archive_password_stdin
            || self.archive_password.is_some()
            || self.archive_password_encoding.is_some()
            || self.no_password_prompt
    }
}

/// Parse `--archive-password-encoding`, refusing a name sipnab cannot encode
/// into. Kept here, independent of the `archive` feature, so the flag's
/// contract is the same in every build.
fn parse_password_encoding(s: &str) -> Result<String, String> {
    let norm = s.to_ascii_lowercase().replace('_', "-");
    match norm.as_str() {
        "utf-8" | "utf8" | "cp437" | "ibm437" | "cp850" | "ibm850" | "cp1252" | "windows-1252" => {
            Ok(norm)
        }
        _ => Err(format!(
            "unknown password encoding '{s}'; use utf-8, cp437, cp850 or cp1252"
        )),
    }
}

/// Parse one `--drop-method` / `--only-method` name, refusing a method
/// sipnab does not know (any case is accepted and kept as typed).
fn parse_method_name(s: &str) -> Result<String, String> {
    if crate::sip::method::is_known_method(s) {
        Ok(s.to_string())
    } else {
        Err(format!(
            "unknown SIP method '{s}'; use one of {}",
            crate::sip::method::accepted_method_names()
        ))
    }
}

/// `Capture` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct CaptureArgs {
    /// Network interface to capture on.
    ///
    /// Omit it and sipnab picks a default, which differs by platform.
    ///
    /// ON LINUX: the "any" pseudo-device, capturing on ALL interfaces at once,
    /// loopback included. SIP proxies frequently talk to themselves over
    /// loopback, so capturing only eth0 would miss that traffic. Promiscuous
    /// mode does not apply to "any". Pass `-d any` to be explicit.
    ///
    /// ON MACOS/BSD: libpcap's default device, chosen from the routing table,
    /// falling back to the first non-loopback interface. That is ONE
    /// interface, not all of them, so name `-d` explicitly if you need another.
    ///
    /// Ignored when `-I` is given: `-I` reads a file and never opens an
    /// interface.
    #[arg(
        help_heading = "Capture",
        short = 'd',
        long = "device",
        value_name = "IFACE"
    )]
    pub device: Option<String>,

    /// Read packets from a capture file, directory, archive, or glob instead
    /// of live capture, and stored vCon containers as the SIP messages they
    /// hold. Repeatable.
    ///
    /// Files are read in the order their packets were captured, never by
    /// filename — `tcpdump -C -W` writes a ring buffer that wraps, so
    /// `tg.pcap7` can hold older traffic than `tg.pcap0`.
    ///
    /// A `.tar`, `.tgz` or `.tar.gz` is read like a directory: every capture
    /// inside joins the set, gzip-compressed members and archives nested in
    /// archives included, and every member that is not a capture is named
    /// with the reason. Layers are recognized by their bytes, not their names.
    ///
    /// A stored vCon container (a JSON file, such as one `--export-vcon`
    /// wrote) is read too: its SIP messages are rebuilt and analyzed, marked
    /// `origin=vcon`. A vCon stores no RTP, so no media is analyzed from it.
    /// A schema finding is reported and the container read anyway; one with
    /// no SIP sipnab can read is skipped with the reason.
    #[arg(
        help_heading = "Capture",
        short = 'I',
        long = "input",
        value_name = "FILE|DIR|GLOB",
        action = clap::ArgAction::Append
    )]
    pub input: Vec<String>,

    /// Drop SIP dialogs started by this method at ingest (repeatable, or a
    /// comma list; a standard SIP method or the extension method KDMQ,
    /// case-insensitive; another name is refused at startup). The decision
    /// is made ONCE
    /// per dialog (Call-ID), on the request that starts it: a dialog started
    /// by a listed method opens no dialog, takes no dialog number and every
    /// message of it (requests and replies) only counts in "dropped by
    /// method" (TUI status line, capture report). A dialog started by
    /// another method keeps EVERY message, whatever its method (ACK, BYE,
    /// re-INVITE or an in-dialog OPTIONS, for example). A message whose dialog start
    /// was never seen (capture began mid-call) is decided by its own method
    /// (a reply by its CSeq method). Unlike `--filter`, which hides, a
    /// dropped message is never kept in memory. Live capture, HEP and `-I`
    /// files alike. The most recent 65,536 refused dialogs are remembered;
    /// with `--cores N` the decision is made at the merge, as `--cores 1`
    /// makes it. Example: `--drop-method OPTIONS`, or `--drop-method KDMQ`
    /// on a Kamailio cluster node.
    #[arg(
        help_heading = "Capture",
        long = "drop-method",
        value_name = "METHOD",
        value_delimiter = ',',
        value_parser = parse_method_name,
        action = clap::ArgAction::Append
    )]
    pub drop_method: Vec<String>,

    /// Keep at ingest ONLY the SIP dialogs started by this method
    /// (repeatable, or a comma list; names as for `--drop-method`),
    /// decided once per
    /// dialog on its starting request exactly as `--drop-method` decides:
    /// with `--only-method INVITE` a call keeps every message (ACK, BYE,
    /// CANCEL, re-INVITE, UPDATE, INFO, in-dialog OPTIONS and every other
    /// in-dialog request, and all the replies), while dialogs started by any
    /// other method (REGISTER, OPTIONS, SUBSCRIBE, MESSAGE and the rest) are
    /// dropped whole (no dialog, no number, counted as dropped). With both
    /// flags a dialog is kept only when its starting method is in
    /// `--only-method` AND not in `--drop-method`.
    #[arg(
        help_heading = "Capture",
        long = "only-method",
        value_name = "METHOD",
        value_delimiter = ',',
        value_parser = parse_method_name,
        action = clap::ArgAction::Append
    )]
    pub only_method: Vec<String>,

    /// Descend into subdirectories when `-I` names a directory.
    ///
    /// Off by default: recursing silently can analyze several times the
    /// traffic you pointed at, and nothing in the output would say so.
    #[arg(help_heading = "Capture", long = "recursive")]
    pub recursive: bool,

    /// Read only files whose name matches this pattern when `-I` names a
    /// directory or an archive, e.g. `--input-name 'tg.pcap[0-4]'`.
    ///
    /// Matched against the filename alone, so it behaves the same at every
    /// depth under `--recursive`.
    #[arg(
        help_heading = "Capture",
        long = "input-name",
        value_name = "GLOB",
        requires = "input"
    )]
    pub input_name: Option<String>,

    /// Decrypt an encrypted vCon container (draft-ietf-vcon-vcon-core-05
    /// section 6.3) that `-I`, the MCP vCon tools or the REST vCon routes
    /// read, with the RSA private key in this PEM file, then verify its
    /// signature. The file must be readable by its owner only. Without it an
    /// encrypted container is refused. Overrides `[vcon_input] key`.
    #[arg(help_heading = "Capture", long = "vcon-key", value_name = "FILE")]
    pub vcon_key: Option<std::path::PathBuf>,

    /// Read a signed or encrypted vCon container only when its signing
    /// certificate chains, through the intermediates in its `x5c`, to a CA in
    /// this PEM file, each certificate within its validity period. `system`
    /// uses the host's CA bundle; write `./system` for a file of that name. An
    /// unsigned container is refused. Overrides `[vcon_input] signer_ca`.
    #[arg(
        help_heading = "Capture",
        long = "vcon-signer-ca",
        value_name = "FILE|system"
    )]
    pub vcon_signer_ca: Option<std::path::PathBuf>,

    /// Read a signed or encrypted vCon container only when its signing
    /// certificate has this SHA-256 fingerprint: 64 hex digits, plain or
    /// colon-separated, either case. An unsigned container is refused.
    /// Overrides `[vcon_input] signer_sha256`.
    #[arg(
        help_heading = "Capture",
        long = "vcon-signer-sha256",
        value_name = "HEX",
        value_parser = parse_signer_sha256
    )]
    pub vcon_signer_sha256: Option<String>,

    /// The signature algorithms that count, comma-separated: RS256, ES256,
    /// ML-DSA-44, ML-DSA-65, ML-DSA-87 (default: all). ML-DSA is post-quantum
    /// (FIPS 204). A signed vCon whose signature uses another one is refused,
    /// and so is a signing key of another one. Overrides
    /// `[signatures] algorithms`.
    #[arg(
        help_heading = "Capture",
        long = "signature-algorithms",
        value_name = "ALGS",
        value_delimiter = ','
    )]
    pub signature_algorithms: Option<Vec<crate::config::SignatureAlgorithm>>,

    /// Fetch the certificate chain of a signed vCon container that names it
    /// only by an `x5u` URL (draft-ietf-vcon-vcon-core-05 section 6.2.2), over
    /// https, trusting the server only when it chains to a CA in this PEM
    /// file; `system` uses the host's CA bundle. Without it such a container
    /// is refused and nothing is fetched. Overrides `[vcon_input] x5u_ca`.
    #[arg(
        help_heading = "Capture",
        long = "vcon-x5u-ca",
        value_name = "FILE|system"
    )]
    pub vcon_x5u_ca: Option<std::path::PathBuf>,

    /// Write captured packets to a pcap file.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(
        help_heading = "Capture",
        short = 'O',
        long = "output",
        value_name = "FILE"
    )]
    pub output: Option<String>,

    /// Write the packets of the chosen calls to a pcapng file, and no other
    /// packet: their SIP messages and their RTP and RTCP.
    ///
    /// Needs `-I`: sipnab reads the capture to its end, and then copies from
    /// it. `--filter`, `--problems` and the other diagnostic flags, `--since`
    /// and `--until` choose the calls; without them the file holds every call.
    /// A message that did not travel as one UDP packet (TCP, TLS, WebSocket,
    /// a fragmented one) is written as one rebuilt UDP packet, a decrypted one
    /// in clear. Implies --no-tui.
    #[arg(help_heading = "Capture", long = "save-calls", value_name = "FILE")]
    pub save_calls: Option<std::path::PathBuf>,

    /// Write each packet to the -O file as it arrives. Without it a packet
    /// is in the file within about a tenth of a second.
    #[arg(help_heading = "Capture", short = 'U', long = "packet-buffered")]
    pub packet_buffered: bool,

    /// Kernel capture buffer size in MiB (default 64). The ring libpcap fills
    /// and sipnab drains: raise it on busy links, lower it on small hosts or
    /// when capturing many interfaces at once (the cost is per device). See
    /// `docs/tuning-capture.md`. Accepts 1 and up.
    #[arg(
        help_heading = "Capture",
        short = 'B',
        long = "buffer",
        value_name = "MIB",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub buffer: Option<u32>,

    /// Size, in MiB, of the in-flight packet queue between capture and
    /// processing (default 64). sipnab converts it to a packet count at an
    /// assumed 2048 bytes per packet, kept between 10000 and 5000000 packets;
    /// a queued packet can be as large as the snapshot length. Overrides
    /// `[capture] buffer_budget_mb`.
    #[arg(help_heading = "Capture", long = "buffer-budget", value_name = "MIB")]
    pub buffer_budget: Option<u32>,

    /// Snapshot length for packet capture (bytes). Accepts 1 and up.
    #[arg(
        help_heading = "Capture",
        long,
        value_name = "BYTES",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub snaplen: Option<u32>,

    /// Named capture profile, which picks a `--snaplen` for you.
    ///
    /// `signaling` keeps every SIP header and drops the media payload — the
    /// saving that matters, because a large snaplen is paid on EVERY packet in
    /// the kernel copy and in ring occupancy, and that is what makes a busy
    /// server drop. `full` keeps the whole frame.
    ///
    /// A profile rather than a smaller default, because truncation is not
    /// free: it breaks `--retain-audio`, WAV export and Opus decode (they need
    /// RTP payload, not just headers) and degrades `-O` re-emit to truncated
    /// frames. Naming the trade is what makes it safe to offer.
    ///
    /// An explicit `--snaplen` wins over it.
    #[arg(
        help_heading = "Capture",
        long = "capture-profile",
        value_name = "PROFILE"
    )]
    pub capture_profile: Option<CaptureProfile>,

    /// Parse only the first N bytes of each packet. Caps what the
    /// SIP parser and matchers inspect, independent of the capture snaplen
    /// (`--snaplen`) and the display truncation (`--payload-limit`).
    #[arg(
        help_heading = "Capture",
        short = 'S',
        long = "limitlen",
        value_name = "BYTES",
        value_parser = parse_nonzero_usize
    )]
    pub limitlen: Option<usize>,

    /// Disable IP-fragment and TCP-segment reassembly; every packet is parsed
    /// standalone. Useful for pure single-packet
    /// UDP scanning where reassembly is only overhead.
    #[arg(help_heading = "Capture", long = "no-reassembly")]
    pub no_reassembly: bool,

    /// Quiet bad-parse packets: suppress the per-packet
    /// diagnostic emitted when a SIP-looking packet fails to parse. The packet
    /// is dropped either way; this only silences the "SIP parse error" notice
    /// on a noisy link. sipnab logs the notice at debug level, so it shows
    /// only with SIPNAB_LOG=debug.
    #[arg(help_heading = "Capture", short = 'x', long = "quiet-bad-parse")]
    pub quiet_bad_parse: bool,

    /// SIP port range to capture [default: 5060-5061].
    ///
    /// Signaling only — media is never gated, because RTP uses
    /// SDP-negotiated dynamic ports.
    ///
    /// The default is narrow, and SIP on other ports is ordinary: carriers and
    /// SBCs use 5070, 5080 and others routinely. Reading a file, SIP whose
    /// source and destination are both outside the range is skipped, and it
    /// then appears in no message count, no dialog, and no output format.
    /// sipnab counts what it skipped and says so, naming the busiest ports so
    /// there is something to widen to. Pass
    /// `--portrange 1-65535` to analyze everything the capture holds.
    ///
    /// Live capture also turns this into the BPF filter when no explicit
    /// filter is given, so there the kernel drops the traffic and nothing
    /// downstream — this counter included — can see it was there.
    ///
    /// HEP input and uprobe reads (--uprobe-tls, --uprobe-library) are never
    /// gated: their sender or probe already chose the SIP.
    //
    // An `Option` (not a clap default) so an explicit `--portrange 5060-5061`
    // still overrides a config-file range.
    #[arg(help_heading = "Capture", long, value_name = "RANGE")]
    pub portrange: Option<String>,

    /// Ports carrying SIP-over-WebSocket (RFC 7118), as one inclusive
    /// `START-END` range. Config: `[capture] ws_ports`.
    ///
    /// The shipped set — 80, 443, 8080, 8443 — is the browser's view of the
    /// web, not a deployment's. Kamailio, OpenSIPS and Janus each default to
    /// WSS on ports outside it, and behind a reverse proxy sipnab sees
    /// whichever port the proxy forwards to; on such a capture the entire
    /// WebRTC signaling leg is invisible. sipnab tallies the SIP-over-WebSocket
    /// it declined to unwrap and names the ports it was on.
    ///
    /// A range REPLACES the shipped set, exactly as `--portrange` replaces the
    /// default signaling ports; pass `--ws-portrange 1-65535` to unwrap
    /// wherever it appears.
    #[arg(help_heading = "Capture", long = "ws-portrange", value_name = "RANGE")]
    pub ws_portrange: Option<String>,

    /// Capture on the selected interfaces given as a comma-separated list to
    /// `-d` (e.g. `-d eth0,docker0 --multi-device`), opening one capture per
    /// interface. Without this flag, the zero-argument default already sniffs
    /// ALL interfaces via the "any" pseudo-device.
    #[arg(help_heading = "Capture", long)]
    pub multi_device: bool,

    /// Disable RTP capture and analysis.
    #[arg(help_heading = "Capture", long, overrides_with = "rtp")]
    pub no_rtp: bool,

    /// Capture and analyze RTP even when `[capture] no_rtp = true` says not
    /// to. The last of `--no-rtp` / `--rtp` typed wins.
    #[arg(help_heading = "Capture", long, overrides_with = "no_rtp")]
    pub rtp: bool,

    /// Do not put the interface into promiscuous mode. By default
    /// promiscuous mode is enabled for a named device (never for the "any"
    /// pseudo-device, which does not support it).
    #[arg(help_heading = "Capture", short = 'p', long = "no-promisc")]
    pub no_promisc: bool,

    /// Read the BPF capture filter from a file. Takes precedence over the
    /// positional filter and replaces `[capture] bpf_filter`; applies to `-I`
    /// files as well as live capture.
    #[arg(help_heading = "Capture", long, value_name = "FILE")]
    pub bpf_file: Option<String>,

    /// Also capture ALL traffic on the UDP tunnel ports, so SIP inside GTP-U,
    /// VXLAN or GENEVE reaches sipnab. Defaults to 2152,4789,6081 when given
    /// with no value; pass a comma-separated list for non-standard ports
    /// (e.g. `--capture-tunnels=8472` for Linux's pre-IANA VXLAN port).
    ///
    /// OFF by default because it is not a narrowing filter: BPF cannot walk a
    /// GTP-U extension-header chain to reach the inner port, so the only way
    /// to cover these is to take everything on the port. On a mobile core or a
    /// data-center fabric that is the entire user plane. Without it the
    /// auto-generated filter still sees VLAN/QinQ/PPPoE/MPLS-encapsulated SIP,
    /// which cost nothing to add. Ignored when you supply your own filter.
    #[arg(
        help_heading = "Capture",
        long,
        value_name = "PORTS",
        num_args = 0..=1,
        default_missing_value = crate::app::bootstrap::TUNNEL_PORTS_DEFAULT_LIST,
    )]
    pub capture_tunnels: Option<String>,

    /// Stop after receiving N packets. Counts every packet received from the
    /// capture source; for a HEP listener that includes packets later dropped
    /// by the source allowlist, rate limiter, or authentication.
    #[arg(
        help_heading = "Capture",
        short = 'n',
        long = "count",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub count: Option<u64>,

    /// Stop after capturing for this duration (e.g., "30s", "5m", "1h").
    #[arg(help_heading = "Capture", long, value_name = "DURATION")]
    pub duration: Option<String>,

    /// Autostop condition: "filesize:N" (N MiB of output) or "duration:N"
    /// (N seconds).
    ///
    /// `filesize` counts MEBIBYTES, the same unit `--split filesize` and
    /// `-B/--buffer` use, so `filesize:100` stops at what a file browser calls
    /// 100 MiB. Both `filesize` conditions counted decimal megabytes before
    /// and stopped 4.9 % early; a capture that stopped short looks exactly
    /// like one that stopped when asked, so nothing reported the difference.
    ///
    /// With `--split`, `filesize` counts the output of every split file
    /// together, the files `--split-keep` deleted included.
    ///
    /// In the TUI the limit stops the capture and closes `-O`, as it ends a
    /// `-N` run; the status line says which limit was reached, and the
    /// session stays open on the calls captured so far.
    #[arg(help_heading = "Capture", long, value_name = "CONDITION")]
    pub autostop: Option<String>,

    /// Split output files (e.g., "filesize:50" for 50 MiB chunks).
    #[arg(help_heading = "Capture", long, value_name = "CONDITION")]
    pub split: Option<String>,

    /// Keep only the newest N split files: sipnab DELETES the older ones as
    /// rotation creates new ones. Turns `-O` into a ring buffer.
    ///
    /// Off unless you pass it, and off at 0 — a capture is very often the only
    /// copy of the evidence, so nothing is deleted until you ask. Only files
    /// this run itself created and named are eligible; a file left by an
    /// earlier run, another tool, or you stays where it is however closely its
    /// name resembles a rotation. A run killed mid-capture leaves behind
    /// whatever it had not yet deleted, and the next run will not adopt it.
    ///
    /// Needs `--split`: without rotation there is nothing to delete, so a
    /// value above 0 without `--split` is refused (exit 2).
    #[arg(help_heading = "Capture", long, value_name = "N")]
    pub split_keep: Option<u32>,

    /// Stop the capture when free disk space under an output falls below
    /// SIZE (e.g. "2G", "500M"; binary units, 1G = 1024 MiB).
    ///
    /// sipnab watches the directory of `-O` (every `--split` file sits beside
    /// it), of `--mcp-audit-file`, `--tui-audit-file`, `--evidence-out` and
    /// of each vCon rule, before the capture opens and every 5 seconds. Below
    /// SIZE the run stops as a stop signal stops it, its outputs closed, and
    /// exits 4. Without the flag a directory under 1 GiB free gets one
    /// warning and the run goes on; `0` turns the check off.
    #[arg(
        help_heading = "Capture",
        long = "min-free-disk",
        value_name = "SIZE",
        value_parser = crate::disk_floor::parse_min_free_disk
    )]
    pub min_free_disk: Option<crate::disk_floor::MinFreeDisk>,

    /// Replay packets from a pcap file at original timing.
    #[arg(help_heading = "Capture", long)]
    pub replay: bool,

    /// Use pcapng format for output files.
    #[arg(help_heading = "Capture", long)]
    pub pcapng: bool,
}

/// `Mode` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct ModeArgs {
    /// Non-interactive mode (no TUI). Required for batch/output flags.
    #[arg(help_heading = "Mode", short = 'N', long = "no-tui")]
    pub no_tui: bool,

    /// Whether this run is non-interactive only because the build has no
    /// TUI: neither `-N` nor a flag that implies it was given. Not a flag.
    /// `Cli::normalize` sets it, and [`Cli::no_tui_build_notice`] reads it.
    #[arg(skip)]
    pub no_tui_by_build: bool,

    /// Show only calls: dialogs an INVITE started. The dialog outputs apply
    /// it, and the TUI opens with only INVITE checked in its filter dialog.
    /// Like --filter, it does not narrow what -O writes.
    #[arg(help_heading = "Mode", short = 'c', long = "calls-only")]
    pub calls_only: bool,

    /// Compatibility no-op.
    #[arg(help_heading = "Mode", short = 'r', hide = true)]
    pub _compat_r: bool,

    /// Decode telephone-event (DTMF) RTP payloads and log each event, with the
    /// digit VALUE masked as `x`.
    ///
    /// One `info` line per completed event carries everything an operator
    /// diagnoses with — that a digit arrived, its duration, its SSRC, its time —
    /// and withholds the value, because on live traffic those values are PINs,
    /// calling-card numbers, account numbers and card numbers. Pass
    /// `--dtmf-cleartext` to log the values themselves.
    ///
    /// The masked lines go to the log at `info`, so `-N` shows them and the TUI
    /// does not (TUI mode floors the level at `error` to protect the alternate
    /// screen). `--quiet` floors it at `warn` and hides them too. No report,
    /// JSON field or MCP tool carries the digits — only the count is retained.
    #[arg(help_heading = "Mode", short = 't', long = "telephone-event")]
    pub telephone_event: bool,

    /// Log decoded DTMF digit VALUES in cleartext, not masked. Off by default.
    ///
    /// This publishes the caller's keypresses. After answer, DTMF digits are
    /// routinely voicemail PINs, calling-card numbers, account numbers and
    /// credit-card numbers with their CVVs, and they arrive in the clear no
    /// matter how the signaling was protected. Everyone who can read this
    /// run's log can read them: the terminal, the redirected file, journald,
    /// and whatever log aggregator ships them onward.
    ///
    /// Needs `-t` (it only affects what `-t` decodes) and `SIPNAB_LOG=debug`:
    /// the cleartext line is emitted at `debug`, one level below the masked
    /// `info` line, so it never appears in a default-level log. The masked line
    /// is still emitted, so nothing is lost by leaving this off.
    #[arg(help_heading = "Mode", long = "dtmf-cleartext")]
    pub dtmf_cleartext: bool,

    /// Suppress informational output; only show results.
    #[arg(help_heading = "Mode", short = 'q', long = "quiet")]
    pub quiet: bool,
}

/// `Name resolution` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct NameResolutionArgs {
    /// Resolve IP addresses to names for display (manual mappings + hosts).
    /// Sets the TUI's initial name-resolution mode; press `n` to cycle it
    /// (Off / Static / DNS).
    #[arg(
        help_heading = "Name resolution",
        long = "resolve",
        overrides_with = "no_resolve"
    )]
    pub resolve: bool,

    /// Show addresses, not names, whatever else would turn name resolution
    /// on (`[names] enabled`, `--names`, `--reverse-dns`, a hosts file). The
    /// last of `--resolve` / `--no-resolve` typed wins.
    #[arg(
        help_heading = "Name resolution",
        long = "no-resolve",
        overrides_with = "resolve"
    )]
    pub no_resolve: bool,

    /// Also use reverse DNS (PTR) lookups for name resolution. Implies
    /// `--resolve`. Off by default (it emits DNS queries for captured IPs).
    #[arg(
        help_heading = "Name resolution",
        long = "reverse-dns",
        overrides_with = "no_reverse_dns"
    )]
    pub reverse_dns: bool,

    /// Do not make reverse-DNS lookups even when `[names] reverse_dns =
    /// true`. The last of `--reverse-dns` / `--no-reverse-dns` typed wins.
    #[arg(
        help_heading = "Name resolution",
        long = "no-reverse-dns",
        overrides_with = "reverse_dns"
    )]
    pub no_reverse_dns: bool,

    /// Reverse-DNS results held at once (default 4096). Config:
    /// `[names] dns_cache_entries`.
    ///
    /// Past the cap the oldest entry is evicted, so a capture touching more
    /// hosts than this — a carrier edge, a peering point, or any long
    /// `--reverse-dns` window — keeps re-looking-up addresses it already
    /// resolved. Nothing reports that: a dropped lookup only shows as an
    /// address displayed unresolved, so the symptom is names that flicker.
    /// The worker queue's depth follows this figure rather than being set
    /// separately.
    #[arg(
        help_heading = "Name resolution",
        long = "dns-cache-entries",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub dns_cache_entries: Option<u64>,

    /// Load IP -> name mappings from an `/etc/hosts`-format file. Repeatable.
    #[arg(help_heading = "Name resolution", long = "names", value_name = "FILE")]
    pub names: Vec<String>,

    /// Default From/To column display mode in the TUI. Cycled at runtime with
    /// the `u` key. Overrides the `[display] from_to` config value.
    #[arg(
        help_heading = "Name resolution",
        long = "from-to-mode",
        value_enum,
        value_name = "MODE"
    )]
    pub from_to_mode: Option<FromToModeArg>,

    /// Write a copy of the input pcapng (`-I`) to this path with all decryption
    /// secrets (DSBs) removed, then exit. The input is never modified.
    ///
    /// `-I` must resolve to exactly ONE capture. A directory or glob naming a
    /// single file is fine; a set is refused, because this flag names one
    /// output path and a set has nowhere to go. Stripping only the first would
    /// hand over the rest with their keys intact while reporting success.
    ///
    /// On success it prints one line on stderr, whatever the log level: how
    /// many Decryption Secrets Blocks it removed, counted by kind, and the
    /// path it wrote.
    #[arg(
        help_heading = "Name resolution",
        long = "strip-secrets",
        value_name = "OUTPUT"
    )]
    pub strip_secrets: Option<String>,

    /// Resolve a frame pointer emitted by a previous run and print that frame,
    /// then exit. Takes `<source>#<ordinal>` or `<source>#<ordinal>@<digest>`,
    /// the form carried by the `frame` field of `--json-dialogs`, `--report`,
    /// the REST API and MCP.
    ///
    /// With a digest, the frame's bytes are checked against it: a capture that
    /// was rotated, truncated or recompressed since the pointer was made is
    /// REFUSED rather than answered with whatever now sits at that position.
    /// Without one — the form a human types — the frame is printed and marked
    /// UNVERIFIED, because there is nothing to check it against.
    #[arg(
        help_heading = "Name resolution",
        long = "show-frame",
        value_name = "POINTER"
    )]
    pub show_frame: Option<String>,

    /// Operator notes: a JSON Lines file, one
    /// `{"frame": "<pointer>", "note": "<text>"}` per line, the pointer taken
    /// from the `frame` field of `--json`. With `--write-annotated`, the notes
    /// to write into the copy. In the TUI, the session's notes file: loaded at
    /// start when it exists, and where the save dialog's NOTES format writes.
    ///
    /// A note is a person's text, never analysis. sipnab writes it into a
    /// pcapng packet comment and never reads a comment back. A note over 4096
    /// bytes, or holding a control character, an SDES `inline:` key, a TLS
    /// key-log line or a digest `response=` value, is refused, and one bad
    /// line refuses the whole file.
    #[arg(help_heading = "Operator notes", long = "notes", value_name = "FILE")]
    pub notes: Option<String>,

    /// Write a pcapng copy of the one capture `-I` names to this path, with
    /// each note from `--notes` as a packet comment on the frame it names, then
    /// exit. The input is never modified.
    ///
    /// Every note must name its frame WITH a digest, and the frame's bytes must
    /// still match it: a capture that changed since the note was written is
    /// refused, and no file is written. The copy carries the original frames
    /// byte for byte and drops decryption secrets, name resolution blocks and
    /// the input's own comments; its section comment says so.
    #[arg(
        help_heading = "Operator notes",
        long = "write-annotated",
        value_name = "OUTPUT",
        requires = "notes"
    )]
    pub write_annotated: Option<String>,
}

/// `Matching` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct MatchingArgs {
    /// SIP payload match-expression (the positional match
    /// expression). A regex tested against the whole raw SIP message; once any
    /// message in a dialog matches, every later message of that dialog is shown
    /// too (dialog-following). In the TUI, the call list holds only dialogs one
    /// of whose messages matched. Honors -i/-v/-w/--single-line. Separate from
    /// the trailing BPF filter positional.
    #[arg(
        help_heading = "Matching",
        short = 'e',
        long = "match",
        value_name = "PATTERN"
    )]
    pub match_expr: Option<String>,

    /// Case-insensitive matching for header filters and patterns.
    #[arg(help_heading = "Matching", short = 'i', long = "ignore-case")]
    pub ignore_case: bool,

    /// Invert the match: show messages that do NOT match.
    #[arg(help_heading = "Matching", short = 'v', long = "invert")]
    pub invert: bool,

    /// Match whole words only.
    #[arg(help_heading = "Matching", short = 'w', long = "word")]
    pub word: bool,

    /// Prevent '.' from matching newlines in payload regexes.
    #[arg(help_heading = "Matching", long)]
    pub single_line: bool,

    /// Filter by SIP From header (regex pattern).
    #[arg(help_heading = "Matching", long, value_name = "PATTERN")]
    pub from: Option<String>,

    /// Filter by SIP To header (regex pattern).
    #[arg(help_heading = "Matching", long, value_name = "PATTERN")]
    pub to: Option<String>,

    /// Filter by SIP Contact header (regex pattern).
    #[arg(help_heading = "Matching", long, value_name = "PATTERN")]
    pub contact: Option<String>,

    /// Filter by User-Agent header (regex pattern).
    #[arg(help_heading = "Matching", long, value_name = "PATTERN")]
    pub ua: Option<String>,

    /// Filter DSL expression OR a diagnostic alias. Accepts full
    /// expressions (e.g. "method == 'INVITE' and rtp.mos < 3.5") and
    /// alias names like "problems" or "codec-asym" — see
    /// docs/filter-dsl.md.
    #[arg(help_heading = "Matching", long, value_name = "EXPR")]
    pub filter: Option<String>,

    /// Keep only dialogs whose first message is at or after this RFC 3339
    /// instant (e.g. 2026-10-09T10:00:00Z). The window is half-open
    /// [--since, --until), the one REST /v1/dialogs spells after/before and
    /// the MCP search_by_time tool spells start/end. ANDed with --filter;
    /// needs -N.
    #[arg(
        help_heading = "Matching",
        long,
        value_name = "RFC3339",
        value_parser = parse_time_bound
    )]
    pub since: Option<chrono::DateTime<chrono::Utc>>,

    /// Keep only dialogs whose first message is BEFORE this RFC 3339 instant;
    /// a dialog at exactly --until belongs to the next window. Must be after
    /// --since. ANDed with --filter; needs -N.
    #[arg(
        help_heading = "Matching",
        long,
        value_name = "RFC3339",
        value_parser = parse_time_bound
    )]
    pub until: Option<chrono::DateTime<chrono::Utc>>,
}

/// Parse a `--since`/`--until` value through the one parser every surface
/// reads a time bound with.
fn parse_time_bound(s: &str) -> Result<chrono::DateTime<chrono::Utc>, String> {
    crate::cursor::parse_instant(s)
}

/// `Diagnostic aliases` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct DiagnosticAliasArgs {
    /// Show calls with detected problems (retransmits, timeouts, errors). With
    /// --report, the report says why each call is listed.
    #[arg(help_heading = "Diagnostic aliases", long)]
    pub problems: bool,

    /// Show calls whose post-dial delay is over 11 seconds by default. Change
    /// it with --pdd-threshold or `[diagnosis] post_dial_delay_secs`.
    #[arg(help_heading = "Diagnostic aliases", long)]
    pub slow_setup: bool,

    /// Show completed calls shorter than 3 seconds by default. Change it with
    /// --fraud-short-call or `[security] fraud_short_call_secs`.
    #[arg(help_heading = "Diagnostic aliases", long)]
    pub short_calls: bool,

    /// Show calls with potential one-way audio issues.
    #[arg(help_heading = "Diagnostic aliases", long)]
    pub one_way: bool,

    /// Show calls whose RTP arrived from an address no SDP in the dialog
    /// advertised — the signature of a NAT rewriting the media source.
    #[arg(help_heading = "Diagnostic aliases", long)]
    pub nat_issues: bool,
}

/// `Output` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct OutputArgs {
    /// sngrep mode: the TUI takes sngrep's keys and colors.
    ///
    /// On the call list, call flow, raw message and message compare screens
    /// every sngrep key does what it does in sngrep; the sipnab commands whose
    /// keys sngrep uses move to free keys, listed at the top of the F1 help
    /// with the sngrep keys sipnab has no equivalent for. Off, the TUI is
    /// unchanged. Also `[display] sngrep_mode = true`.
    #[arg(help_heading = "Output", long, overrides_with = "no_sngrep_mode")]
    pub sngrep_mode: bool,

    /// sipnab's own keys and colors even when `[display] sngrep_mode = true`.
    /// The last of `--sngrep-mode` / `--no-sngrep-mode` typed wins.
    #[arg(help_heading = "Output", long, overrides_with = "sngrep_mode")]
    pub no_sngrep_mode: bool,

    /// Output NDJSON: one JSON object per SIP message, pipeable to jq.
    /// Schema in docs/output-formats.md.
    #[arg(help_heading = "Output", long)]
    pub json: bool,

    /// Output results as pretty-printed JSON.
    #[arg(help_heading = "Output", long)]
    pub json_pretty: bool,

    /// Output NDJSON: one JSON object per DIALOG, emitted after capture.
    ///
    /// `--json` is per message; this is per call. Use it when the question is
    /// "which calls failed and why" rather than "what did the wire carry" —
    /// the per-message stream makes you join `status_code` back to `call_id`
    /// yourself, and a filter like `state == 'Failed'` selects dialogs while
    /// `--json` then emits every message of them, provisional responses
    /// included. Same object the REST API returns per dialog, one line each.
    #[arg(help_heading = "Output", long)]
    pub json_dialogs: bool,

    /// Load a WASM plugin that adds its own dialog detections. Repeatable.
    ///
    /// A plugin is a sandboxed pure function from one dialog to zero or more
    /// findings, which then render beside the built-in ones. It runs with no
    /// imports at all — no filesystem, no network, no clock — so it cannot
    /// reach anything outside the bytes it is handed.
    ///
    /// Loading a plugin is still a trust decision: it sees the dialog's
    /// headers, credentials included, and can copy them into a finding that
    /// prints. Treat a `.wasm` the way you would treat a patch.
    ///
    /// See `docs/design/wasm-plugin-api.md` for the ABI and a worked example.
    #[cfg(feature = "plugins")]
    #[arg(help_heading = "Output", long, value_name = "PATH")]
    pub plugin: Vec<std::path::PathBuf>,

    /// Generate a summary report after capture completes.
    ///
    /// When the inputs include stored vCon containers, the report adds one
    /// row per container, read or skipped with the reason, and their totals;
    /// with --json or --json-pretty, as one JSON object under the key
    /// `sipnab_vcon_containers`.
    #[arg(help_heading = "Output", long)]
    pub report: bool,

    /// Report the STUN and TURN activity in the capture, with what it achieved.
    ///
    /// One row per transaction — Binding, Allocate, Refresh, ChannelBind and
    /// the rest — naming the method, how many requests it took, whether
    /// anything answered, and the reflexive or relayed address the server
    /// reported back. The row that matters is the unanswered one: a client
    /// whose Binding Request draws no reply never learns its public address,
    /// so it advertises the private one in its SDP and the media never
    /// arrives.
    ///
    /// TURN adds an allocations section when a relay is in the capture, with
    /// the lifetime that decides when each one lapses — a relay torn down
    /// mid-call takes the media with it and no SIP message says so.
    ///
    /// Silent when the capture holds no STUN and no TURN.
    #[arg(help_heading = "Output", long)]
    pub stun: bool,

    /// Output NDJSON: one JSON object per STUN/TURN transaction and per TURN
    /// allocation, emitted after capture. Each carries a `record` field naming
    /// which of the two it is. The machine-readable form of `--stun`.
    #[arg(help_heading = "Output", long)]
    pub json_stun: bool,

    /// Analyze the capture and print every problem in it, worst first.
    ///
    /// One ranked list instead of one dialog at a time: one-way audio, media
    /// that never arrived, an SDP address STUN contradicts, ICMP saying the
    /// destination was unreachable, failed and unacknowledged calls, codec and
    /// framing asymmetry — everything sipnab already diagnoses, aggregated by
    /// kind, counted exactly, and evidenced with Call-IDs, addresses,
    /// timestamps and packet counts.
    ///
    /// Also reports what sipnab did NOT read — frames that failed to decode,
    /// SIP a port gate discarded, records a retention cap dropped — at the top
    /// of the list, because those make every count below them a floor. A
    /// capture that could not be read is never reported as a clean one.
    ///
    /// Prints a single honest line when there is nothing to report.
    #[arg(help_heading = "Output", long)]
    pub analyze: bool,

    /// Output the `--analyze` result as one JSON object, emitted after
    /// capture.
    ///
    /// One object rather than one line per finding: the frames read and the
    /// dialogs examined are properties of the run and not of any finding, and
    /// a clean capture must still serialize to something that states them.
    #[arg(help_heading = "Output", long)]
    pub json_analyze: bool,

    /// Output the `--analyze` result RFC 7951-encoded, emitted after capture.
    ///
    /// The same analysis as `--json-analyze`, written as a document that
    /// validates against the `sipnab-diagnosis` YANG module
    /// (`--print-yang-module`): one namespace-qualified top-level member,
    /// 64-bit integers as strings, hyphenated names, and an explicit `rank`
    /// in place of array order. Computed once with the other two forms when
    /// they are asked for together, so all three describe one analysis.
    #[arg(help_heading = "Output", long)]
    pub yang_analyze: bool,

    /// Print the `sipnab-diagnosis` YANG module and exit.
    ///
    /// The YANG 1.1 module the RFC 7951 export of the capture analysis
    /// validates against, byte for byte the file committed under `yang/`.
    /// Hand it to `yanglint` or `pyang` with an export. Needs no capture, no
    /// config and no privileges.
    #[arg(help_heading = "Output", long)]
    pub print_yang_module: bool,

    /// Generate a detailed report for a specific Call-ID.
    #[arg(help_heading = "Output", long, value_name = "CALL-ID")]
    pub call_report: Option<String>,

    /// Export one dialog, named by Call-ID, as a vCon container
    /// (`draft-ietf-vcon-vcon-core`).
    ///
    /// What sipnab writes is an OBSERVER vCon, and the container says so in its
    /// own parties. sipnab watched packets go past a tap: it did not place the
    /// call, record it, or obtain anyone's permission to keep it. So nothing
    /// here carries a signature, and this container never points at media held
    /// elsewhere. (A `[[vcon.rule]]` with `audio = "url"` does: it writes the
    /// WAV beside the container for the operator's storage to serve, and names
    /// it by URL.) A party's `name`
    /// is the `From` or `To` display name when the wire carried one, never
    /// the URI's user part, and every party carries `validation: "none"`: a
    /// `From` header is what the sender chose to write, not an identity anyone
    /// established.
    ///
    /// Audio this run RETAINED travels INSIDE the container, as a `recording`
    /// Dialog Object holding the WAV inline with a `sha512` `content_hash`. It
    /// is not a recording: sipnab reconstructed it from a mirror port, and the
    /// note the exported file carries travels with it saying so. Above a
    /// measured budget the media is REFUSED out loud rather than dropped —
    /// `capture_completeness.media` says which of carried, refused-over-budget,
    /// none-decodable, not-considered, withheld-by-redaction or referenced (a
    /// `url` rule's) applies, so an absent `recording` never has to be read as
    /// a call with no audio.
    ///
    /// It also carries what THIS capture missed: frames no decoder could read,
    /// SIP a port gate discarded, messages a retention cap evicted. vCon has no
    /// field meaning "this record is incomplete" — `dialog.type: "incomplete"`
    /// says the CALL did not complete, which is an accusation against the
    /// traffic rather than a limit of the tap — so the caveat travels in the
    /// analysis object and in a `sipnab-capture-completeness` attachment, both
    /// built from one value so the two cannot contradict each other.
    ///
    /// Goes to stdout unless `--vcon-out` names a file. Implies `-N` for the
    /// reason `--call-report` does: a container written into a TUI's alternate
    /// screen reaches nobody, and the run still exits 0.
    ///
    /// On a live capture the container is written when that call ends, about
    /// ten seconds after its last message, and a stopped live run writes
    /// nothing. With `-I` it is written at the end of the run.
    ///
    /// Needs the `vcon` Cargo feature, which is in `full` and not in the
    /// default set. A build without it refuses the flag by name instead of
    /// exporting nothing; `sipnab --version` lists what this binary carries.
    #[arg(help_heading = "Output", long = "export-vcon", value_name = "CALL-ID")]
    pub export_vcon: Option<String>,

    /// Emit a vCon for every dialog matching this filter expression.
    ///
    /// The expression is the language `--filter` already speaks, unchanged:
    /// see `docs/filter-dsl.md`. Reusing it rather than growing a flag per
    /// policy is deliberate. `--export-vcon-failed` and its successors would
    /// enumerate the cases somebody thought of, and the case nobody thought of
    /// is the one an operator needs at three in the morning.
    ///
    /// Conditional emission produces one container per matching dialog, which
    /// is why this pairs with `--export-vcon-dir` rather than `--vcon-out`.
    ///
    /// On a live capture each matching call's container is written while the
    /// capture runs, about ten seconds after the call ends, and a stopped live
    /// run writes nothing more. With `-I` every container is written at the
    /// end of the run.
    #[arg(
        help_heading = "Output",
        long = "export-vcon-when",
        value_name = "EXPR",
        conflicts_with = "export_vcon",
        requires = "export_vcon_dir"
    )]
    pub export_vcon_when: Option<String>,

    /// Directory for the containers `--export-vcon-when` produces.
    #[arg(
        help_heading = "Output",
        long = "export-vcon-dir",
        value_name = "DIR",
        requires = "export_vcon_when"
    )]
    pub export_vcon_dir: Option<std::path::PathBuf>,

    /// Largest inline media body a vCon may carry, in MiB.
    ///
    /// Default 5 MiB, and that number is MEASURED rather than chosen: one
    /// probed vCon store answered HTTP 204 for a ~12 MB container, wrote it to
    /// Postgres, and had its file spool refuse the payload — with neither
    /// transport reporting the partial write. The default protects a producer
    /// from being told "accepted" while a backend drops the audio.
    ///
    /// It is a property of that CONSUMER, not of the format, and that consumer
    /// publishes no per-container cap. Raise it when you know what reads your
    /// containers. `0` refuses every inline body, which says "never inline
    /// media" without turning the exporter off; the refusal is still stated in
    /// the completeness caveat rather than passing as a call with no audio.
    ///
    /// Applies to every door that builds a container — batch export, the REST
    /// server and the MCP server all read this one value, so the same call
    /// exported two ways cannot come back carrying audio in one container and
    /// a refusal in the other.
    #[arg(
        help_heading = "Output",
        long = "vcon-max-inline-media",
        value_name = "MIB"
    )]
    pub vcon_max_inline_media: Option<usize>,

    /// Suppress content for any dialog carrying this header.
    ///
    /// No default. sipnab ships no opinion about which header your switches
    /// emit, and a built-in guess would either miss yours or silently match
    /// one you did not mean. Without this flag the feature is inert.
    ///
    /// PRESENCE suppresses and the value plays no part. A rule keyed on a
    /// value raises the question of what an unrecognized value means, and the
    /// only safe answer to "I do not understand this deny flag" is to deny.
    ///
    /// Matched case-insensitively, because SIP header names are
    /// case-insensitive on the wire ([RFC 3261 section 7.3.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.3.1)) and a filter
    /// keyed on exact case is one an ordinary peer walks through.
    ///
    /// DENY ONLY. A header asking sipnab to RECORD is an assertion by whoever
    /// sent the request, and this tool already refuses that class of claim --
    /// every vCon party it emits carries `validation: "none"`. Acting on such
    /// an assertion to be more conservative costs at worst a container nobody
    /// kept. Acting on one to retain content would hand the retention decision
    /// to anyone who can set a header.
    #[arg(
        help_heading = "Output",
        long = "content-deny-header",
        value_name = "NAME"
    )]
    pub content_deny_header: Option<String>,

    /// Write an identity-only container for each dialog the deny header
    /// suppressed.
    ///
    /// Off by default, and that default is the conservative one: a denied
    /// dialog produces no container at all, so nothing about the call leaves
    /// this process. Note that `--content-deny-header` is documented as
    /// suppressing CONTENT and in fact suppresses the whole dialog — this flag
    /// is what makes the narrower reading available.
    ///
    /// Turn it on when a consumer needs to know a call happened and was
    /// deliberately withheld. The container carries the dialog's identity and
    /// a `redacted_from` object
    /// ([draft-ietf-vcon-vcon-core-05 section 4.1.8](https://datatracker.ietf.org/doc/html/draft-ietf-vcon-vcon-core-05#section-4.1.8))
    /// saying content was withheld with no unredacted instance to point at. It
    /// carries no message trace, no media and no bodies.
    ///
    /// The trade is explicit: a tombstone reveals that the call EXISTED. If
    /// the header means "this call must leave no trace", leave this off.
    #[arg(
        help_heading = "Output",
        long = "content-deny-tombstone",
        requires = "content_deny_header"
    )]
    pub content_deny_tombstone: bool,

    /// Print a SHA-256 of every container written, in `sha256sum` format.
    ///
    /// Deliberately NOT a signature, and deliberately not inside the
    /// container. A signature over the bytes sipnab emits cannot verify
    /// against the object a store holds, because a conserver adds fields on
    /// ingest — so a signature would fail for the ordinary reason and tell an
    /// operator nothing. The same argument rules out SCITT-style transparency
    /// claims here.
    ///
    /// A digest is a smaller and honest claim: this is what sipnab wrote, at
    /// this path, at this moment. It says nothing about the conversation and
    /// nothing about what a store did afterwards. What it buys is a way to
    /// bind an emission to a store's own ledger entry out of band — an
    /// operator who kept these lines can answer "is the container you have the
    /// one we sent?" without trusting either side's metadata.
    ///
    /// The format is `sha256sum`'s, so `sipnab -N -I capture.pcap
    /// --export-vcon-when "state == 'Failed'" --export-vcon-dir ./vcons
    /// --vcon-digest > SHA256SUMS` and a later `sha256sum -c SHA256SUMS` both
    /// work with no glue. It implies `--no-cli-print`, so no message line
    /// shares stdout with the digests.
    #[arg(help_heading = "Output", long = "vcon-digest")]
    pub vcon_digest: bool,

    /// Write the `--export-vcon` container to this path instead of stdout.
    ///
    /// A flag of its own rather than a second value packed onto `--export-vcon`:
    /// a Call-ID is an arbitrary string the caller's UA chose, and it routinely
    /// contains whatever separator a packed spelling would have to reserve.
    ///
    /// A write that fails is reported and exits non-zero rather than being
    /// swallowed. An operator who believes a container reached the disk and
    /// finds nothing there later has lost the capture it described as well.
    #[arg(
        help_heading = "Output",
        long = "vcon-out",
        value_name = "PATH",
        requires = "export_vcon"
    )]
    pub vcon_out: Option<std::path::PathBuf>,

    /// Redact identities, addresses and hostnames in exported containers.
    ///
    /// Only what sipnab knows to be free of identity stays, such as methods,
    /// status codes, times and codecs. docs/vcon.md, "What redaction keeps",
    /// is the list.
    ///
    /// A container of syntax 0.5.0, the default, takes each value out as
    /// draft-ietf-vcon-vcon-core-05 section 4.1.16 asks: a reference
    /// `__REDACTED_REF_n` stands in its place, and `redacted_strings` gives
    /// the reference its type (`CONTACT_INFO`, `LOC_INFO` or `UNSPECIFIED`)
    /// with no original. One string is one reference throughout the
    /// container, and no reference joins two containers. Section 5.4 does
    /// not recommend the keyed pseudonyms below.
    ///
    /// A container of the deprecated syntax 0.4.0 is pseudonymized, as
    /// before. Every identity becomes a keyed token that is equal when the
    /// original was equal (two numbers of fewer than seven digits, such as
    /// extensions, can share a token), and every address goes through a
    /// prefix-preserving map, so "these forty failures came from one
    /// subscriber" and "the media went to a subnet the SDP never advertised"
    /// are both still answerable on the output. Masking would answer neither,
    /// which is why a capture tool that masks has thrown away the reason it
    /// captured.
    ///
    /// Some things are removed rather than tokenized, because no pseudonym of
    /// them carries any diagnostic value: digest credentials (a `nonce` and
    /// `response` pair is an offline attack against the subscriber's password,
    /// not a privacy nit), the keys in an SDP body, message bodies and audio.
    ///
    /// Affects the SERIALIZED container only. The TUI, the reports, the
    /// answers of --api and --mcp and every in-process analysis keep the real
    /// values, so a redacted export and a live triage session read the same
    /// capture.
    #[arg(help_heading = "Output", long = "redact")]
    pub redact: bool,

    /// Read the redaction secret from this file instead of drawing a fresh one.
    ///
    /// The key makes the pseudonyms of a 0.4.0 container, and the uuid and
    /// the file name of every redacted container; a 0.5.0 container holds
    /// references, which no key changes.
    ///
    /// Without it every run draws its own key, which is the safe default: the
    /// tokens cannot be joined against any other export and nothing anywhere
    /// can reverse them. Supply a file when tokens have to stay stable — the
    /// same subscriber reading the same across yesterday's containers and
    /// today's, or across two capture hosts — and understand what that buys the
    /// holder of the file.
    ///
    /// The whole file is the secret, trailing newline included, so a key
    /// generated with `head -c 32 /dev/urandom > key` and one written by hand
    /// both work and neither is silently truncated. A file of fewer than 16
    /// bytes is refused, because a key somebody can guess protects nothing.
    #[arg(
        help_heading = "Output",
        long = "redact-key-file",
        value_name = "FILE",
        requires = "redact"
    )]
    pub redact_key_file: Option<std::path::PathBuf>,

    /// Keep this many leading digits of a number verbatim.
    ///
    /// Zero by default, and the default is an argument rather than an
    /// oversight: every retained digit is a digit of a real subscriber number
    /// published in the clear, and sipnab has no basis for choosing how many.
    /// A country code is one to three digits, an NANP area code is three, and a
    /// national destination code is anything — so nothing is kept until an
    /// operator decides that route or NPA analysis is worth those digits.
    #[arg(
        help_heading = "Output",
        long = "redact-keep-prefix",
        value_name = "N",
        requires = "redact"
    )]
    pub redact_keep_prefix: Option<usize>,

    /// Write the token-to-original table to this file, mode 0600.
    ///
    /// A reference of a 0.5.0 container is a row `<uuid>/__REDACTED_REF_n`,
    /// since each container numbers its own; a pseudonym is a row of its
    /// own token.
    ///
    /// The reversal of every pseudonym the run produced, so it is exactly as
    /// sensitive as the capture it came from and is created with an explicit
    /// owner-only mode rather than whatever the umask happens to be. sipnab
    /// refuses to write over an existing file: that file may be the map for
    /// containers already sent somewhere.
    #[arg(
        help_heading = "Output",
        long = "redact-map",
        value_name = "FILE",
        requires = "redact"
    )]
    pub redact_map: Option<std::path::PathBuf>,

    /// Format report output as Markdown.
    #[arg(help_heading = "Output", long)]
    pub markdown: bool,

    /// Include hex dump of SIP payloads.
    #[arg(help_heading = "Output", long)]
    pub hexdump: bool,

    /// Show delta time between consecutive messages.
    #[arg(help_heading = "Output", long, overrides_with = "no_delta_time")]
    pub delta_time: bool,

    /// Show absolute times even when `[display] delta_time = true`. The last
    /// of `--delta-time` / `--no-delta-time` typed wins.
    #[arg(help_heading = "Output", long, overrides_with = "delta_time")]
    pub no_delta_time: bool,

    /// Show N messages after each match (like grep -A).
    #[arg(help_heading = "Output", short = 'A', long = "after", value_name = "N")]
    pub after: Option<usize>,

    /// Show the full header block of messages that have no body, such as most
    /// responses and OPTIONS, REGISTER, ACK and BYE requests. Without this,
    /// bodyless messages show only their one-line summary; messages that
    /// carry a body always show their full detail.
    #[arg(help_heading = "Output", long, visible_alias = "full")]
    pub show_empty: bool,

    /// Annotate the transport tag with the IANA IP protocol number, e.g.
    /// `UDP(17)` / `TCP(6)`. `-N` itself is `--no-tui` here, so
    /// this flag is long-only. TLS/WS report their TCP carrier's number (6).
    #[arg(help_heading = "Output", long = "proto-number")]
    pub proto_number: bool,

    /// Flush output after each line (useful for piping).
    #[arg(help_heading = "Output", long)]
    pub line_buffer: bool,

    /// Color output mode (default `auto`).
    ///
    /// Accepts only `auto`, `always`, or `never`; any other value is rejected
    /// at parse time (rather than silently falling back to `auto` downstream).
    //
    // Deliberately has NO clap `default_value`, for the reason given on
    // `--mcp-max-rows`: a default fills this field whether or not the operator
    // typed the flag, so "not given" and "given the default" become
    // indistinguishable and `[display] color` has nothing to override. That is
    // exactly why that key was silently ignored. The default lives in
    // [`Cli::DEFAULT_COLOR`] and is applied by [`Cli::color_mode`].
    #[arg(
        help_heading = "Output",
        long,
        value_name = "WHEN",
        value_parser = clap::builder::PossibleValuesParser::new(crate::config::COLOR_MODES)
    )]
    pub color: Option<String>,

    /// Maximum payload bytes to display.
    #[arg(help_heading = "Output", long, value_name = "BYTES")]
    pub payload_limit: Option<usize>,

    /// Dump raw SIP message text.
    #[arg(help_heading = "Output", short = 'T', long = "text-dump")]
    pub text_dump: bool,

    /// Suppress the per-message stream (reports still print). Combine
    /// with --report or --call-report for summary-only output:
    /// `sipnab -N -I file.pcap --report --no-cli-print`.
    ///
    /// Implied by `--json-dialogs`, `--json-stun`, `--json-analyze` and
    /// `--yang-analyze`, so their output reaches `jq` alone, unless `--json`,
    /// `--json-pretty`, `-T` or `--fail2ban` is also given.
    #[arg(help_heading = "Output", long = "no-cli-print")]
    pub no_cli_print: bool,

    /// Print a Wireshark display filter for the current capture.
    #[arg(help_heading = "Output", long)]
    pub wireshark: bool,

    /// Run the RFC conformance linter over every dialog and print the findings.
    ///
    /// Informational on its own: it changes what is printed, never the exit
    /// code. Pair it with `--lint-fail-on` to make a pipeline stop.
    ///
    /// The linter reads what the capture actually contains against what the
    /// cited RFC section calls for, so a finding names a section rather than
    /// an opinion. `sipnab --help-rules` is not a thing; the catalog is in
    /// docs/sip-lint-rules.md and over MCP as `explain_rule`.
    #[arg(help_heading = "Output", long)]
    pub lint: bool,

    /// Exit 3 when the linter reports a finding at or above this severity.
    ///
    /// This is the CI gate: `sipnab -I calls.pcap --lint --lint-fail-on error`
    /// fails the build on a non-conformant capture and says which rule and
    /// which RFC section.
    ///
    /// Exit 3 is deliberately NOT 1 or 2. A pipeline has to tell three things
    /// apart: sipnab broke (1), the invocation was wrong (2), and the CAPTURE
    /// is non-conformant (3). Collapsing the third into the first would make a
    /// failing gate indistinguishable from a failing tool, and the usual
    /// response to those differs completely.
    ///
    /// `info` is accepted and pointless — that severity exists for findings
    /// that are never a reason to fail a build.
    #[arg(
        help_heading = "Output",
        long = "lint-fail-on",
        value_name = "SEVERITY",
        requires = "lint",
        value_parser = parse_lint_severity
    )]
    pub lint_fail_on: Option<String>,

    /// Findings one lint rule may report for one dialog.
    ///
    /// A dialog that retransmits an `INVITE` eleven times trips a message rule
    /// eleven times and every one of them is true, so the cap is what decides
    /// whether the other rules stay readable underneath. Config:
    /// `[limits] lint_max_per_rule`.
    #[arg(
        help_heading = "Output",
        long = "lint-max-per-rule",
        value_name = "N",
        requires = "lint",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub lint_max_per_rule: Option<u64>,

    /// Read lint suppressions from this file instead of discovering one.
    ///
    /// Without it the binary looks for a `.sipnablint` beside the capture and
    /// then climbs toward the project root, which is exactly what the MCP lint
    /// tools already do. Until this flag existed the two surfaces disagreed
    /// about the same file on disk: a `.sipnablint` checked in beside a capture
    /// was honored over MCP and silently ignored by the binary, so the CI user
    /// was on the side that could not see it.
    ///
    /// A named file that cannot be read is a hard error rather than a
    /// full-catalog run. Pointing at a suppression list states an intent, and
    /// linting with every rule on would be the opposite of what was asked —
    /// worse, it would read as "my suppressions matched nothing".
    #[arg(
        help_heading = "Output",
        long = "lint-suppress-file",
        value_name = "FILE",
        requires = "lint"
    )]
    pub lint_suppress_file: Option<String>,

    /// Ignore any `.sipnablint`, including one named by
    /// `--lint-suppress-file`.
    ///
    /// The escape hatch for "show me everything this capture trips, including
    /// what we have agreed to live with". Conflicts with nothing: it wins over
    /// both the explicit file and discovery, so a wrapper script that always
    /// passes a suppression file can still be overridden from the command line
    /// without editing the script.
    #[arg(help_heading = "Output", long = "lint-no-suppress", requires = "lint")]
    pub lint_no_suppress: bool,

    /// Generate a tshark-compatible display filter string.
    #[arg(help_heading = "Output", long, value_name = "EXPR")]
    pub tshark_filter: Option<String>,

    /// Output in fail2ban-compatible format for SIP security events.
    #[arg(help_heading = "Output", long)]
    pub fail2ban: bool,

    /// Group batch output so messages sharing a field value are emitted
    /// together: one of `call-id`, `from`, `to`, `method`, `src`, `dst`.
    /// Messages are reordered, not reformatted, so `--json` output stays one
    /// valid object per line. Requires `-N`/`--no-tui`, and buffers until the
    /// capture ends, within `--max-groups` and `--max-grouped-messages`.
    #[arg(help_heading = "Output", long, value_name = "FIELD")]
    pub group_by: Option<String>,

    /// Distinct `--group-by` keys one run may retain (default 100000, the
    /// same figure `-l`/`--limit` ships). Config:
    /// `[limits] max_groups`.
    ///
    /// Past it the buffer refuses new keys and warns that the output is
    /// incomplete. `-l`/`--limit` bounds tracked dialogs, not groups.
    #[arg(
        help_heading = "Output",
        long = "max-groups",
        value_name = "N",
        requires = "group_by",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub max_groups: Option<u64>,

    /// Messages `--group-by` may buffer across every group (default 200000).
    /// Config: `[limits] max_grouped_messages`.
    ///
    /// The other half of `--max-groups`, and a different question: that one
    /// bounds how many groups exist, this one how much rendered output they
    /// hold between them. Grouping cannot stream — the last packet may belong
    /// to the first group — so this is memory held until the capture ends.
    #[arg(
        help_heading = "Output",
        long = "max-grouped-messages",
        value_name = "N",
        requires = "group_by",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub max_grouped_messages: Option<u64>,
}

impl OutputArgs {
    /// Whether a JSON document or stream written after the capture ends is
    /// asked for: `--json-dialogs`, `--json-stun`, `--json-analyze` or
    /// `--yang-analyze`.
    fn writes_post_capture_json(&self) -> bool {
        self.json_dialogs || self.json_stun || self.json_analyze || self.yang_analyze
    }

    /// Whether the operator chose a per-message format, rather than leaving
    /// the default text line in place: `--json`, `--json-pretty`, `-T` or
    /// `--fail2ban`.
    fn chose_per_message_format(&self) -> bool {
        self.json || self.json_pretty || self.text_dump || self.fail2ban
    }
}

/// `Dialog` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct DialogArgs {
    /// Maximum dialogs the store may hold in TOTAL over the run (default
    /// 100000). NOT a concurrency limit: nothing removes a completed dialog,
    /// so this bound scales with UPTIME, not with load.
    ///
    /// It is not the number of dialogs tracked at once. A box carrying five
    /// concurrent calls still evicts once 100,000 calls have COMPLETED, and
    /// eviction drops the OLDEST dialogs — the worst ones to lose for a
    /// post-mortem. A multi-file set feeds one store, so a 27-file directory
    /// reaches the cap 27x sooner than one file.
    ///
    /// Completed dialogs are retained on purpose: `--report` and
    /// `--call-report` answer about calls that already ended, and evicting
    /// them on completion would break exactly the after-the-fact analysis
    /// sipnab exists for.
    ///
    /// The eviction count IS reported wherever a dialog count appears, so a
    /// run that hits this says so rather than quietly answering from a
    /// truncated store.
    #[arg(
        help_heading = "Dialog",
        short = 'l',
        long = "limit",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub limit: Option<u64>,

    /// Evict the oldest dialog when the `--limit` capacity is reached (LRU).
    /// This is the **default**; the flag is kept for back-compat / explicitness.
    #[arg(
        help_heading = "Dialog",
        short = 'R',
        long = "rotate",
        overrides_with = "no_rotate"
    )]
    pub rotate: bool,

    /// Disable dialog rotation: at `--limit` capacity, drop *new* dialogs instead
    /// of evicting the oldest. Inverts the safe default (which rotates) — only use
    /// when you must preserve the earliest dialogs and accept losing newer ones.
    #[arg(help_heading = "Dialog", long = "no-rotate", overrides_with = "rotate")]
    pub no_rotate: bool,

    /// How to group messages into tracked units: `call-id` (default, one unit
    /// per dialog) or `branch` (one unit per SIP transaction).
    ///
    /// `branch` is for captures where one Call-ID is reused across many
    /// transactions — load generators, proxies under test. Note that a single
    /// call yields SEVERAL units under `branch`: RFC 3261 gives the ACK to a
    /// 2xx a new branch and the BYE another. That is the transaction view, not
    /// a miscount.
    #[arg(help_heading = "Dialog", long, value_name = "METHOD", value_parser = parse_dialog_track)]
    pub dialog_track: Option<crate::sip::dialog_store::DialogTracking>,

    /// Disable dialog tracking entirely (message-only mode).
    #[arg(help_heading = "Dialog", long)]
    pub no_dialog: bool,

    /// Add this label to every dialog the run records, in the dialog's `tags`
    /// (`--json-dialogs`, `GET /v1/dialogs`, `GET /v1/dialogs/:call_id`, and
    /// MCP `list_dialogs` and `get_dialog`). It labels; it does not filter.
    #[arg(help_heading = "Dialog", long, value_name = "TAG")]
    pub tag: Option<String>,
}

/// `RTP` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct RtpArgs {
    /// Ask an rtpengine relay about calls that were already up.
    ///
    /// `ADDR` is the relay's ng control port, for example
    /// `127.0.0.1:22222`. OFF unless given, and never inferred from captured
    /// traffic: the address sipnab could guess is one it learned from packets,
    /// and sending to an address derived from a capture is how an analysis
    /// tool starts talking to a stranger — a host that was a relay when the
    /// capture was taken and is somebody's laptop now.
    ///
    /// A passive decoder sees the `offer` that created a stream, or it sees
    /// nothing: a call already in progress when sipnab started has no control
    /// exchange left to read, and its media arrives as an orphan. Incident
    /// response usually begins mid-call, which is exactly when that gap is
    /// worst. This closes it by ASKING.
    ///
    /// **Read-only, and structurally so.** sipnab sends only `list`, `query`
    /// and `statistics` (the last for `--relay-stats` and its relatives),
    /// because those are the commands the type reaching this path can express.
    /// sipnab never sends `offer`, `answer`, `delete` or `start recording`:
    /// each of them changes a production relay, and none is representable
    /// here.
    ///
    /// **Not a poller by default.** sipnab asks for its call list at two
    /// moments: once at startup, before the capture opens, and again when a
    /// stream turns up that nothing explains. To poll the relay's statistics
    /// on a timer as well, add `--relay-stats-interval SECONDS`.
    ///
    /// Each relay-side socket is asked about at most once for the whole run,
    /// and a per-run ceiling caps the total number of control transactions
    /// however much traffic the capture carries. When that ceiling is
    /// reached, sipnab SAYS the port was never asked about rather than
    /// implying the relay disowned it.
    ///
    /// Requires a live source. On `-I file` it refuses, for the same reason
    /// `--kill-scanner` does: the addresses in a capture are historical, may
    /// have been reassigned, and belong to third parties who are not part of
    /// the analysis.
    #[arg(help_heading = "RTP", long = "rtpengine-control", value_name = "ADDR")]
    pub rtpengine_control: Option<String>,

    /// Map an SDP media address and port range to an rtpengine control
    /// address, so sipnab asks each call's own engine. Repeatable.
    ///
    /// For several rtpengine engines behind one proxy. Each engine writes its
    /// own media address into the SDP it rewrites; the row says which
    /// `listen-ng` address answers for that media. Write a row as
    /// `MEDIA-ADDRESS LOW-HIGH CONTROL-ADDRESS:PORT`, quoted, for example
    /// `--rtpengine-engine '203.0.113.5 30000-39999 192.0.2.5:2223'`. Behind
    /// NAT, engines that share one public address differ by port range. An
    /// IPv6 control address is written `[2001:db8::10]:2223`.
    ///
    /// **The map is the allowlist.** A call whose SDP names media no row
    /// claims is reported as `engine unknown (no map row)` and no engine is
    /// asked about it. Rows that claim the same address and port are refused.
    ///
    /// **Needs `--rtpengine-control`.** That engine is asked first, alone
    /// answers the statistic names, and answers about a call no SDP or
    /// engine list places on another engine. Startup reconciliation, the
    /// relay's own counters, the questions about which calls are held
    /// (`--relay-holdings`, the sessions view) and the lists asked for a call
    /// sipnab has seen nothing for go to it and to every engine a row names.
    /// Config: `[relay] engines`, which this adds to.
    #[arg(
        help_heading = "RTP",
        long = "rtpengine-engine",
        value_name = "MEDIA LOW-HIGH CONTROL",
        value_parser = clap::value_parser!(crate::relay::engines::EngineRow)
    )]
    pub rtpengine_engine: Vec<crate::relay::engines::EngineRow>,

    /// Send control queries to the media address the call's SDP names, on
    /// this control port. RISK: sipnab transmits to an address it read from
    /// captured traffic.
    ///
    /// For a network where rtpengine's media address is also its control
    /// address and no map is kept. The control port never appears in SIP, so
    /// it is given here. An address counts as the engine's only when it was
    /// seen in both a request's SDP and a response's, which is how a relay's
    /// rewrite looks and a party's own address does not. Anyone who can put
    /// SDP on the captured network can then make sipnab send `list` and
    /// `query` to an address of their choosing. Prefer `--rtpengine-engine`.
    ///
    /// Needs `--rtpengine-control`, for the same questions as with a map, and
    /// is refused beside `--rtpengine-engine` or `[relay] engines`. There is no
    /// config key: this is a per-run decision.
    #[arg(
        help_heading = "RTP",
        long = "rtpengine-trust-sdp-address",
        value_name = "CONTROL-PORT",
        value_parser = clap::value_parser!(u16).range(1..)
    )]
    pub rtpengine_trust_sdp_address: Option<u16>,

    /// Also ask the engine a moved call's previous SDP named, and flag a call
    /// both engines still hold.
    ///
    /// After a re-INVITE moves a call to another engine, the sessions view
    /// asks the engine the newest SDP names. With this it also asks the one
    /// before it; a call both hold is marked `held by several engines`, a
    /// session left on the old engine. Needs `--rtpengine-engine` or
    /// `--rtpengine-trust-sdp-address`. A per-run choice, with no config key:
    /// each previous engine asked is one more `query` per call.
    #[arg(help_heading = "RTP", long = "relay-previous-engine")]
    pub relay_previous_engine: bool,

    /// Name an rtpengine engine sipnab may ask about a call whose engine it
    /// learned from ng control traffic: `[HOMER-ID] LISTEN-NG`. Repeatable.
    ///
    /// sipnab takes each call's engine from the `offer` it saw reach one: a
    /// HEP copy the engine sent (`homer-enable-ng = true`), named by its
    /// `homer-id`, or a request captured on the `--rtpengine-control` port,
    /// named by the address it was sent to. This takes precedence over
    /// `--rtpengine-engine`. Write a row as `2001 192.0.2.5:2223` for an
    /// engine that sends HEP with `homer-id = 2001`, or `192.0.2.6:2223` for
    /// one seen only in captured requests. A bare address, `192.0.2.6` or
    /// `2001 192.0.2.5`, takes the port of `--rtpengine-control`, which every
    /// engine shares when sipnab reads the proxy's requests off the wire.
    ///
    /// **The rows are the allowlist.** An engine the traffic names that no
    /// row (and neither `--rtpengine-control` nor `--rtpengine-engine`)
    /// names is reported as `engine not listed` and is not asked; the
    /// message gives the row that would list it. A later
    /// `offer` at another engine marks a moved call; an engine it moved off
    /// with no `delete` is flagged as a leftover session, and with
    /// `--relay-previous-engine` it is asked to confirm. Needs
    /// `--rtpengine-control`. Config: `[relay] ng_engines`, which this adds
    /// to.
    #[arg(
        help_heading = "RTP",
        long = "rtpengine-ng-engine",
        value_name = "[HOMER-ID] LISTEN-NG",
        value_parser = clap::value_parser!(crate::relay::engines::NgEngineRow)
    )]
    pub rtpengine_ng_engine: Vec<crate::relay::engines::NgEngineRow>,

    /// Read rtpproxy's control traffic on this UDP socket and name the calls
    /// its media belongs to.
    ///
    /// rtpproxy is told each call's addresses by the SIP proxy over a text
    /// control protocol. Its command names the call and its reply names the
    /// port the relay opened, so a capture that holds both can say which call
    /// the media on that port belongs to, even on the relay's own machine where
    /// no SIP passes. Without this, that media is reported as orphaned.
    ///
    /// **Name the socket; nothing is assumed.** rtpproxy's default control
    /// socket is a UNIX socket, which a capture cannot see. Give it a UDP one
    /// with `-s udp:ADDR:PORT` (22222 when the port is left out) and pass the
    /// same address and port here. Only datagrams to and from exactly that
    /// address and port are read, because they carry no credential and a
    /// believed one names a call.
    ///
    /// **Passive.** sipnab never sends rtpproxy anything. rtpproxy has no
    /// command that lists its sessions, so there is nothing to ask about calls
    /// already up when the capture starts; those are named from their next
    /// command. Works on live captures and on files.
    #[arg(
        help_heading = "RTP",
        long = "rtpproxy-control",
        value_name = "ADDR:PORT",
        value_parser = clap::value_parser!(std::net::SocketAddr)
    )]
    pub rtpproxy_control: Option<std::net::SocketAddr>,

    /// Ask the relay named by `--rtpengine-control` for its own statistics and
    /// print them.
    ///
    /// The counters the relay keeps about ITSELF -- packets relayed, sessions,
    /// its own loss and jitter. They are `relay_reported`: a claim from the
    /// box, not a measurement sipnab made, and the output says so. Needs the
    /// same live source `--rtpengine-control` does, because asking transmits.
    /// On a capture file, with no `--rtpengine-control`, or with an address
    /// that is not `IP:port`, the run exits 2 before it reads anything, with
    /// the reason on stderr.
    #[arg(help_heading = "RTP", long = "relay-stats")]
    pub relay_stats: bool,

    /// Ask the relay named by `--rtpengine-control` for its own counters about
    /// ONE call, by Call-ID.
    ///
    /// The relay's per-call view -- per-stream and per-SSRC packet and byte
    /// counts, RTP and RTCP totals -- as the relay counts them, `relay_reported`.
    /// A relay that is not holding the call answers in its own words (rtpengine:
    /// `Unknown call-id`); sipnab reports that rather than inventing "no such
    /// call". Same live-source gate as `--relay-stats`.
    #[arg(
        help_heading = "RTP",
        long = "relay-stats-call",
        value_name = "CALL-ID"
    )]
    pub relay_stats_call: Option<String>,

    /// List which statistics the relay named by `--rtpengine-control` knows,
    /// rather than their values.
    ///
    /// The key set is version-specific, so "what can I ask for?" is a real
    /// question: without it a caller learns a name is absent only by asking for
    /// it and failing. The answer is obtained by ASKING, never from a table
    /// built into sipnab -- for rtpengine the keys of a `statistics` reply, and
    /// the output says the set was listed. Same live-source gate as
    /// `--relay-stats`, because listing asks the relay and asking transmits.
    #[arg(help_heading = "RTP", long = "relay-stats-list")]
    pub relay_stats_list: bool,

    /// Compare the relay's own RTP packet count for ONE call against what
    /// sipnab measured on the wire.
    ///
    /// The one place two tiers meet in one answer, and it is a comparison,
    /// never a sum: the relay's `totals.RTP.packets` for the call
    /// (`relay_reported`) beside sipnab's own count of the RTP packets it
    /// captured for it (`sipnab_measured`), both shown, both labeled, with a
    /// word verdict and a note. The two count different sockets over different
    /// windows, so an ordinary gap is not a relay fault -- the note says so.
    /// Runs after capture, when sipnab's tally is final. Same live-source gate
    /// as `--relay-stats`.
    #[arg(help_heading = "RTP", long = "relay-compare", value_name = "CALL-ID")]
    pub relay_compare: Option<String>,

    /// Poll the relay named by `--rtpengine-control` for its statistics every
    /// SECONDS, for as long as the capture runs.
    ///
    /// Nothing polls by default: every other answer sipnab gives comes from
    /// bytes it already holds, and this one puts a packet on the network on a
    /// timer, so naming an interval IS the request. The bound on what the timer
    /// may spend is the interval itself -- one transaction per interval, and the
    /// next poll begins only once the previous returns, so a slow relay slows
    /// the cadence rather than stacking outstanding requests. Each polled
    /// reading says it was polled and names the interval. CLI only: a poll is a
    /// standing instruction to transmit, and over REST or MCP the caller who
    /// starts one does not own the host it keeps transmitting from. The newest
    /// reading is readable over REST `GET /v1/relay/stats/polled` and the MCP
    /// tool `relay_stats_polled`, which send nothing. Under `--mcp` on stdio,
    /// where stdout is the JSON-RPC wire, no reading is printed: read it with
    /// `relay_stats_polled`. Same live-source gate as
    /// `--relay-stats`. With `--relay-sessions` it is instead the gap between
    /// that answer's two asks, for each socket's rate, and the run then exits.
    #[arg(
        help_heading = "RTP",
        long = "relay-stats-interval",
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..=3600)
    )]
    pub relay_stats_interval: Option<u64>,

    /// Maximum number of RTP streams to track simultaneously.
    #[arg(
        help_heading = "RTP",
        long,
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub max_streams: Option<u64>,

    /// Lost RTP sequence numbers retained per stream, for the Packet Loss Map
    /// and the burst/gap analysis. Config: `[limits] max_lost_sequences`.
    ///
    /// The shipped 1000 is about a minute of a call losing 1 % at 50 packets a
    /// second, so on the half-hour call an operator actually escalates the map
    /// shows the tail and says so. Raising it costs two bytes per retained
    /// loss per stream, and widens the burst/gap window in step.
    //
    // No clap `default_value`, for the reason given on
    // [`McpArgs::mcp_max_rows`]: a populated field cannot tell "not typed" from
    // "typed the default". The default lives in
    // [`crate::rtp::stream::DEFAULT_LOST_SEQ_LOG_CAP`].
    #[arg(
        help_heading = "RTP",
        long = "max-lost-sequences",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub max_lost_sequences: Option<u64>,

    /// Seconds between RTP quality snapshots, the resolution of the per-stream
    /// quality trend. Config: `[limits] quality_interval_secs`.
    ///
    /// The shipped five seconds averages away any burst shorter than itself —
    /// including the three half-second bursts behind one 90 % loss figure this
    /// project has already had to explain. The trend still covers an hour of
    /// call time whatever the period is, so a finer setting buys resolution
    /// with memory and not with history.
    //
    // No clap `default_value`, for the reason given on
    // [`McpArgs::mcp_max_rows`]: a populated field cannot tell "not typed"
    // from "typed the default". The default lives in
    // [`crate::rtp::stream::DEFAULT_QUALITY_INTERVAL_SECS`].
    #[arg(
        help_heading = "RTP",
        long = "quality-interval",
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u64).range(1..=300)
    )]
    pub quality_interval_secs: Option<u64>,

    /// MOS quality threshold for alerts (1.0-5.0 scale).
    #[arg(
        help_heading = "RTP",
        long,
        value_name = "MOS",
        default_value = "3.0",
        value_parser = parse_quality_threshold
    )]
    pub quality_threshold: f64,

    /// The G.729 codebook table file, for decoding G.729 audio.
    ///
    /// sipnab ships no ITU-T table values; `sipnab g729 install` builds this
    /// file from the ITU-T G.729 software package. Absent, sipnab reads
    /// `[g729] tables`, else `g729-tables.bin` in the directory of the user
    /// config file (`$XDG_CONFIG_HOME/sipnab`, else `~/.config/sipnab`). A
    /// path given here is used as given: when no file is there, G.729 streams
    /// are left out of exported audio and the export names the command that
    /// installs the tables. See docs/g729.md.
    #[arg(help_heading = "RTP", long = "g729-tables", value_name = "PATH")]
    pub g729_tables: Option<std::path::PathBuf>,
}

/// `Security` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct SecurityArgs {
    /// Detect and report SIP scanning activity. On a live capture, also answer
    /// each detected scanner with a SIP response; `--kill-scanner-detect-only`
    /// detects without answering.
    #[arg(help_heading = "Security", long, overrides_with = "no_kill_scanner")]
    pub kill_scanner: bool,

    /// Do not answer scanners even when `[security] kill_scanner = true`. The
    /// last of `--kill-scanner` / `--no-kill-scanner` typed wins.
    #[arg(help_heading = "Security", long, overrides_with = "kill_scanner")]
    pub no_kill_scanner: bool,

    /// Detect and report SIP scanners exactly as `--kill-scanner` does, and
    /// never answer them: no scanner-kill worker is started and nothing is
    /// transmitted, on a live capture too. Builds the scanner detector on its
    /// own, so `--kill-scanner` is not also required. Refused together with
    /// `-K/--kill-target`, which asks sipnab to answer a named source.
    #[arg(
        help_heading = "Security",
        long,
        overrides_with = "no_kill_scanner_detect_only"
    )]
    pub kill_scanner_detect_only: bool,

    /// Answer scanners again even when `[security] kill_scanner_detect_only
    /// = true`. The last of `--kill-scanner-detect-only` /
    /// `--no-kill-scanner-detect-only` typed wins.
    #[arg(
        help_heading = "Security",
        long,
        overrides_with = "kill_scanner_detect_only"
    )]
    pub no_kill_scanner_detect_only: bool,

    /// Bound which files this process can reach, using Landlock.
    ///
    /// `off` (the default) changes nothing. `best-effort` installs what the
    /// kernel supports and captures either way. `required` refuses to capture
    /// when no sandbox is in force, for an operator who would rather have no
    /// capture than an unsandboxed one.
    ///
    /// What it bounds: reads and writes outside the input set, the output
    /// directory, the keylog and the crash directory fail with `EACCES`.
    /// What it does NOT bound: sockets. Landlock's network rules reach TCP
    /// bind and connect only, which would miss the HEP UDP listener and the
    /// pre-drop raw socket entirely, so this ruleset governs the filesystem
    /// alone and the startup line says so.
    ///
    /// Nothing here can end a run: Landlock denies an open, it does not
    /// signal. A kernel without it degrades to a reported non-installation
    /// unless `required` says otherwise.
    #[arg(help_heading = "Security", long, value_name = "MODE", value_enum)]
    pub sandbox: Option<SandboxModeArg>,

    /// Record every system call (`log`), or refuse the ones outside a
    /// host-derived allowlist (`enforce`).
    ///
    /// `off` (the default) changes nothing. `log` installs a seccomp filter
    /// whose only action is `SECCOMP_RET_LOG`: the kernel writes one audit
    /// record per call and lets the call through. Nothing is denied, so
    /// nothing is protected — this is the instrument that derives an allowlist
    /// from evidence, not a control.
    ///
    /// Where the records land depends on the host, so check before concluding
    /// nothing happened: `auditctl -s` prints a connected audit daemon's pid,
    /// and then the records are in `ausearch -m SECCOMP`. A pid of 0 means no
    /// daemon, and they are in `dmesg | grep 'type=1326'`. Each carries
    /// `syscall=<nr>` and `code=0x7ffc0000`.
    ///
    /// The no-daemon route DROPS RECORDS, two ways, and a derivation that
    /// misses a call yields an allowlist that kills the process it was built
    /// for.
    ///
    /// The kernel rate limits, and announces it as
    /// `kauditd_printk_skb: N callbacks suppressed`; set
    /// `kernel.printk_ratelimit=0` for the run. The ring buffer also WRAPS,
    /// and announces nothing: reading it after the run keeps only the last few
    /// hundred records. Measured on a twenty-second capture, reading the buffer
    /// afterwards returned 12 distinct syscalls where streaming returned 21.
    /// Stream them — `dmesg --follow > run.log` for the duration — and read
    /// that file.
    ///
    /// Point it at a bounded offline run and turn it off afterwards: a live
    /// capture emits one record per received packet and will flood the log.
    ///
    /// `log` cannot end a run: `SECCOMP_RET_LOG` allows every call. `enforce`
    /// can. It kills the process on a call outside the allowlist that
    /// `SIPNAB_SECCOMP_ALLOWLIST` names, which you derive on the host that runs
    /// the capture with `scripts/derive-seccomp-allowlist.sh`. When sipnab
    /// cannot install an enforcing filter (no list named, a list it cannot
    /// read, a kernel that refuses), `enforce` refuses to start, exit status 1.
    #[arg(help_heading = "Security", long, value_name = "MODE", value_enum)]
    pub seccomp: Option<SeccompModeArg>,

    /// Add a User-Agent pattern to the scanner detector.
    ///
    /// A PATTERN, not a switch: it tells the scanner detector one more thing
    /// to recognize. `--kill-scanner` or `--kill-scanner-detect-only` (or
    /// their `[security]` keys) is what BUILDS that detector, and sipnab
    /// refuses a run that gives this pattern without one of them rather than
    /// reading nothing and reporting no scanners -- which is what a clean
    /// network looks like too.
    ///
    /// sipnab does not arm the detector for you. On a live capture
    /// `--kill-scanner` also arms the response path, and a flag that says
    /// "detect" must not start sending packets at third parties.
    #[arg(
        help_heading = "Security",
        long,
        value_name = "PATTERN",
        value_parser = parse_kill_ua
    )]
    pub kill_ua: Option<String>,

    /// SIP response code to use in scanner kill reports (default 200; 100-699).
    //
    // No clap `default_value`, for the reason given on `--color`: it made
    // `[security] kill_response` unreachable. The range check stays — dropping
    // the default must not drop the validation. Default in
    // [`Cli::DEFAULT_KILL_RESPONSE`], applied by [`Cli::kill_response_code`].
    #[arg(help_heading = "Security", long, value_name = "CODE", value_parser = clap::value_parser!(u16).range(100..=699))]
    pub kill_response: Option<u16>,

    /// Targeted scanner kill: send the kill response to any SIP
    /// request whose source matches ADDR and an optional port range, e.g.
    /// `10.0.0.1:5060-5090` or `[::1]:5060`, regardless of UA/behavioral
    /// detection. Repeatable. Spawns the kill worker on its own; `--kill-scanner`
    /// is not required.
    #[arg(
        help_heading = "Security",
        short = 'K',
        long = "kill-target",
        value_name = "ADDR[:PORT-RANGE]"
    )]
    pub kill_target: Vec<String>,

    /// How to source the scanner-kill response packet (Linux only; other
    /// platforms always use `ephemeral`). `auto` forges the victim's ip:port
    /// via a raw socket when `CAP_NET_RAW` is available (already granted for
    /// live capture), so the reply appears to come from the port the scanner
    /// targeted — falling back to an ephemeral UDP source otherwise. `raw`
    /// requires the spoof and errors if the raw socket cannot be opened;
    /// `ephemeral` never spoofs.
    #[arg(
        help_heading = "Security",
        long = "kill-spoof",
        value_name = "MODE",
        value_enum,
        default_value = "auto"
    )]
    pub kill_spoof: KillSpoof,

    /// Allow scanner-kill to send active responses for packets received via
    /// the HEP listener, and admit HEP-carried detections to the `--fail2ban`
    /// jail log. OFF by default: a HEP sender asserts the inner src/dst
    /// addresses, so absent `--hep-auth` an attacker could aim the kill
    /// response at a victim of their choosing, or have the jail ban
    /// an address of their choosing. Only enable when HEP input is
    /// authenticated and trusted.
    #[arg(help_heading = "Security", long = "hep-allow-kill")]
    pub hep_allow_kill: bool,

    /// Where the toll-fraud prevention system's `tfps_ctl` program is, for
    /// the `tfps_*` MCP tools and the `/v1/tfps/` REST routes.
    ///
    /// TFPS is optional peer software that condemns sources and enforces
    /// the decision in the firewall. sipnab reads its state; asking it to ban
    /// or unban a source is an action, off unless `--allow-action` enables
    /// it. Absent, sipnab looks for `tfps_ctl` on `PATH` only when a
    /// TFPS tool is called -- nothing is probed at startup -- and a machine
    /// without one answers `installed: false` rather than failing. Config:
    /// `[tfps] ctl`; the database is `[tfps] db`.
    #[arg(help_heading = "Security", long = "tfps-ctl", value_name = "PATH")]
    pub tfps_ctl: Option<std::path::PathBuf>,

    /// Where sipnab records the actions it takes on other systems, so a
    /// restart knows what it did: which bans are its own, what was in flight
    /// when it stopped, and how much of each rate limit is already spent.
    ///
    /// Required whenever `--allow-action` enables anything: sipnab refuses
    /// to start if it cannot use this directory. Default
    /// `/var/lib/sipnab/journal`, which the packaged unit creates. Config:
    /// `[journal] dir`.
    #[arg(help_heading = "Security", long = "journal-dir", value_name = "DIR")]
    pub journal_dir: Option<std::path::PathBuf>,

    /// Print what the actions journal says, then exit: the bans sipnab
    /// placed that are still in force, newest first, with their action ids;
    /// actions left in doubt by a crash; bans TFPS shows that sipnab cannot
    /// prove it placed; and the last hour's refusals.
    ///
    /// Read-only, and works while another sipnab holds the journal. The
    /// journal is `--journal-dir`, `[journal] dir`, or
    /// `/var/lib/sipnab/journal`.
    #[arg(help_heading = "Security", long = "journal-show")]
    pub journal_show: bool,

    /// Back out what sipnab did to another system, then exit: `all` lifts
    /// every ban sipnab placed that is still in force, newest first; an
    /// action id (from `--journal-show`) lifts that one.
    ///
    /// Works with actions switched off, because after abuse the first thing
    /// to do is switch them off. Each unban is journaled as a revert. A ban
    /// TFPS already dropped is reported, not unbanned, and a ban sipnab
    /// cannot prove it placed is left alone. Refused while another sipnab
    /// holds the journal: revert through it (`POST /v1/actions/revert` or
    /// the `actions_revert` MCP tool), or stop it first. Exits 0 when
    /// everything asked for was backed out or had already ended, 1 when
    /// something was not, 2 when the revert could not run.
    #[arg(
        help_heading = "Security",
        long = "revert-actions",
        value_name = "all|ACTION_ID",
        value_parser = |v: &str| if v.trim().is_empty() {
            Err("give `all` or an action id from --journal-show".to_string())
        } else {
            Ok(v.trim().to_string())
        }
    )]
    pub revert_actions: Option<String>,

    /// Enable an action that changes another system, from the named surfaces.
    ///
    /// sipnab changes no external system by default. It publishes what it saw
    /// to destinations you name and asks read-only questions; an ACTION, such
    /// as asking TFPS to ban a source, runs only when enabled here or under
    /// `[actions]` in the config file, per target and per surface:
    /// `--allow-action tfps:rest`, `--allow-action tfps:rest,mcp`. Repeatable,
    /// and added to what the config file enables.
    ///
    /// Enabling is one of two locks. A REST caller also needs a token minted
    /// with scope `actions` (`--token-scope actions`), and so does an MCP
    /// client over HTTP: a `full` token, or a static `--api-key`, reads
    /// everything and acts on nothing. Over MCP stdio the enabling is the
    /// only lock, because the client is a local process you started.
    ///
    /// Targets: `tfps`. Surfaces: `rest`, `mcp`.
    #[arg(
        help_heading = "Security",
        long = "allow-action",
        value_name = "TARGET:SURFACE[,SURFACE]",
        value_parser = |v: &str| crate::security::actions::parse_flag(v).map(|_| v.to_string())
    )]
    pub allow_action: Vec<String>,

    /// Enable fraud detection heuristics.
    #[arg(help_heading = "Security", long, overrides_with = "no_fraud_detect")]
    pub fraud_detect: bool,

    /// Do not run fraud detection even when `[security] fraud_detect = true`.
    /// The last of `--fraud-detect` / `--no-fraud-detect` typed wins.
    #[arg(help_heading = "Security", long, overrides_with = "fraud_detect")]
    pub no_fraud_detect: bool,

    /// Publish every finding that names a source as JSON Lines, for a system that
    /// decides what to do with it. `-` is standard output, for a pipe; a path is
    /// appended to. sipnab takes no action on these lines: the system reading
    /// them decides. No TFPS build reads these lines
    /// yet: its `ingest` subcommand is on an unmerged branch of the NormB/tfps fork.
    #[arg(
        help_heading = "Security",
        long = "evidence-out",
        value_name = "PATH|-"
    )]
    pub evidence_out: Option<String>,

    /// Destination countries `--fraud-detect` reports an INVITE to, as ISO
    /// 3166-1 alpha-2 codes (`DO,VG,MA`). Numbers are read through the common
    /// international prefixes (`+`, `00`, `011`); a number with none is domestic
    /// and never matches. Absent: no destination alerts, and nothing changes.
    #[arg(
        help_heading = "Security",
        long = "fraud-destination",
        value_name = "ISO,..."
    )]
    pub fraud_destination: Option<String>,

    /// Detect registration floods: credentialed REGISTERs the registrar keeps
    /// refusing. sipnab reports a source when the REGISTERs it sent with
    /// `Authorization` that drew a `401`/`407` on the same transaction exceed
    /// `--reg-flood-threshold` inside one `--reg-flood-window` of capture time
    /// (one second unless set). A REGISTER
    /// on its own is never evidence, so a re-REGISTER storm the registrar
    /// accepts after a restart is the customer's SBC and not a flood, and any
    /// `2xx` to a REGISTER clears the source's count.
    #[arg(help_heading = "Security", long)]
    pub reg_flood: bool,

    /// Challenged failures from one source inside one `--reg-flood-window`
    /// (one second unless set) before `--reg-flood` reports a flood:
    /// REGISTERs that carried credentials and drew a `401` or `407`.
    //
    // No clap `default_value`, so `[security] reg_flood_threshold` can take
    // effect; the default lives in [`Cli::DEFAULT_REG_FLOOD_THRESHOLD`] and
    // is applied by [`Self::reg_flood_threshold`].
    ///
    /// The shipped 50/s is a carrier-registrar figure: it never sees the
    /// ten-a-second brute force a small PBX gets. The right value is a
    /// property of the registrar being watched. Counted in capture time, so a
    /// file replays as the traffic it recorded rather than as fast as the disk
    /// reads it.
    #[arg(
        help_heading = "Security",
        long = "reg-flood-threshold",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub reg_flood_threshold: Option<u32>,

    /// How much capture time one `--reg-flood` counting window spans, in
    /// seconds (1-3600).
    ///
    /// `--reg-flood-threshold` counts failures per window, so this decides how
    /// concentrated a credential-guessing run has to be before it is a flood.
    /// One refusal every two seconds never puts two inside the shipped
    /// one-second window, whatever the threshold.
    #[arg(
        help_heading = "Security",
        long = "reg-flood-window",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64)
            .range(1..=crate::security::reg_flood::MAX_WINDOW_SECS)
    )]
    pub reg_flood_window_secs: Option<u64>,

    /// How long a credentialed REGISTER stays open to the challenge that
    /// answers it, in milliseconds (1000-600000).
    ///
    /// The shipped 32000 is RFC 3261 Timer F, 64*T1 at the default T1 of
    /// 500 ms. A `401` that arrives later answers a transaction that has ended
    /// and never counts as a failure. Set 64 times the T1 your network runs,
    /// or your registrar-side proxy's final-response timer (`fr_timeout` in
    /// OpenSIPS, `fr_timer` in Kamailio) when that is longer.
    #[arg(
        help_heading = "Security",
        long = "reg-flood-transaction-timeout",
        value_name = "MS",
        value_parser = clap::value_parser!(u64).range(
            crate::security::reg_flood::MIN_TRANSACTION_TIMEOUT_MS
                ..=crate::security::reg_flood::MAX_TRANSACTION_TIMEOUT_MS
        )
    )]
    pub reg_flood_transaction_timeout_ms: Option<u64>,

    /// Scanner-kill responses per second sipnab may put on the wire.
    ///
    /// This is the blast radius of the one feature that answers an address out
    /// of the CAPTURE. The kill path answers packets whose source address the
    /// sender chose, so every response is aimed by somebody else; the cap is
    /// what keeps a misfiring signature from becoming a reflector. There is no
    /// unlimited setting and `0` is refused — see `[security] kill_rate_limit`.
    ///
    /// A per-destination cap of 3/minute applies underneath this and is not
    /// tunable, so raising this widens how many DISTINCT hosts may be answered
    /// per second, never how hard any one of them is hit.
    ///
    // The `range(1..)` is what makes the sentence above true of THIS flag.
    // `[security] kill_rate_limit` refuses 0 in `SecurityConfig::validate`,
    // but that guards the config FILE; without this the flag accepted 0 while
    // its own doc comment said it was refused.
    #[arg(
        help_heading = "Security",
        long = "kill-rate-limit",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub kill_rate_limit: Option<u32>,

    /// Business hours as `START-END` in whole UTC hours, e.g. `8-18`.
    ///
    /// Turns on the off-hours fraud detection, which is otherwise unreachable:
    /// with no window declared there is no "outside" for a call to fall in.
    /// A wrapping range (`22-6`) is the overnight window.
    ///
    /// Read by `--fraud-detect`, which is what runs the detector: without it
    /// the window has no effect.
    #[arg(
        help_heading = "Security",
        long = "business-hours",
        value_name = "START-END"
    )]
    pub business_hours: Option<String>,

    /// Measured call duration, in seconds, below which `--fraud-detect` counts
    /// a completed call as "short" for wangiri detection.
    #[arg(
        help_heading = "Security",
        long = "fraud-short-call",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub fraud_short_call_secs: Option<u64>,

    /// Short calls to one destination prefix before `--fraud-detect` reports
    /// wangiri.
    #[arg(
        help_heading = "Security",
        long = "fraud-wangiri-calls",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub fraud_wangiri_calls: Option<u32>,

    /// Consecutive refused numbers before `--fraud-detect` reports sequential
    /// scanning.
    #[arg(
        help_heading = "Security",
        long = "fraud-sequential-calls",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub fraud_sequential_calls: Option<u64>,

    /// Multiple of a source's own baseline call rate that `--fraud-detect`
    /// reports as a volume spike.
    #[arg(
        help_heading = "Security",
        long = "fraud-volume-multiplier",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub fraud_volume_multiplier: Option<u32>,

    /// How far apart, in milliseconds, two legs of one call may be created and
    /// still correlate on timing alone.
    ///
    /// The B2BUA timing heuristic's whole content, and the only strategy left
    /// once a B2BUA has rewritten every identifier the other six compare. The
    /// shipped two seconds describes a PBX placing the outbound leg
    /// immediately, not one doing an LNP or ENUM dip, or walking an LCR
    /// cascade, before it places one.
    #[arg(
        help_heading = "Dialog",
        long = "leg-correlation-window",
        value_name = "MS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub leg_correlation_window_ms: Option<u64>,

    /// Seconds a dialog may go untouched and still count as active.
    ///
    /// Bounds the active-dialog and active-call gauges every surface publishes.
    /// The shipped hour is twice RFC 4028's default `Session-Expires`, which
    /// describes a trunk carrying session timers and not a contact center: a
    /// caller parked on hold past an hour is a channel in use that the gauge
    /// stops counting. Widening it also widens the opposite error — a call
    /// whose BYE was lost stays counted for longer — and that one never
    /// recovers on its own, so raise it for traffic that genuinely goes quiet
    /// rather than as a precaution.
    #[arg(
        help_heading = "Dialog",
        long = "active-idle-window",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub active_idle_window_secs: Option<u64>,

    /// Calls a source must place inside the volume window before
    /// `--fraud-detect` will report a spike at all.
    #[arg(
        help_heading = "Security",
        long = "fraud-volume-min-calls",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub fraud_volume_min_calls: Option<u32>,

    /// How much capture time one volume-spike window spans, in seconds.
    ///
    /// The count and the baseline are both measured over this window, so a
    /// steady source reads the same at any width. The width alone decides how
    /// concentrated a burst has to be: forty calls in one second average away
    /// inside a minute of ordinary traffic.
    #[arg(
        help_heading = "Security",
        long = "fraud-volume-window",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub fraud_volume_window_secs: Option<u64>,

    /// How much capture time one wangiri window spans, in seconds.
    ///
    /// Short calls older than this are forgotten, so this is what decides how
    /// slowly a lure may arrive and still count as one pattern. No setting of
    /// `--fraud-wangiri-calls` reaches a lure paced wider than the window.
    #[arg(
        help_heading = "Security",
        long = "fraud-wangiri-window",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub fraud_wangiri_window_secs: Option<u64>,

    /// Probes from one source inside the scanner window, above which
    /// `--kill-scanner` reports a rate detection.
    ///
    /// Behind an SBC every source collapses to one address, so ordinary
    /// aggregated traffic clears the shipped ten in five seconds and the whole
    /// site is reported as one scanner.
    ///
    /// `0` is refused: it would report the first probe of any kind. The
    /// matching `[security] scanner_behavioral_probes` refuses `0` too.
    #[arg(
        help_heading = "Security",
        long = "scanner-behavioral-probes",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub scanner_behavioral_probes: Option<u32>,

    /// Distinct target extensions from one source inside the scanner window,
    /// above which `--kill-scanner` reports extension enumeration.
    #[arg(
        help_heading = "Security",
        long = "scanner-enumeration-targets",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub scanner_enumeration_targets: Option<u64>,

    /// Rejected probes inside the scanner window at which a source reads as
    /// probing rather than operating.
    ///
    /// This is the evidence gate, not a rate: neither behavioral signal
    /// reports anything until a source clears this or
    /// `--scanner-unanswered-probes`, which is what separates an enumeration
    /// sweep from a trunk running keepalives at the same rate.
    #[arg(
        help_heading = "Security",
        long = "scanner-rejected-probes",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub scanner_rejected_probes: Option<u32>,

    /// Unanswered probes inside the scanner window at which a source reads as
    /// sweeping, provided they are also the majority of what it sent.
    #[arg(
        help_heading = "Security",
        long = "scanner-unanswered-probes",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub scanner_unanswered_probes: Option<u32>,

    /// How much capture time one scanner window spans, in seconds.
    ///
    /// Every scanner count is "per window", so this is the binding constraint
    /// on a paced sweep rather than the counts: one probe every ten seconds
    /// never puts two probes inside the shipped five-second window, so the rate
    /// and the spread both stay at one however low the counts go.
    #[arg(
        help_heading = "Security",
        long = "scanner-window",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub scanner_window_secs: Option<u64>,

    /// How much more evidence `--kill-scanner` needs from a source that has
    /// completed a registration or a call with us.
    ///
    /// A registered endpoint that starts probing is a compromised phone and is
    /// worth reporting, but it is also the peer whose ordinary traffic looks
    /// most like probing and the peer a false positive costs most.
    #[arg(
        help_heading = "Security",
        long = "scanner-established-factor",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub scanner_established_factor: Option<u32>,

    /// How long a probe may go without a response before `--kill-scanner`
    /// counts it as unanswered, in milliseconds.
    ///
    /// The shipped 500 is RFC 3261's Timer T1, the round-trip estimate at which
    /// SIP itself gives up waiting and retransmits. Raise it on a link whose
    /// round trip is longer than that; without any grace, "unanswered" means
    /// "not answered YET" and a client that pipelines faster than the round
    /// trip reads as a sweep into a hole.
    #[arg(
        help_heading = "Security",
        long = "scanner-answer-grace",
        value_name = "MS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub scanner_answer_grace_ms: Option<u64>,

    /// Security findings kept in memory for later retrieval.
    ///
    /// `0` keeps none. Findings are the deduplicated record of what fired, so
    /// an agent polling for them sees at most this many between polls.
    #[arg(help_heading = "Security", long = "findings-history", value_name = "N")]
    pub findings_history: Option<u64>,

    /// Detect digest credential leaks in SIP messages.
    #[arg(help_heading = "Security", long)]
    pub digest_leak: bool,

    /// Alert channels (repeatable: "syslog", "json", "exec").
    /// Also accepts `name:threshold/window[:cooldown]` rules for scanner,
    /// fraud, digest and reg-flood (or reg_flood); unknown rule names fail
    /// startup.
    #[arg(help_heading = "Security", long, value_name = "CHANNEL")]
    pub alert: Vec<String>,

    /// Execute this command when an alert fires.
    #[arg(help_heading = "Security", long, value_name = "CMD")]
    pub alert_exec: Option<String>,

    /// Report STIR/SHAKEN Identity claims (no signature verification).
    ///
    /// Decodes the RFC 8224 Identity header's PASSporT and reports the
    /// attestation level, the originating and destination numbers, and the
    /// origination ID.
    ///
    /// It does NOT verify the signature. Doing so means fetching the
    /// certificate the token references and checking the signature over it,
    /// and sipnab makes no outbound request to analyze a capture. The one
    /// check applied locally is `iat` freshness (RFC 8224 Section 4.4), which
    /// reports `Expired`. That window is measured against the capture
    /// timestamp of the packet carrying the header, so an old pcap reports the
    /// tokens that were fresh when they were sent.
    ///
    /// So an attestation of `A` here means the originator CLAIMED full
    /// attestation, not that anything confirmed the claim. A forged Identity
    /// header reports exactly like a genuine one. Do not treat this flag's
    /// output as grounds for trusting a calling number.
    #[arg(help_heading = "Security", long)]
    pub stir_shaken: bool,

    /// Send alerts to syslog.
    #[arg(help_heading = "Security", long)]
    pub syslog: bool,

    /// Emit each security alert as a structured JSON line on stderr (in addition
    /// to the human `[ALERT]` line) — a stable machine channel that survives log
    /// format changes. stdout stays reserved for `--json` / MCP.
    #[arg(help_heading = "Security", long)]
    pub alert_json: bool,

    /// Record how this run was invoked, as one JSON line appended to FILE.
    ///
    /// A report says what sipnab concluded and nothing says which invocation
    /// produced it -- which capture, which filter, which port range. The
    /// record carries the argv, the working directory, the effective user,
    /// the wall-clock start, the version and feature set, and the capture
    /// instance every MCP and REST answer about the capture is stamped with,
    /// so an artefact can be joined back to the command that made it.
    ///
    /// Written once, at startup, before the config takes effect and before
    /// any capture device is opened. sipnab reads the config file first, so
    /// the record names the node --node-name or `[capture] node_name` sets.
    /// The file is opened for APPEND and never
    /// truncated, so successive runs accumulate; created mode 0600 if absent,
    /// because argv holds capture paths and a path holds a customer name.
    /// The record replaces the value of a flag that takes a secret inline,
    /// such as --hep-auth or --api-key, with `[redacted]`.
    ///
    /// **A record that cannot be written stops the run.** A best-effort line
    /// would be worse than none: its absence would mean either "not enabled"
    /// or "the disk was full", and nobody could tell which. Nothing is lost by
    /// stopping here -- no packet has been read yet. Leave the flag off and
    /// nothing changes.
    #[arg(
        help_heading = "Security",
        long = "run-provenance-file",
        value_name = "FILE"
    )]
    pub run_provenance_file: Option<String>,

    /// Record what the operator DID in the TUI, one JSON line per action
    /// appended to FILE.
    ///
    /// Actions, not keystrokes: the capture opened or swapped, the filter
    /// applied, what was exported or saved and to where. A keystroke log of
    /// the TUI's key bindings would be mostly navigation, unreadable at review
    /// time, and a privacy hazard of its own -- so the search field is never
    /// recorded, neither the query nor the fact that one was typed.
    ///
    /// Same file shape and same writer as `--mcp-audit-file`: append-only,
    /// never truncated, one sequence number per record so a reader sees a gap,
    /// created mode 0600. A path that cannot be opened stops the run at
    /// startup, before the terminal is taken.
    ///
    /// **A write that fails mid-session does NOT stop the TUI.** The refusal
    /// rule that is right for a request/response surface is wrong at a
    /// terminal: an operator mid-incident holding a live capture that exists
    /// nowhere else would lose it because a log partition filled. The record's
    /// sequence number is consumed anyway, so the missing action leaves a
    /// permanent hole a reader can see, the status line says the trail is
    /// incomplete, and the next record that does land names how many were
    /// lost. Leave the flag off and nothing changes.
    #[arg(
        help_heading = "Security",
        long = "tui-audit-file",
        value_name = "FILE"
    )]
    pub tui_audit_file: Option<String>,

    /// Print a firewall rule for every source the detectors accused, in
    /// DIALECT: `fail2ban`, `nftables`, `iptables` or `all`.
    ///
    /// **sipnab recommends and does not apply.** The rule is text on stdout:
    /// nothing here opens a connection to a firewall, holds a credential or
    /// shells out. The operator reads it, decides, and runs it.
    ///
    /// Each block carries the evidence — how many findings named the address,
    /// which rules they tripped, and when — and the COUNTER-evidence beside
    /// it. A source that also completed a registration or a call is one a
    /// block would disconnect, so the address-specific dialects comment their
    /// commands out for it and the fail2ban dialect puts it in `ignoreip`.
    ///
    /// Needs a detector to have been armed (`--kill-scanner`,
    /// `--kill-scanner-detect-only`, `--fraud-detect`, `--reg-flood`,
    /// `--digest-leak`); with none of them nothing is ever accused, and the
    /// empty output says so rather than reading as an all-clear.
    #[arg(
        help_heading = "Security",
        long = "recommend-block",
        value_name = "DIALECT",
        value_enum
    )]
    pub recommend_block: Option<crate::security::recommend::BlockDialect>,
}

/// `Event execution` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct EventExecArgs {
    /// Execute command when a dialog state changes.
    #[arg(help_heading = "Event execution", long, value_name = "CMD")]
    pub on_dialog_exec: Option<String>,

    /// Execute command when RTP quality drops below threshold.
    #[arg(help_heading = "Event execution", long, value_name = "CMD")]
    pub on_quality_exec: Option<String>,

    /// Maximum exec invocations per second (rate limit). `0` means no limit.
    #[arg(
        help_heading = "Event execution",
        long,
        value_name = "N",
        default_value = "10"
    )]
    pub exec_rate_limit: u32,

    /// Hook commands allowed to be running at once before events are dropped.
    ///
    /// The second ceiling above `--exec-rate-limit`, and the binding one for
    /// any hook that takes longer than a second: its slot is still occupied
    /// when the next second's budget arrives, so a busy trunk meets this
    /// rather than the rate limit.
    #[arg(
        help_heading = "Event execution",
        long = "exec-queue-depth",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub exec_queue_depth: Option<u64>,

    /// Pass this variable of sipnab's environment to the hook commands
    /// (repeatable, or a comma list).
    ///
    /// `--on-dialog-exec`, `--on-quality-exec` and `--alert-exec` commands
    /// start with an empty environment plus PATH, HOME, LANG, the LC_*
    /// variables and TZ, then the event's SIPNAB_* variables. Every other
    /// variable, a secret such as SIPNAB_API_KEY included, stays out unless
    /// named here. A name sipnab's environment does not hold passes nothing.
    #[arg(
        help_heading = "Event execution",
        long = "exec-pass-env",
        value_name = "NAME",
        value_delimiter = ',',
        value_parser = parse_env_name,
        action = clap::ArgAction::Append
    )]
    pub exec_pass_env: Vec<String>,
}

/// Parse one `--exec-pass-env` name, refusing one that is not a portable
/// environment variable name.
fn parse_env_name(s: &str) -> Result<String, String> {
    match crate::security::hook_env::name_problem(s) {
        None => Ok(s.to_string()),
        Some(problem) => Err(problem),
    }
}

/// `Network listeners` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct ListenerArgs {
    /// TLS profile of every TLS listener and client: hybrid (default; TLS 1.3
    /// and 1.2, X25519MLKEM768 first with classical fallback), approved (the
    /// same without X25519 alone and ChaCha20-Poly1305; the coming default) or
    /// cnsa2 (TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024 and ML-DSA-87 only;
    /// anything else is refused). Overrides `[tls] profile`.
    #[arg(help_heading = "Network listeners", long, value_name = "PROFILE")]
    pub tls_profile: Option<crate::config::TlsProfile>,

    /// Let TLS peers in that have no post-quantum key exchange (ML-KEM, FIPS
    /// 203), and TLS 1.2, even when `[tls] allow_classical_tls = false` says
    /// not to. This is the default. Whoever records such a connection now can
    /// read it once a quantum computer can break elliptic curves. The last of
    /// `--allow-classical-tls` / `--no-classical-tls` typed wins.
    #[arg(
        help_heading = "Network listeners",
        long,
        overrides_with = "no_classical_tls"
    )]
    pub allow_classical_tls: bool,

    /// Refuse every TLS peer, client or server, that has no post-quantum key
    /// exchange: only TLS 1.3 with X25519MLKEM768 or SecP256r1MLKEM768.
    /// Sets `[tls] allow_classical_tls` to false.
    #[arg(
        help_heading = "Network listeners",
        long,
        overrides_with = "allow_classical_tls"
    )]
    pub no_classical_tls: bool,

    /// Take `http://` in the URLs this run sends to, to this machine only:
    /// every address the URL's host resolves to must be loopback. For
    /// --vcon-forward-url, --vcon-fetch-url, --fleet-report-url and the
    /// `[[vcon.enrich]]` services. Each has its own `allow_http` key.
    #[arg(help_heading = "Network listeners", long)]
    pub allow_http: bool,

    /// Enable Prometheus metrics endpoint (e.g., "127.0.0.1:9090"). Needs
    /// --metrics-tls-cert and --metrics-tls-key (`sipnab cert create` makes
    /// both), or on loopback --metrics-plain-http. A non-loopback bind (e.g.
    /// "0.0.0.0:9090") also needs --metrics-auth-file or --metrics-auth.
    #[arg(help_heading = "Network listeners", long, value_name = "ADDR")]
    pub metrics: Option<String>,

    /// HTTP Basic auth credentials (`user:pass`) required by the metrics
    /// endpoint. When set, requests must send `Authorization: Basic <base64>`.
    /// Prefer --metrics-auth-file so the secret is not visible in the process
    /// list. Basic credentials are base64-encoded, not encrypted: serve the
    /// endpoint over HTTPS (--metrics-tls-cert) for non-loopback exposure.
    #[arg(help_heading = "Network listeners", long, value_name = "USER:PASS")]
    pub metrics_auth: Option<String>,

    /// Read the metrics Basic-auth `user:pass` from a file (contents trimmed),
    /// keeping the secret out of the process list. Takes precedence over
    /// --metrics-auth when both are set.
    #[arg(help_heading = "Network listeners", long, value_name = "FILE")]
    pub metrics_auth_file: Option<std::path::PathBuf>,

    /// Additional `Host` header values the metrics endpoint accepts
    /// (repeatable), against DNS rebinding. Accepted by default:
    /// `localhost`, `127.0.0.1`, `::1` and the bound address, on any port
    /// (any IP address on a `0.0.0.0` / `::` bind). Add the name Prometheus
    /// scrapes by; `name:port` pins the port. `*` disables the check (not
    /// recommended).
    #[arg(
        help_heading = "Network listeners",
        long,
        value_name = "HOST",
        requires = "metrics"
    )]
    pub metrics_allowed_host: Vec<String>,

    /// Report this run's heartbeat to a fleet center (`sipnab fleet serve`)
    /// at this URL: `https://HOST:PORT`. Each
    /// heartbeat carries this run's inventory (`GET /v1/inventory`) and
    /// waits in --fleet-spool-dir until the center takes it. Overrides
    /// `[fleet] report_url`. See docs/fleet.md.
    #[arg(help_heading = "Fleet", long, value_name = "URL")]
    pub fleet_report_url: Option<String>,

    /// The file holding this member's `fleet-report` token, minted with the
    /// center's key and the member's name as --token-id. Readable by this
    /// user only; read again when it changes, so a new token needs no
    /// restart. Overrides `[fleet] report_token_file`.
    #[arg(help_heading = "Fleet", long, value_name = "FILE")]
    pub fleet_report_token_file: Option<std::path::PathBuf>,

    /// A PEM CA file to trust for the center instead of the host's CA
    /// bundle. Overrides `[fleet] report_ca_file`.
    #[arg(help_heading = "Fleet", long, value_name = "FILE")]
    pub fleet_report_ca_file: Option<std::path::PathBuf>,

    /// The client certificate (PEM chain, this member's own first) this
    /// member presents to a center that asks for one
    /// (`sipnab fleet serve --tls-client-auth`). Needs
    /// --fleet-report-client-key-file. Both files are read again when they
    /// change, so a renewed certificate needs no restart. Overrides
    /// `[fleet] report_client_cert_file`.
    #[arg(help_heading = "Fleet", long, value_name = "FILE")]
    pub fleet_report_client_cert_file: Option<std::path::PathBuf>,

    /// The private key (PEM) of --fleet-report-client-cert-file: an ECDSA,
    /// Ed25519, RSA or ML-DSA key. Refused when every user can read or write
    /// it. Overrides `[fleet] report_client_key_file`.
    #[arg(help_heading = "Fleet", long, value_name = "FILE")]
    pub fleet_report_client_key_file: Option<std::path::PathBuf>,

    /// The directory heartbeats wait in until the center takes them,
    /// created when absent. It keeps at most `[fleet] spool_max_files` of
    /// them (default 2880), the oldest going first. Overrides
    /// `[fleet] spool_dir`.
    #[arg(help_heading = "Fleet", long, value_name = "DIR")]
    pub fleet_spool_dir: Option<std::path::PathBuf>,

    /// Serve the metrics endpoint over HTTPS with this certificate chain
    /// (PEM, leaf first). Needs --metrics-tls-key. TLS 1.2 and 1.3 (TLS 1.3
    /// alone under `--tls-profile cnsa2`).
    #[arg(
        help_heading = "Network listeners",
        long,
        value_name = "FILE",
        value_parser = non_empty_text(),
        requires = "metrics"
    )]
    pub metrics_tls_cert: Option<String>,

    /// Private key (PEM) for --metrics-tls-cert. sipnab refuses a key that
    /// every user on the host can read (`chmod 600` it, or `640` with the
    /// service account's group).
    #[arg(
        help_heading = "Network listeners",
        long,
        value_name = "FILE",
        value_parser = non_empty_text(),
        requires = "metrics"
    )]
    pub metrics_tls_key: Option<String>,

    /// Serve the metrics endpoint over plain HTTP on a loopback address,
    /// without --metrics-tls-cert. While sipnab is down, any local program
    /// can take the port; sipnab logs a warning at each start.
    #[arg(
        help_heading = "Network listeners",
        long = "metrics-plain-http",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool),
        requires = "metrics"
    )]
    pub metrics_plain_http: Option<bool>,

    /// Serve the metrics endpoint over plain HTTP on an address that is not
    /// loopback, without --metrics-tls-cert: only for a TLS proxy in front,
    /// as in a container. The credential and the metrics then cross that
    /// network in clear text, and sipnab logs a warning at each start.
    #[arg(
        help_heading = "Network listeners",
        long = "metrics-insecure-plain-http-on-network",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool),
        requires = "metrics"
    )]
    pub metrics_insecure_plain_http_on_network: Option<bool>,

    /// Enable REST API endpoint (e.g., "127.0.0.1:8080"). Needs
    /// --api-tls-cert and --api-tls-key (`sipnab cert create` makes both), or
    /// on loopback --api-plain-http. A non-loopback bind (e.g.
    /// "0.0.0.0:8443") also needs a token.
    #[arg(help_heading = "Network listeners", long, value_name = "ADDR")]
    pub api: Option<String>,

    /// API key for REST API authentication (static shared secret, no expiry).
    #[arg(
        help_heading = "Network listeners",
        long,
        value_name = "KEY",
        env = "SIPNAB_API_KEY",
        hide_env_values = true
    )]
    pub api_key: Option<String>,

    /// HMAC signing key for REST API self-describing bearer tokens
    /// (repeatable). The FIRST key mints; ALL keys are accepted on verify,
    /// enabling signing-key rotation with overlap. Also read from
    /// SIPNAB_API_SIGNING_KEY.
    #[arg(
        help_heading = "Network listeners",
        long = "api-signing-key",
        value_name = "KEY",
        env = "SIPNAB_API_SIGNING_KEY",
        hide_env_values = true
    )]
    pub api_signing_key: Vec<String>,

    /// Read one REST API HMAC signing key from a file (contents trimmed).
    /// Prepended to any --api-signing-key values so it is the minting key.
    #[arg(
        help_heading = "Network listeners",
        long = "api-signing-key-file",
        value_name = "FILE"
    )]
    pub api_signing_key_file: Option<String>,

    /// Revocation denylist file for REST API tokens, one entry per line (blanks
    /// and `#` comments ignored): a token `id`, `jti:<jti>` for one token, or
    /// `<id> not-before=<RFC 3339 time>` for those minted before it. Reloaded
    /// when the file changes.
    #[arg(
        help_heading = "Network listeners",
        long = "api-revoked-file",
        value_name = "FILE"
    )]
    pub api_revoked_file: Option<String>,

    /// TTL in seconds for a minted REST API token (used with --mint-token).
    /// 3600 when not given, except that a `--token-scope fleet-report`
    /// token needs it given.
    #[arg(
        help_heading = "Network listeners",
        long = "api-token-ttl",
        value_name = "SECS"
    )]
    pub api_token_ttl: Option<i64>,

    /// Serve the REST API over HTTPS with this certificate chain (PEM, leaf
    /// first). Needs --api-tls-key. TLS 1.2 and 1.3 (TLS 1.3 alone under
    /// `--tls-profile cnsa2`); ALPN http/1.1.
    #[arg(
        help_heading = "Network listeners",
        long,
        value_name = "FILE",
        value_parser = non_empty_text()
    )]
    pub api_tls_cert: Option<String>,

    /// Private key (PEM) for --api-tls-cert. sipnab refuses a key that every
    /// user on the host can read (`chmod 600` it, or `640` with the service
    /// account's group).
    #[arg(
        help_heading = "Network listeners",
        long,
        value_name = "FILE",
        value_parser = non_empty_text()
    )]
    pub api_tls_key: Option<String>,

    /// Ask REST API clients for a certificate issued by this CA (PEM). Needs
    /// --api-tls-cert. Alone it means --api-tls-client-auth required. The
    /// bearer token is still checked: a certificate never replaces it.
    #[arg(
        help_heading = "Network listeners",
        long,
        value_name = "FILE",
        value_parser = non_empty_text()
    )]
    pub api_tls_client_ca: Option<String>,

    /// When the REST API asks for a client certificate: off, optional
    /// (verified when sent) or required (a handshake without one is
    /// refused). Default: required with --api-tls-client-ca, else off.
    #[arg(help_heading = "Network listeners", long, value_name = "MODE")]
    pub api_tls_client_auth: Option<crate::config::ClientAuthMode>,

    /// Serve the REST API over plain HTTP on a loopback address, without
    /// --api-tls-cert. While sipnab is down, any local program can take the
    /// port; sipnab logs a warning at each start.
    #[arg(
        help_heading = "Network listeners",
        long = "api-plain-http",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool),
        requires = "api"
    )]
    pub api_plain_http: Option<bool>,

    /// Serve the REST API over plain HTTP on an address that is not
    /// loopback, without --api-tls-cert: only for a TLS proxy in front, as in
    /// a container. Tokens and call data then cross that network in clear
    /// text, and sipnab logs a warning at each start.
    #[arg(
        help_heading = "Network listeners",
        long = "api-insecure-plain-http-on-network",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool),
        requires = "api"
    )]
    pub api_insecure_plain_http_on_network: Option<bool>,

    /// Maximum API requests handled at once; sipnab answers 503 to a request
    /// past it. `0` means no limit.
    #[arg(
        help_heading = "Network listeners",
        long,
        value_name = "N",
        default_value = "100"
    )]
    pub api_max_conn: u32,

    /// Additional `Host` header values the REST API accepts (repeatable),
    /// against DNS rebinding. Accepted by default: `localhost`, `127.0.0.1`,
    /// `::1` and the bound address, on any port (any IP address on a
    /// `0.0.0.0` / `::` bind). Add the name clients use, such as a reverse
    /// proxy's public name; `name:port` pins the port. `*` disables the check
    /// (not recommended). Replaces `[api] allowed_hosts`.
    #[arg(help_heading = "Network listeners", long, value_name = "HOST")]
    pub api_allowed_host: Vec<String>,

    /// Serve the web console at `/console/` on the REST API listener
    /// (`[api] console`, default off). Needs `--api`: this flag without
    /// `--api` is refused. The console is static
    /// files that call `/v1/` with the bearer token you paste into the page;
    /// it adds no listener and no access of its own.
    /// `--api-console=false` turns it off over a config that turns it on.
    #[arg(
        help_heading = "Network listeners",
        long = "api-console",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool)
    )]
    pub api_console: Option<bool>,

    /// Metrics scrapes served at once before further ones get `503`
    /// (default 16). Config: `[limits] metrics_max_conn`.
    ///
    /// The gate exists so a burst of slow clients cannot exhaust threads and
    /// take monitoring down. Sixteen suits one Prometheus; an HA pair,
    /// a federating parent, a `remote_write` shard, an alertmanager sidecar and
    /// one engineer's `curl` reach it without anything unusual happening — and
    /// a refused scrape leaves a hole in the series that reads as a capture
    /// that died rather than as a busy endpoint.
    #[arg(
        help_heading = "Network listeners",
        long = "metrics-max-conn",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub metrics_max_conn: Option<u64>,

    /// Rows one list-style REST response may return (default 1000). Config:
    /// `[limits] api_max_rows`.
    ///
    /// The REST counterpart of `--mcp-max-rows`, and settable for the same
    /// reason that one is: the right ceiling is a property of the CONSUMER
    /// rather than of sipnab. A batch consumer piping `/v1/dialogs` to a file
    /// wants every row; a dashboard drawing a table wants far fewer. A caller
    /// may always ask for less with `?limit=`; nothing it can send asks for
    /// more than this.
    #[arg(
        help_heading = "Network listeners",
        long = "api-max-rows",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub api_max_rows: Option<u64>,

    /// Let REST clients query the relay named by `--rtpengine-control`
    /// through the six `GET /v1/relay/` routes (`stats`, `stats/names`,
    /// `stats/call/{call_id}`, `compare/{call_id}`, `holdings` and
    /// `holdings/{call_id}`), which transmit.
    ///
    /// The REST counterpart of `--mcp-allow-relay-query`, off for the same
    /// reason: every other REST answer comes from bytes sipnab already holds,
    /// and these put a packet on the network at the address `--rtpengine-control`
    /// names -- never one a client chooses. Without this flag the relay routes
    /// answer `not_permitted`; without `--rtpengine-control`, or on a run
    /// reading a file, they answer `not_configured` / `not_permitted` and say
    /// which is missing. Starting a poll is not offered over REST;
    /// `GET /v1/relay/stats/polled` reads what this run's
    /// `--relay-stats-interval` poll obtained, sends nothing and needs no flag.
    #[arg(help_heading = "Network listeners", long = "api-allow-relay-query")]
    pub api_allow_relay_query: bool,

    /// Let REST clients read a vCon from the operator's `[vcon_fetch]`
    /// store by uuid (`GET /v1/vcon/fetch/{uuid}`), which connects to it.
    ///
    /// The REST counterpart of `--mcp-allow-vcon-fetch`, off for the same
    /// reason: every other REST answer comes from bytes sipnab already
    /// holds, and this one opens a connection to the store `[vcon_fetch] url`
    /// names, with the credential and decryption key `[vcon_fetch]` names --
    /// never a URL or key a client chooses. Without this flag the route
    /// answers 503 naming it; without `[vcon_fetch] url`, 503 naming the key.
    /// The container comes back in the answer; no file is written.
    #[arg(help_heading = "Network listeners", long = "api-allow-vcon-fetch")]
    pub api_allow_vcon_fetch: bool,

    /// Directory of capture files `GET /v1/captures/compare` may diff.
    ///
    /// The REST counterpart of `--mcp-file-root`, and off for the same reason:
    /// every other REST answer comes from bytes sipnab already holds, while this
    /// reads FILES a client names. It takes a FILENAME, never a path — anything
    /// with a separator, a `..`, or an absolute prefix is rejected before
    /// touching the filesystem, and a symlink that resolves out of the root is
    /// refused at open. Without this flag the route answers `not_configured`.
    /// Naming one directory means the worst a client can do is name files inside
    /// it.
    #[arg(
        help_heading = "Network listeners",
        long = "api-file-root",
        value_name = "DIR"
    )]
    pub api_file_root: Option<String>,

    /// Accept the `Sipnab-Archive-Password` request header from a client that
    /// is not on this host. With `--api-insecure-plain-http-on-network`, a
    /// password from a remote client crosses the network in the clear unless
    /// a TLS proxy in front terminates the connection: that is your job when
    /// you pass both. Without this flag, only a loopback client (a local tool,
    /// or a proxy on this host) may send one, and a remote one is answered
    /// 403, also over HTTPS.
    #[arg(
        help_heading = "Network listeners",
        long = "api-accept-archive-passwords"
    )]
    pub api_accept_archive_passwords: bool,

    /// REST requests one client IP may make per second (`0` = unlimited,
    /// default 100). Config: `[limits] api_rate_limit_per_peer`.
    ///
    /// A peer is the source address, so a dashboard polling `/v1/streams` on a
    /// short timer, or several collectors behind one NAT, share a single
    /// allowance and get `503` with nothing they can do about it (`503` and
    /// not `429`: the limiter runs before authentication, so the refusal says
    /// nothing about the credential). The per-peer accounting matches
    /// `--mcp-rate-limit-per-peer` and `--hep-rate-limit-per-peer`, `0`
    /// included: it disables the cap here too, and never means "refuse
    /// everything".
    #[arg(
        help_heading = "Network listeners",
        long = "api-rate-limit-per-peer",
        value_name = "N"
    )]
    pub api_rate_limit_per_peer: Option<u32>,
}

/// `MCP (Model Context Protocol)` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct McpArgs {
    /// Run sipnab as an MCP server (Model Context Protocol). Default
    /// transport is stdio, which owns stdout: Implies --no-tui. With
    /// --mcp-transport http (requires the mcp-http feature) the TUI stays up
    /// beside the server unless -N is given.
    #[arg(help_heading = "MCP (Model Context Protocol)", long)]
    pub mcp: bool,

    /// MCP transport: "stdio" (default) or "http".
    ///
    /// Accepts only `stdio` or `http`; any other value is rejected at parse
    /// time, whether or not `--mcp` is set.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-transport",
        value_name = "TRANSPORT",
        value_enum,
        default_value_t = McpTransport::Stdio
    )]
    pub mcp_transport: McpTransport,

    /// Bind address for the HTTP MCP transport (default 127.0.0.1:8731).
    /// Needs --mcp-tls-cert and --mcp-tls-key (`sipnab cert create` makes
    /// both), or on loopback --mcp-plain-http. A non-loopback bind also needs
    /// a token.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-bind",
        value_name = "ADDR"
    )]
    pub mcp_bind: Option<String>,

    /// Bearer token for HTTP MCP transport. Reads from env SIPNAB_MCP_TOKEN
    /// when not given via the flag. A non-loopback bind needs this or a
    /// signing key (--mcp-signing-key).
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-token",
        value_name = "TOKEN"
    )]
    pub mcp_token: Option<String>,

    /// Read the MCP bearer token from a file (preferred over env in
    /// systemd units).
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-token-file",
        value_name = "FILE"
    )]
    pub mcp_token_file: Option<String>,

    /// Serve MCP over HTTP with HTTPS, using this certificate chain (PEM,
    /// leaf first). Needs --mcp-tls-key and --mcp-transport http. TLS 1.2
    /// and 1.3 (TLS 1.3 alone under `--tls-profile cnsa2`); ALPN http/1.1.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-tls-cert",
        value_name = "FILE",
        value_parser = non_empty_text()
    )]
    pub mcp_tls_cert: Option<String>,

    /// Private key (PEM) for --mcp-tls-cert. sipnab refuses a key that every
    /// user on the host can read (`chmod 600` it, or `640` with the service
    /// account's group).
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-tls-key",
        value_name = "FILE",
        value_parser = non_empty_text()
    )]
    pub mcp_tls_key: Option<String>,

    /// Ask MCP over HTTP clients for a certificate issued by this CA (PEM).
    /// Needs --mcp-tls-cert. Alone it means --mcp-tls-client-auth required.
    /// The bearer token is still checked: a certificate never replaces it.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-tls-client-ca",
        value_name = "FILE",
        value_parser = non_empty_text()
    )]
    pub mcp_tls_client_ca: Option<String>,

    /// When MCP over HTTP asks for a client certificate: off, optional
    /// (verified when sent) or required (a handshake without one is
    /// refused). Default: required with --mcp-tls-client-ca, else off.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-tls-client-auth",
        value_name = "MODE"
    )]
    pub mcp_tls_client_auth: Option<crate::config::ClientAuthMode>,

    /// Serve MCP over plain HTTP on a loopback address, without
    /// --mcp-tls-cert. While sipnab is down, any local program can take the
    /// port; sipnab logs a warning at each start. Needs --mcp-transport http.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-plain-http",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool)
    )]
    pub mcp_plain_http: Option<bool>,

    /// Serve MCP over plain HTTP on an address that is not loopback, without
    /// --mcp-tls-cert: only for a TLS proxy in front, as in a container.
    /// Tokens and call data then cross that network in clear text, and sipnab
    /// logs a warning at each start. Needs --mcp-transport http.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-insecure-plain-http-on-network",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool)
    )]
    pub mcp_insecure_plain_http_on_network: Option<bool>,

    /// HMAC signing key for HTTP MCP self-describing bearer tokens
    /// (repeatable). The FIRST key mints; ALL keys are accepted on verify,
    /// enabling signing-key rotation with overlap. Also read from
    /// SIPNAB_MCP_SIGNING_KEY.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-signing-key",
        value_name = "KEY",
        env = "SIPNAB_MCP_SIGNING_KEY",
        hide_env_values = true
    )]
    pub mcp_signing_key: Vec<String>,

    /// Read one HTTP MCP HMAC signing key from a file (contents trimmed).
    /// Prepended to any --mcp-signing-key values so it is the minting key.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-signing-key-file",
        value_name = "FILE"
    )]
    pub mcp_signing_key_file: Option<String>,

    /// Revocation denylist file for HTTP MCP tokens, one entry per line, in the
    /// form of `--api-revoked-file` (blanks and `#` comments ignored). Reloaded
    /// when the file changes.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-revoked-file",
        value_name = "FILE"
    )]
    pub mcp_revoked_file: Option<String>,

    /// TTL in seconds for a minted HTTP MCP token (used with --mint-token).
    /// 3600 when not given.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-token-ttl",
        value_name = "SECS"
    )]
    pub mcp_token_ttl: Option<i64>,

    /// Append every MCP tool call to this file, one JSON record per line.
    ///
    /// The tool-call record already rides the normal log under the `mcp_audit`
    /// target, which is a console view: `SIPNAB_LOG` filters it and `--quiet`
    /// suppresses it. This is the durable copy for the question the record is
    /// actually kept for — what did an agent look at in this capture — which
    /// is asked later, by somebody who did not choose the log level.
    ///
    /// The file is opened for APPEND and is never truncated, so restarts and a
    /// second sipnab on the same path add to it rather than replace it. Each
    /// record carries a sequence number, so a reader can see a gap. Created
    /// mode 0600 if absent, because the record carries tool arguments.
    ///
    /// **A call that cannot be written is refused.** An audit trail that
    /// silently skipped the calls it could not record would be worse than
    /// none, so a full disk stops the answers rather than the recording. Leave
    /// the flag off and nothing changes.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-audit-file",
        value_name = "FILE"
    )]
    pub mcp_audit_file: Option<String>,

    /// Maximum tool calls the MCP server runs at once (`0` = unlimited).
    ///
    /// A call that cannot take a slot immediately is refused with a
    /// retry-shortly error, not queued: queueing an unbounded backlog behind
    /// the cap is the resource exhaustion the cap exists to prevent. The
    /// default mirrors `--api-max-conn`; it bounds a flooding client without
    /// impeding an agent's ordinary handful of parallel calls. Applies to both
    /// stdio and HTTP servers, though a network-exposed HTTP server is the case
    /// it matters for.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-max-concurrent",
        value_name = "N",
        default_value = "100"
    )]
    pub mcp_max_concurrent: u32,

    /// Which tools the MCP server registers: a comma-separated list of
    /// bundles (`core`, `signaling`, `captures`, `security`, `media`, `relay`,
    /// `tfps`, `server`, `vcon`, `tls`), tool names, `[mcp.bundles]` names, or
    /// `full` (every tool, the default). Replaces `[mcp] tools`.
    ///
    /// Every registered tool's name, description and JSON schema is sent on
    /// `tools/list` and then carried in the model's context for the session,
    /// before the agent has asked anything. On a client with a small context
    /// window that fixed cost is worth cutting; on a batch client it is not.
    /// An unknown name refuses the run.
    //
    // What each bundle holds is [`crate::mcp_profile::BUNDLES`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-tools",
        value_name = "LIST"
    )]
    pub mcp_tools: Option<String>,

    /// Send each tool's output schema on `tools/list` (`[mcp] output_schemas`,
    /// default off). Output schemas are optional in MCP and are most of the
    /// bytes a tool costs; responses carry the same JSON either way.
    /// `--mcp-output-schemas=false` turns them off over a config that turns
    /// them on.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-output-schemas",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::value_parser!(bool)
    )]
    pub mcp_output_schemas: Option<bool>,

    /// One-way network delay of the observed path, in milliseconds.
    ///
    /// The one MOS input a passive tap cannot measure. Declaring it beats an
    /// RTCP-reported round trip, which an unauthenticated packet can move.
    /// With no declared delay and no round trip from RTCP, sipnab assumes
    /// 100 ms and marks the figure as assumed.
    //
    // See [`crate::rtp::quality::DelaySource`]. No clap `default_value`, for
    // the reason given on `--mcp-max-rows`.
    #[arg(
        help_heading = "Analysis",
        long = "one-way-delay",
        value_name = "MS",
        value_parser = parse_non_negative_finite
    )]
    pub one_way_delay_ms: Option<f64>,

    /// Post-dial delay, in seconds, over which a call is reported as slow.
    ///
    /// The default is ITU-T E.721's 95th-percentile target for an
    /// INTERNATIONAL connection, because a capture does not say what kind of
    /// call it holds. A network that knows its own traffic is local or toll
    /// wants a tighter number (6.0 and 8.0 respectively). Config:
    /// `[diagnosis] post_dial_delay_secs`.
    #[arg(
        help_heading = "Analysis",
        long = "pdd-threshold",
        value_name = "SECS",
        value_parser = parse_positive_finite
    )]
    pub pdd_threshold_secs: Option<f64>,

    /// Seconds a `2xx` may go unacknowledged before the missing `ACK` is
    /// reported as a fault rather than as a capture that stopped early.
    /// Default: RFC 3261 Timer H (32 s). Config:
    /// `[diagnosis] ack_timeout_secs`.
    #[arg(
        help_heading = "Analysis",
        long = "ack-timeout",
        value_name = "SECS",
        value_parser = parse_positive_finite
    )]
    pub ack_timeout_secs: Option<f64>,

    /// Seconds an `INVITE` may sit without a final response before the silence
    /// is reported. Default: RFC 3261 Timer C (180 s). Below it, every call
    /// still ringing when the capture stopped is reported. Config:
    /// `[diagnosis] no_final_response_secs`.
    #[arg(
        help_heading = "Analysis",
        long = "no-final-response-timeout",
        value_name = "SECS",
        value_parser = parse_positive_finite
    )]
    pub no_final_response_secs: Option<f64>,

    /// Percentage difference between the two legs' durations that counts as
    /// asymmetric. Config: `[diagnosis] duration_asymmetry_pct`.
    #[arg(
        help_heading = "Analysis",
        long = "duration-asymmetry-pct",
        value_name = "PCT",
        value_parser = parse_asymmetry_pct
    )]
    pub duration_asymmetry_pct: Option<f64>,

    /// Absolute difference, in seconds, between the two legs' durations that
    /// counts as asymmetric. Both this and the percentage must be exceeded,
    /// so raising either one alone quiets the detection. Config:
    /// `[diagnosis] duration_asymmetry_secs`.
    #[arg(
        help_heading = "Analysis",
        long = "duration-asymmetry-secs",
        value_name = "SECS",
        value_parser = parse_positive_finite
    )]
    pub duration_asymmetry_secs: Option<f64>,

    /// Milliseconds after the `200 OK` that media may start before it is
    /// reported as late. Config: `[diagnosis] late_media_ms`.
    #[arg(
        help_heading = "Analysis",
        long = "late-media-ms",
        value_name = "MS",
        value_parser = clap::value_parser!(i64).range(1..)
    )]
    pub late_media_ms: Option<i64>,

    /// Share of a call's packets, as a fraction of 1, that must be comfort
    /// noise before comfort noise is accepted as the explanation for
    /// one-directional media. Default 0.3. Config:
    /// `[diagnosis] cn_suppression_ratio`.
    ///
    /// The one threshold that SUPPRESSES a finding, so its failure is silence:
    /// a VoLTE or mobile trunk with aggressive VAD routinely passes 30 % CN,
    /// and above the ratio one-way audio is never reported on that trunk.
    /// Raise it toward 1 on such a trunk; lower it where a call carrying any
    /// comfort noise at all is still expected to be bidirectional.
    ///
    /// Refused at 0 and above 1, on the command line and in the config file.
    //
    // Refused in clap and in `crate::config::DiagnosisConfig::validate`, so
    // the file is not the lenient way in. The default lives in
    // [`crate::rtp::diagnosis::AsymmetryThresholds::BUILT_IN`].
    #[arg(
        help_heading = "Analysis",
        long = "cn-suppression-ratio",
        value_name = "RATIO",
        value_parser = parse_cn_suppression_ratio
    )]
    pub cn_suppression_ratio: Option<f64>,

    /// Jitter, in milliseconds, at or above which the color column turns
    /// yellow (default 30.0). Config: `[quality] jitter_warn_ms`.
    //
    // None of the eight quality flags carries a clap `default_value`, for the
    // reason spelled out on [`Self::mcp_max_rows`]: a populated field cannot
    // tell "not typed" from "typed the default", and its config key would
    // have nothing left to override.
    #[arg(
        help_heading = "Analysis",
        long = "jitter-warn-ms",
        value_name = "MS",
        value_parser = parse_non_negative_finite
    )]
    pub jitter_warn_ms: Option<f64>,

    /// Jitter, in milliseconds, at or above which the color column turns red
    /// (default 50.0). Config: `[quality] jitter_bad_ms`.
    #[arg(
        help_heading = "Analysis",
        long = "jitter-bad-ms",
        value_name = "MS",
        value_parser = parse_non_negative_finite
    )]
    pub jitter_bad_ms: Option<f64>,

    /// Packet loss, in percent, at or above which the color column turns
    /// yellow (default 1.0). Config: `[quality] loss_warn_pct`.
    #[arg(
        help_heading = "Analysis",
        long = "loss-warn-pct",
        value_name = "PCT",
        value_parser = parse_loss_boundary
    )]
    pub loss_warn_pct: Option<f64>,

    /// Packet loss, in percent, at or above which the color column turns red
    /// (default 5.0). Config: `[quality] loss_bad_pct`.
    #[arg(
        help_heading = "Analysis",
        long = "loss-bad-pct",
        value_name = "PCT",
        value_parser = parse_loss_boundary
    )]
    pub loss_bad_pct: Option<f64>,

    /// MOS below which the color column turns yellow (default 4.0). MOS bands
    /// run downward, so this must sit at or above `--mos-bad`. Config:
    /// `[quality] mos_warn`.
    #[arg(
        help_heading = "Analysis",
        long = "mos-warn",
        value_name = "MOS",
        value_parser = parse_mos_boundary
    )]
    pub mos_warn: Option<f64>,

    /// MOS below which the color column turns red (default 3.0).
    /// Config: `[quality] mos_bad`.
    #[arg(
        help_heading = "Analysis",
        long = "mos-bad",
        value_name = "MOS",
        value_parser = parse_mos_boundary
    )]
    pub mos_bad: Option<f64>,

    /// Round trip, in milliseconds, at or above which the color column turns
    /// yellow (default 300.0). Config: `[quality] rtt_warn_ms`.
    #[arg(
        help_heading = "Analysis",
        long = "rtt-warn-ms",
        value_name = "MS",
        value_parser = parse_non_negative_finite
    )]
    pub rtt_warn_ms: Option<f64>,

    /// Round trip, in milliseconds, at or above which the color column turns
    /// red (default 800.0). Config: `[quality] rtt_bad_ms`.
    #[arg(
        help_heading = "Analysis",
        long = "rtt-bad-ms",
        value_name = "MS",
        value_parser = parse_non_negative_finite
    )]
    pub rtt_bad_ms: Option<f64>,

    /// Maximum rows in one list-style MCP response (default 1000).
    //
    // Deliberately has NO clap `default_value`: that is what made
    // `[display] color` and `[security] kill_response` unreachable from
    // config — clap fills the field whether or not the operator typed the
    // flag, so "not given" and "given the default" become indistinguishable
    // and the config key has nothing to override. The default lives in
    // [`Cli::DEFAULT_MCP_MAX_ROWS`] and is applied by
    // [`Cli::mcp_row_cap`].
    ///
    /// The right ceiling belongs to the CONSUMER, not to sipnab: an agent with
    /// a small context window wants far fewer than 1000 rows and a batch
    /// consumer piping to a file wants far more.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-max-rows",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub mcp_max_rows: Option<u64>,

    /// Maximum bytes of SIP body or matched snippet in one MCP response
    /// (default 4096).
    ///
    /// `--mcp-max-rows` for the WIDTH of a row rather than their number, and
    /// the tighter of the two on a body question: a caller may ask for one
    /// dialog and still be answered with a clipped `INVITE`. An SDP body
    /// carrying a dozen codecs and ICE candidates passes the 4096-byte
    /// default, and the agent reading the clipped half cannot tell a truncated
    /// answer from a short one.
    //
    // No clap `default_value`, for the reason given on
    // [`Self::mcp_max_rows`]. The default lives in
    // [`crate::mcp::shape::DEFAULT_MAX_BODY_BYTES`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-max-body-bytes",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub mcp_max_body_bytes: Option<u64>,
    /// Maximum bytes of ONE whole paged MCP response (default 1048576).
    ///
    /// `--mcp-max-rows` bounds how many rows a page carries and
    /// `--mcp-max-body-bytes` how wide one body in a row can be; neither
    /// bounds the page as a whole, and a page of rows that are each within
    /// both can still exceed what a small model can read. Past this ceiling
    /// a paged tool drops whole rows from the end of the page and answers
    /// `truncated_by: "bytes"` with a `next_cursor` to the rest. A caller
    /// narrows it per call with `max_response_bytes`, and cannot exceed it.
    //
    // No clap `default_value`, for the reason given on
    // [`Self::mcp_max_rows`]. The default lives in
    // [`Cli::DEFAULT_MCP_MAX_RESPONSE_BYTES`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-max-response-bytes",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub mcp_max_response_bytes: Option<u64>,
    /// Longest wait ONE `await_condition` MCP call may take, in seconds
    /// (default 60).
    ///
    /// `--mcp-max-rows` bounds how much an answer carries; this bounds how
    /// long a caller may occupy a `--mcp-max-concurrent` permit while
    /// producing no answer at all. `await_condition` exists so an agent can
    /// wait for a condition on a live capture instead of re-asking
    /// `tail_dialogs` and paying a model turn per empty reply — and an
    /// unbounded wait is a held connection by another name.
    ///
    /// sipnab CLAMPS a larger request to it and says so in the response,
    /// which is what `--mcp-max-rows` does with an over-large `limit`.
    ///
    /// It also bounds `wait_seconds` on `find_in_captures` and
    /// `find_in_captures_status`: how long one of those calls waits for a
    /// background sweep before it answers with the running job.
    //
    // No clap `default_value`, for the reason given on
    // [`Self::mcp_max_rows`]. The default lives in
    // [`Cli::DEFAULT_MCP_MAX_WAIT_SECONDS`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-max-wait-seconds",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub mcp_max_wait_seconds: Option<u64>,

    /// Findings `save_findings` accepts before refusing further writes
    /// (default 1000). Config: `[limits] mcp_max_findings`.
    ///
    /// The one WRITE budget on this surface, and the opposite direction from
    /// `--mcp-max-rows` and `--mcp-max-body-bytes`: it bounds what an agent
    /// puts into the operator's journal rather than what it may read. Past it
    /// the write is refused and says so; nothing is evicted to make room,
    /// because a finding is a log line the journal already holds and there is
    /// no retained copy a newer one could displace. Raise it for a long agent
    /// session on a large capture, where a thousand annotations is a session
    /// doing its job.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-max-findings",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub mcp_max_findings: Option<u64>,

    /// Files one `find_in_captures` sweep may open (default 20, maximum
    /// 4294967295). Config: `[limits] mcp_sweep_max_files`.
    ///
    /// The ceiling on the tool's per-call `max_files`: a larger request is
    /// clamped to it, and `0` or no request means this value. A rotated spool
    /// of forty files needs 40 here before one sweep can reach the oldest
    /// file. The response reports `files_examined`, `files_total` and
    /// `complete`, so a sweep this stopped early says so.
    //
    // No clap `default_value`, for the reason given on
    // [`Self::mcp_max_rows`]. The default lives in
    // [`Cli::DEFAULT_MCP_SWEEP_MAX_FILES`] and the maximum in
    // [`crate::config::MAX_MCP_SWEEP_MAX_FILES`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-sweep-max-files",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..=crate::config::MAX_MCP_SWEEP_MAX_FILES)
    )]
    pub mcp_sweep_max_files: Option<u64>,

    /// Milliseconds one `find_in_captures` sweep may spend (default 30000,
    /// maximum 43200000). Config: `[limits] mcp_sweep_deadline_ms`.
    ///
    /// The ceiling on the tool's per-call `deadline_ms`, applied the same way
    /// as `--mcp-sweep-max-files`. The sweep runs on its own thread and checks
    /// it before each file and before each packet; the tool call returns a job
    /// to poll when the sweep outlasts its wait.
    //
    // No clap `default_value`, for the reason given on
    // [`Self::mcp_max_rows`]. The default lives in
    // [`Cli::DEFAULT_MCP_SWEEP_DEADLINE_MS`] and the maximum in
    // [`crate::config::MAX_MCP_SWEEP_DEADLINE_MS`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-sweep-deadline-ms",
        value_name = "MS",
        value_parser = clap::value_parser!(u64).range(1..=crate::config::MAX_MCP_SWEEP_DEADLINE_MS)
    )]
    pub mcp_sweep_deadline_ms: Option<u64>,

    /// `find_in_captures` sweeps one server runs at once (default 4, maximum
    /// 64). Config: `[limits] mcp_sweep_max_running`.
    ///
    /// Each running sweep is an OS thread reading capture files. A start past
    /// this many is refused, naming `find_in_captures_status` and
    /// `cancel_find_in_captures`, rather than queued.
    //
    // No clap `default_value`, for the reason given on
    // [`Self::mcp_max_rows`]. The default lives in
    // [`Cli::DEFAULT_MCP_SWEEP_MAX_RUNNING`] and the maximum in
    // [`crate::config::MAX_MCP_SWEEP_MAX_RUNNING`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-sweep-max-running",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..=crate::config::MAX_MCP_SWEEP_MAX_RUNNING)
    )]
    pub mcp_sweep_max_running: Option<u64>,

    /// Finished `find_in_captures` results one server holds for collection
    /// (default 16, maximum 256). Config:
    /// `[limits] mcp_sweep_max_held_results`.
    ///
    /// A result waits for its poll. Past this many finished results, the
    /// result of the earliest-started sweep is dropped first.
    //
    // No clap `default_value`, for the reason given on
    // [`Self::mcp_max_rows`]. The default lives in
    // [`Cli::DEFAULT_MCP_SWEEP_MAX_HELD_RESULTS`] and the maximum in
    // [`crate::config::MAX_MCP_SWEEP_MAX_HELD_RESULTS`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-sweep-max-held-results",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..=crate::config::MAX_MCP_SWEEP_MAX_HELD_RESULTS)
    )]
    pub mcp_sweep_max_held_results: Option<u64>,

    /// Seconds a finished `find_in_captures` result waits for its poll
    /// (default 600, maximum 43200). Config:
    /// `[limits] mcp_sweep_result_retention_secs`.
    ///
    /// Counted from the moment the sweep finished. After it, the job id is
    /// unknown and a poll of it is refused.
    //
    // No clap `default_value`, for the reason given on
    // [`Self::mcp_max_rows`]. The default lives in
    // [`Cli::DEFAULT_MCP_SWEEP_RESULT_RETENTION_SECS`] and the maximum in
    // [`crate::config::MAX_MCP_SWEEP_RESULT_RETENTION_SECS`].
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-sweep-result-retention-secs",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64).range(1..=crate::config::MAX_MCP_SWEEP_RESULT_RETENTION_SECS)
    )]
    pub mcp_sweep_result_retention_secs: Option<u64>,

    /// Maximum MCP tool calls one peer may make per second (`0` = unlimited).
    ///
    /// The other half of `--mcp-max-concurrent`, and a different question:
    /// that one bounds calls IN FLIGHT, this one bounds their ARRIVAL RATE. An
    /// agent that never exceeds the concurrency cap and simply loops as fast
    /// as it is answered is unbounded under the cap alone — it holds one slot
    /// at a time and asks again the moment it is free. A call over this cap is
    /// refused with the same retry-shortly error the concurrency cap returns,
    /// never queued.
    ///
    /// A peer is the source IP over HTTP (the address, not the socket, so
    /// reconnecting does not mint a fresh allowance) and the pipe itself over
    /// stdio. The per-peer accounting is shared with
    /// `--hep-rate-limit-per-peer`, which meters HEP packets the same way.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-rate-limit-per-peer",
        value_name = "N",
        default_value = "100"
    )]
    pub mcp_rate_limit_per_peer: u32,

    /// Additional `Host` header values the HTTP MCP server will accept
    /// (repeatable). rmcp's DNS-rebind protection defaults to allowing
    /// only `localhost`, `127.0.0.1`, and `::1`. Add the public hostname
    /// or bind IP here when clients connect via that name. Use `*` to
    /// disable host checking entirely (not recommended; pair the
    /// resulting open binding with a network-level allowlist).
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-allowed-host",
        value_name = "HOST"
    )]
    pub mcp_allowed_host: Vec<String>,

    /// Public URL clients reach this MCP server at, published as the
    /// OAuth 2.0 protected-resource identifier (RFC 9728).
    ///
    /// Setting it turns on discovery: the `401` challenge gains a
    /// `resource_metadata` parameter, and the metadata document is served
    /// unauthenticated at the well-known path [RFC 9728 section 3.1](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.1) derives from this
    /// value — `https://sipnab.example.com/mcp` publishes at
    /// `/.well-known/oauth-protected-resource/mcp`. Leave it unset and the
    /// challenge still appears; only the metadata half is off.
    ///
    /// It has to be given rather than guessed. Behind the TLS-terminating
    /// proxy this deployment expects, sipnab sees a cleartext request and no
    /// scheme, so anything it derived from the socket or the `Host` header
    /// would name `http://` for a resource the client reached over `https://`
    /// — and [RFC 9728 section 3.3](https://www.rfc-editor.org/rfc/rfc9728.html#section-3.3) makes a client that finds that mismatch discard the
    /// document. A forwarded header is not an answer either: sipnab does not
    /// trust `X-Forwarded-*` anywhere (see `--api` rate limiting).
    ///
    /// Must be absolute, `http` or `https`, with no userinfo, query or
    /// fragment; a rejected value is a startup error, not a silently wrong
    /// document.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-resource-url",
        value_name = "URL"
    )]
    pub mcp_resource_url: Option<String>,

    /// Directory the MCP file tools may read from and write to.
    ///
    /// `export_capture`, `export_audio` and `list_captures` are all confined to
    /// this directory and refuse to run without it. They take a FILENAME, never
    /// a path: anything containing a separator, a `..`, or an absolute prefix
    /// is rejected before touching the filesystem.
    ///
    /// That is the whole security model, and it is deliberately not
    /// negotiable. An agent-supplied path is an arbitrary file write wearing a
    /// feature's clothes — `export_capture(path="/etc/cron.d/x")` is a remote
    /// code execution primitive, not an export. Naming one directory means the
    /// worst an agent can do is fill it.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-file-root",
        value_name = "DIR"
    )]
    pub mcp_file_root: Option<String>,

    /// Mebibytes of raw frames to retain so a LIVE pointer can be followed.
    ///
    /// Off unless set, and off is the honest default: this is memory an
    /// operator spends on a running capture, and spending it silently is not a
    /// default anybody asked for.
    ///
    /// A capture file can seek back and hand over the real bytes. A live device
    /// or a HEP listener cannot -- sipnab holds parsed messages and not frames,
    /// which is why the export path re-synthesizes them and why a pointer into
    /// one is refused rather than answered with something plausible. This
    /// retains recent frames so that refusal becomes an answer for the window
    /// an operator paid for, and stays a refusal outside it.
    ///
    /// The ring never turns a miss into a maybe. A pointer it cannot answer
    /// says WHICH kind of miss it was -- the frame was real and has been
    /// evicted, the ring has not reached that ordinal, or nothing is kept for
    /// that source -- because those prompt three different actions and only one
    /// of them is "use a bigger ring".
    ///
    /// Mebibytes rather than a size string, matching `--vcon-max-inline-media`:
    /// one unit convention in this CLI is worth more than two spellings of the
    /// same number.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-evidence-ring",
        value_name = "MIB"
    )]
    pub mcp_evidence_ring: Option<usize>,

    /// Deprecated, and has no effect: sipnab never sends an MCP sampling
    /// request. Still accepted, so a command line that carries it keeps
    /// working; the run warns at startup. Removed in 0.6.0.
    ///
    /// It once set an hourly budget for asking the connected client's model to
    /// narrate alerts. The loop that would have sent those requests was never
    /// armed: SEP-2577 deprecates MCP sampling, and the MCP library sipnab
    /// builds on marks the sampling request deprecated, for removal. So no
    /// value of this flag, `0` included, sends any observation to a model.
    /// Remove it from service files and scripts before upgrading to 0.6.0.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-sampling-budget",
        value_name = "PER_HOUR"
    )]
    pub mcp_sampling_budget: Option<u32>,

    /// Allow the `shutdown_server` MCP tool to stop this process.
    ///
    /// Off by default, so a stock server cannot be stopped by an agent. Even
    /// when on, the tool defaults to a dry run and refuses to discard an
    /// unsaved live capture unless the caller asks for that explicitly.
    ///
    /// An LLM drives this surface. It should not be able to end a capture an
    /// operator is depending on because it read "we can stop looking at this
    /// now" as an instruction.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-allow-shutdown"
    )]
    pub mcp_allow_shutdown: bool,

    /// Retain RTP audio payload in memory, so the audio itself can be looked
    /// at.
    ///
    /// Two consumers read the buffers back: the `export_audio` MCP tool, which
    /// decodes them to a WAV, and the amplitude measurement in the media
    /// diagnosis, which reports dead-air spans and hard-clip runs on every
    /// surface a diagnosis reaches. Without this flag both say retention was
    /// off for the run — a capture setting, not a finding that the call was
    /// silent.
    ///
    /// Off by default: call audio is content, not signaling, and holding it
    /// should be a decision an operator makes rather than a side effect of
    /// running a capture.
    ///
    /// Keeps whole calls: every frame of every stream, from the first. Costs
    /// a per-packet payload clone, bounded by one budget across every stream,
    /// `[limits] max_audio_bytes` (default 1 GiB, about 67 concurrent
    /// ten-minute G.711 calls). At the budget the oldest stream's earliest
    /// frames are released first, and that call's export and vCon say
    /// PARTIAL with the count. `[limits] max_audio_frames` caps each stream
    /// as well when set.
    ///
    /// It does not need `--mcp`: `--call-report` and `--json-dialogs` read the
    /// retained audio for the amplitude measurement, so a pcap analysis gets
    /// that finding without starting a server.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(help_heading = "MCP (Model Context Protocol)", long = "retain-audio")]
    pub retain_audio: bool,

    /// Allow the MCP tools `export_capture`, `export_audio`,
    /// `build_evidence_package`, `generate_repro` and `shutdown_server` with
    /// `save_to` to write files into `--mcp-file-root`.
    ///
    /// Off by default: the directory alone lets a client list and read its
    /// files. A write takes a new name and never replaces a file.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-allow-export"
    )]
    pub mcp_allow_export: bool,

    /// Allow the `open_capture` MCP tool to load a different capture.
    ///
    /// Off by default, so a stock server holds the capture it was started on.
    /// The tool reads only files inside `--mcp-file-root`, refuses while the
    /// current source is a live interface or is still being read, and mints a
    /// new capture identity that every later answer carries — so a swap cannot
    /// reach a consumer as an ordinary update.
    ///
    /// It still discards the analysis an operator may be reading. Enable it on
    /// a long-lived server working through a corpus; leave it off where a
    /// restart with a different `-I` costs nothing.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-allow-open-capture"
    )]
    pub mcp_allow_open_capture: bool,

    /// Let an agent ask the live relay what it is holding (`query_relay`).
    ///
    /// Off by default because this tool TRANSMITS. Every other MCP tool answers
    /// from bytes sipnab already has; this one puts a packet on the network, at
    /// the address `--rtpengine-control` names.
    ///
    /// The address comes from that flag and from nowhere else -- never from a
    /// tool argument. An agent that could name the destination would make the
    /// MCP surface a way to send packets to a host of the caller's choosing,
    /// which is a far larger act than reading a capture.
    ///
    /// Without `--rtpengine-control`, or on a run reading a file, the tool
    /// refuses and says which of the two is missing: a file-backed run cannot
    /// obtain a transmit permit at all, so an analyst opening somebody else's
    /// pcap cannot make sipnab talk to the addresses inside it.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-allow-relay-query"
    )]
    pub mcp_allow_relay_query: bool,

    /// Let an agent read a vCon from the operator's `[vcon_fetch]` store by
    /// uuid (`fetch_vcon`), which connects to it.
    ///
    /// Off by default because this tool opens a connection: every other vCon
    /// tool answers from bytes sipnab already has. The store, its kind, the
    /// credential and the decryption key come from `[vcon_fetch]` in the
    /// config file and from nowhere else -- the tool takes a uuid and
    /// nothing that picks a destination, and never returns a key. Without
    /// `[vcon_fetch] url` the tool refuses and names the key. The container
    /// comes back in the answer; no file is written.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-allow-vcon-fetch"
    )]
    pub mcp_allow_vcon_fetch: bool,

    /// Let an agent install kernel uprobes and read TLS plaintext
    /// (`start_tls_capture`). `stop_tls_capture` answers without it.
    ///
    /// The most consequential opt-in on this surface. It lets an agent read the
    /// plaintext of TLS sessions belonging to processes it does not own, needs
    /// the server to still be root, and creates kernel state that outlives a
    /// crash. `list_tls_libraries` stays available without it, so an agent can
    /// always report what a capture WOULD see.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-allow-tls-capture"
    )]
    pub mcp_allow_tls_capture: bool,

    /// Name this box reports as, on the answers it gives about the capture.
    ///
    /// Defaults to the system hostname. It appears in `capture_identity.node`
    /// on every MCP and REST answer about the loaded capture (MCP
    /// `capture_health` and `hep_senders`, and the REST route of the latter,
    /// are the exceptions), so an agent querying an SBC and two PBXes at once
    /// can tell WHICH of them saw a given fact — "answered with 407" is an
    /// incomplete finding until you know where.
    ///
    /// Distinct from the capture instance, which rotates when a different
    /// capture is loaded. The node is the box and stays put, so a capture
    /// restart does not read as a topology change.
    ///
    /// NOTE: the default puts your hostname on the wire, which is usually
    /// wanted and occasionally not. Set this to override it. Clipped to 64
    /// characters.
    #[arg(
        help_heading = "Output",
        long = "node-name",
        value_name = "NAME",
        value_parser = non_empty_text()
    )]
    pub node_name: Option<String>,

    /// Permit the `save_findings` MCP tool to record an agent's conclusion.
    ///
    /// Off by default, because its caller is a language model reading text an
    /// attacker may have put on the wire. What makes it safe is not that the
    /// text is trustworthy: it is that the write reaches nothing. A finding goes
    /// to the log and is readable by no tool, appears in no query result, and feeds no
    /// analysis, so it cannot come back as evidence in a later answer.
    ///
    /// Bounded at 1000 findings per process, after which writes are REFUSED
    /// rather than silently dropped — that bound exists to keep an agent in a
    /// loop from filling the operator's journal.
    #[arg(
        help_heading = "MCP (Model Context Protocol)",
        long = "mcp-allow-save-findings"
    )]
    pub mcp_allow_save_findings: bool,
}

/// `HEP (Homer Encapsulation Protocol)` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
///
/// An option that only the listener or only the sender reads `requires` that
/// side, so the command line cannot carry it on a run where it does nothing.
/// `hep_surface` is either side, for the options both read. The same settings
/// from the config file are warned about instead
/// ([`Cli::inert_key_warnings`]).
#[derive(clap::Args, Debug, Clone)]
#[command(group(
    clap::ArgGroup::new("hep_surface")
        .args(["hep_listen", "hep_send"])
        .multiple(true)
))]
pub struct HepArgs {
    /// Listen for HEP (Homer Encapsulation Protocol) packets.
    #[arg(
        help_heading = "HEP",
        short = 'L',
        long = "hep-listen",
        value_name = "ADDR"
    )]
    pub hep_listen: Option<String>,

    /// Send captured packets via HEP to a remote collector.
    #[arg(
        help_heading = "HEP",
        short = 'H',
        long = "hep-send",
        value_name = "ADDR"
    )]
    pub hep_send: Option<String>,

    /// Transport `--hep-send` uses to reach the collector: `udp` (default),
    /// `tcp` or `tls`. Homer's collectors accept all three. HEP v3 carries its
    /// own total length, so a TCP or TLS feed is packets laid end to end with
    /// no extra framing. Each TCP connect, the first and every reconnect,
    /// gives up after 3 seconds and counts as a `connect` failure. Refused
    /// without `--hep-send`, which is the side it governs.
    #[arg(
        help_heading = "HEP",
        long = "hep-send-transport",
        value_name = "udp|tcp|tls",
        requires = "hep_send"
    )]
    pub hep_send_transport: Option<HepTransport>,

    /// Mebibytes of HEP packets `--hep-send` holds while the collector is
    /// unreachable (default 64). Sending runs on its own thread behind this
    /// queue, so a slow or dead collector never slows the capture; when the
    /// collector answers again the queue is replayed in capture order. At the
    /// bound the OLDEST packet is dropped and counted, so what is replayed
    /// joins the live feed with no gap. A stop (SIGINT/SIGTERM) discards the
    /// queue and counts it: nothing is flushed at shutdown. Config:
    /// `[hep] send_queue_mib`.
    #[arg(
        help_heading = "HEP",
        long = "hep-send-queue",
        value_name = "MIB",
        requires = "hep_send",
        value_parser = clap::value_parser!(u64).range(1..=4096)
    )]
    pub hep_send_queue_mib: Option<u64>,

    /// Seconds one TCP dial or stalled write to the `--hep-send` collector
    /// may take before the collector counts as unreachable (default 3). The
    /// TLS handshake keeps its own 10-second bound. Retries back off from
    /// 0.1 s, doubling, to at most 5 s. A file read to its end waits for the
    /// queue to drain, giving up after two of these plus 5 s without a
    /// delivery. Config: `[hep] send_timeout_secs`.
    #[arg(
        help_heading = "HEP",
        long = "hep-send-timeout",
        value_name = "SECS",
        requires = "hep_send",
        value_parser = clap::value_parser!(u64).range(1..=300)
    )]
    pub hep_send_timeout_secs: Option<u64>,

    /// Transport `--hep-listen` accepts: `udp` (default), `tcp` or `tls`.
    /// A `tcp` or `tls` listener serves several agents at once and reads each
    /// connection as a stream of length-prefixed HEP v3 packets; HEP v2, which
    /// carries no total length, is datagram-only. Refused without
    /// `--hep-listen`, which is the side it governs.
    #[arg(
        help_heading = "HEP",
        long = "hep-listen-transport",
        value_name = "udp|tcp|tls"
    )]
    pub hep_listen_transport: Option<HepTransport>,

    /// Certificate authority (PEM) the collector's certificate is verified
    /// against under `--hep-send-transport tls`. A named CA REPLACES the trust
    /// store rather than joining it, so a private collector's issuer is the
    /// whole of what this sender accepts. Omit it to use the host's CA bundle.
    #[arg(
        help_heading = "HEP",
        long = "hep-tls-ca",
        value_name = "FILE",
        requires = "hep_send_transport"
    )]
    pub hep_tls_ca: Option<std::path::PathBuf>,

    /// Certificate authority (PEM) trusted IN ADDITION to the host's CA bundle
    /// under `--hep-send-transport tls`: the collector's certificate is
    /// accepted when the host's bundle or this file issued it. For a private
    /// collector issuer on a host whose public roots should still count. Use
    /// --hep-tls-ca instead to trust only the named file.
    #[arg(
        help_heading = "HEP",
        long = "hep-tls-extra-ca",
        value_name = "FILE",
        requires = "hep_send_transport",
        conflicts_with = "hep_tls_ca"
    )]
    pub hep_tls_extra_ca: Option<std::path::PathBuf>,

    /// Server certificate chain (PEM) a `--hep-listen-transport tls` listener
    /// presents to connecting agents. Leaf first, then any intermediates.
    #[arg(
        help_heading = "HEP",
        long = "hep-tls-cert",
        value_name = "FILE",
        requires = "hep_listen_transport"
    )]
    pub hep_tls_cert: Option<std::path::PathBuf>,

    /// Private key (PEM) for `--hep-tls-cert`. sipnab refuses a key that
    /// every user on the host can read (`chmod 600` it, or `640` with the
    /// service account's group).
    #[arg(
        help_heading = "HEP",
        long = "hep-tls-key",
        value_name = "FILE",
        requires = "hep_listen_transport"
    )]
    pub hep_tls_key: Option<std::path::PathBuf>,

    /// Capture-agent id (HEP 0x000c chunk) stamped on every packet sent via
    /// `--hep-send`. Distinguishes this agent to the Homer collector. Default 1.
    /// Refused without `--hep-send`, which is the side it governs.
    #[arg(
        help_heading = "HEP",
        long = "hep-id",
        value_name = "ID",
        requires = "hep_send"
    )]
    pub hep_id: Option<u32>,

    /// Homer authenticate key (HEP 0x000e chunk) added to every packet sent via
    /// `--hep-send`. Prefer the env var over the flag so the secret is not
    /// visible in the process list.
    #[arg(
        help_heading = "HEP",
        long = "hep-auth",
        value_name = "KEY",
        env = "SIPNAB_HEP_AUTH",
        hide_env_values = true
    )]
    pub hep_auth: Option<String>,

    /// Read the HEP shared secret from a file (contents trimmed), keeping it
    /// out of the process list. Takes precedence over --hep-auth. When set on
    /// a `--hep-listen` receiver it ENABLES receiver-side authentication:
    /// incoming HEP packets must carry a matching 0x000e auth-key chunk or
    /// they are dropped. Refused without `--hep-listen` or `--hep-send`, the
    /// two sides it governs.
    #[arg(help_heading = "HEP", long = "hep-auth-file", value_name = "FILE")]
    pub hep_auth_file: Option<std::path::PathBuf>,

    /// HEP authentication mode: `plain` (default) sends/expects the shared
    /// secret verbatim in the 0x000e chunk (Homer-compatible, but replayable
    /// by an on-path sniffer); `hmac` sends/expects a per-message HMAC token
    /// (timestamp + nonce + HMAC-SHA256 over the payload) that resists replay.
    /// `hmac` is sipnab-to-sipnab only — a stock Homer/Kamailio peer will not
    /// understand it. Refused without `--hep-listen` or `--hep-send`, the two
    /// sides it governs.
    #[arg(
        help_heading = "HEP",
        long = "hep-auth-mode",
        value_name = "plain|hmac",
        default_value = "plain"
    )]
    pub hep_auth_mode: HepAuthMode,

    /// Seconds either side of now a `--hep-auth-mode hmac` token's timestamp
    /// may fall and still be accepted (default 30, maximum 300). Config:
    /// `[security] hep_hmac_window_secs`. Refused without `--hep-listen`,
    /// the side that checks the window.
    ///
    /// On an agent/collector pair with poor NTP every packet is rejected as
    /// out-of-window, and what the operator sees is a collector receiving
    /// NOTHING — which they will attribute to routing, a firewall, or a dead
    /// agent long before they suspect a clock.
    ///
    /// Widening it is a security trade, not a convenience: the window is
    /// exactly how long a packet an on-path attacker captured stays acceptable,
    /// and it is how far back the receiver's nonce cache must remember. The
    /// ceiling is 300 s, past which the sender has no working time daemon and
    /// that is what to repair.
    #[arg(
        help_heading = "HEP",
        long = "hep-hmac-window",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64).range(1..=crate::config::MAX_HEP_HMAC_WINDOW_SECS)
    )]
    pub hep_hmac_window_secs: Option<u64>,

    /// Seconds a `--hep-listen` listener may go without ADMITTING a packet
    /// before it logs a warning (default 30; `0` turns the warning off).
    ///
    /// Only admitted packets count as traffic. When packets keep arriving and
    /// every one is refused, the warning says so, names the refusal most of
    /// them met, and names a peer that sent them: that is a sender reaching
    /// the port with the wrong key, mode or source address, which is a
    /// different fix from a sender that stopped. Refused without
    /// `--hep-listen`, which is the side it governs.
    #[arg(help_heading = "HEP", long = "hep-silence-warn", value_name = "SECS")]
    pub hep_silence_warn_secs: Option<u64>,

    /// At the end of a headless run, print who fed the `--hep-listen`
    /// listener: each sender (the capture id it claims and the address it sent
    /// from), its packet count, when it was last heard and whether it went
    /// silent, and every address the listener refused with the reasons. With
    /// `--json`, the same as one JSON object on the last line of stdout — the
    /// shape `GET /v1/hep/senders` and the MCP `hep_senders` tool return.
    /// Refused without `--hep-listen`, which is the side it describes.
    #[arg(help_heading = "HEP", long = "hep-senders")]
    pub hep_senders: bool,

    /// At the end of a headless run, print the OpenSIPS topology-hiding
    /// mappings the `--hep-listen` listener received in `E_SIPNAB_TH_MAP`
    /// events: one row per mapping with its caller-side and callee-side
    /// Call-IDs, its state (`conflict`, `pending` or `joined`) and whether
    /// each leg was captured, after the event counts and the hidden legs by
    /// status. With `--json`, the same as one JSON object on the last line of
    /// stdout — the shape `GET /v1/th-mappings` and the MCP `th_mappings`
    /// tool return. Refused without `--hep-listen`, where the events arrive.
    #[arg(help_heading = "HEP", long = "th-mappings")]
    pub th_mappings: bool,

    /// Parse incoming HEP packets (enable HEP decoding). Config:
    /// `[capture] hep_parse`; `--no-hep-parse` turns it off again.
    #[arg(
        help_heading = "HEP",
        short = 'E',
        long = "hep-parse",
        overrides_with = "no_hep_parse"
    )]
    pub hep_parse: bool,

    /// Do not unwrap HEP found in the capture, even when `[capture]
    /// hep_parse = true` says to. The last of `-E` / `--no-hep-parse` typed
    /// wins.
    #[arg(
        help_heading = "HEP",
        long = "no-hep-parse",
        overrides_with = "hep_parse"
    )]
    pub no_hep_parse: bool,

    /// Allowed source addresses for HEP input (repeatable), and the only
    /// senders whose OpenSIPS `E_SIPNAB_TH_MAP` events the listener accepts.
    /// Refused without `--hep-listen`, which is the side it governs.
    #[arg(help_heading = "HEP", long, value_name = "ADDR")]
    pub hep_allow: Vec<String>,

    /// Maximum HEP packets per second (global ceiling across all senders).
    /// `0` disables the global ceiling (consistent with `off` on the
    /// per-peer knob); the per-peer cap, if set, still applies. Refused
    /// without `--hep-listen`, which is the side it governs.
    #[arg(help_heading = "HEP", long, value_name = "N")]
    pub hep_rate_limit: Option<u64>,

    /// Maximum HEP packets per second from any single source IP: a number,
    /// `off` (0, the default), or `auto`. Adds fairness in multi-sender
    /// deployments so one flooding peer cannot consume the whole
    /// --hep-rate-limit allowance and starve others. `auto` divides the
    /// global ceiling evenly across the --hep-allow sources (disabled when no
    /// allowlist is set). Leave at `off` for the common single-collector
    /// topology. Refused without `--hep-listen`, which is the side it
    /// governs.
    #[arg(
        help_heading = "HEP",
        long,
        value_name = "N|auto|off",
        default_value = "off"
    )]
    pub hep_rate_limit_per_peer: PerPeerLimit,
}

/// `--pcap-export-mode` reads its values from [`PcapExportMode::ALL`], so the
/// flag accepts exactly the modes the writer knows.
///
/// [`PcapExportMode::ALL`]: crate::capture::PcapExportMode::ALL
impl clap::ValueEnum for crate::capture::PcapExportMode {
    fn value_variants<'a>() -> &'a [Self] {
        &Self::ALL
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(self.name()))
    }
}

/// `--api-tls-client-auth` and `--mcp-tls-client-auth` take the names in
/// [`ClientAuthMode::ALL`], the names the config keys take.
///
/// [`ClientAuthMode::ALL`]: crate::config::ClientAuthMode::ALL
impl clap::ValueEnum for crate::config::ClientAuthMode {
    fn value_variants<'a>() -> &'a [Self] {
        &Self::ALL
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(self.name()))
    }
}

/// `sipnab fleet serve --tls-bind-token-to-cert` takes the names in
/// [`CertBinding::ALL`].
///
/// [`CertBinding::ALL`]: crate::config::CertBinding::ALL
impl clap::ValueEnum for crate::config::CertBinding {
    fn value_variants<'a>() -> &'a [Self] {
        &Self::ALL
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(self.name()))
    }
}

/// `--tls-profile` takes the names in [`TlsProfile::ALL`], the names the
/// `[tls] profile` key takes.
///
/// [`TlsProfile::ALL`]: crate::config::TlsProfile::ALL
impl clap::ValueEnum for crate::config::TlsProfile {
    fn value_variants<'a>() -> &'a [Self] {
        &Self::ALL
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(self.name()))
    }
}

/// `--signature-algorithms` takes the names in [`SignatureAlgorithm::ALL`],
/// the names the `[signatures] algorithms` key takes.
///
/// [`SignatureAlgorithm::ALL`]: crate::config::SignatureAlgorithm::ALL
impl clap::ValueEnum for crate::config::SignatureAlgorithm {
    fn value_variants<'a>() -> &'a [Self] {
        &Self::ALL
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(self.name()))
    }
}

/// `TLS / Decryption` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct TlsArgs {
    /// TLS private key (PEM) for TLS 1.2 RSA-key-exchange decryption. Only
    /// non-PFS RSA handshakes; ECDHE/DHE (forward secrecy) need --keylog.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(
        help_heading = "TLS / Decryption",
        short = 'k',
        long = "tls-key",
        value_name = "FILE"
    )]
    pub tls_key: Option<String>,

    /// TLS key log file (NSS SSLKEYLOGFILE format).
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(help_heading = "TLS / Decryption", long, value_name = "FILE")]
    pub keylog: Option<String>,

    /// Read NSS keylog lines from an already-open file descriptor, so a
    /// privileged producer can hand over TLS secrets without writing them to
    /// disk. Implies --keylog-watch.
    ///
    /// sipnab cannot start that producer itself: `PR_SET_NO_NEW_PRIVS` is set at
    /// startup and inherited by every child, so a child can never acquire the
    /// `CAP_BPF` an eBPF extractor needs. Start it from a supervisor and pass
    /// the read end here.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(help_heading = "TLS / Decryption", long, value_name = "N")]
    pub keylog_fd: Option<i32>,

    /// Watch key log file for new entries (live decryption).
    #[arg(help_heading = "TLS / Decryption", long)]
    pub keylog_watch: bool,

    /// How far into an established TLS connection a capture may start and
    /// still be readable, in records.
    ///
    /// No TLS version puts the record number on the wire, so a capture that
    /// joined a connection already running must search for it; the AEAD tag
    /// makes searching safe. The search widens only as records fail to open,
    /// so raising this costs nothing on a connection captured from its
    /// handshake — it is the ceiling that search may reach, not work it always
    /// does. Raise it for a carrier trunk held open for days; lower it on a
    /// host where key material for other connections is common and the search
    /// is wasted effort.
    ///
    /// At least 1: 0 would turn the search off, so a capture that joined a
    /// running connection would never decrypt, and it is refused.
    #[arg(
        help_heading = "TLS / Decryption",
        long,
        value_name = "RECORDS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub tls_lockon_window: Option<u64>,

    /// DTLS key log (NSS SSLKEYLOGFILE): extracts SRTP keys from DTLS-SRTP
    /// handshakes via the RFC 5764 exporter (AES-CM profiles).
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(help_heading = "TLS / Decryption", long, value_name = "FILE")]
    pub dtls_keylog: Option<String>,

    /// SRTP master-keys file for media decryption (AES-CM, RFC 3711). Also
    /// honors SDES `a=crypto` keys learned from SDP.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(help_heading = "TLS / Decryption", long, value_name = "FILE")]
    pub srtp_keys: Option<String>,

    /// Pcap export mode for encrypted traffic.
    ///
    /// Accepts only `decrypted`, `encrypted+dsb`, or `raw`; any other value is
    /// rejected at parse time (rather than late in bootstrap validation).
    #[arg(
        help_heading = "TLS / Decryption",
        long,
        value_name = "MODE",
        default_value = "raw",
        value_enum
    )]
    pub pcap_export_mode: crate::capture::PcapExportMode,

    /// Allow core dumps (do not call prctl to disable).
    #[arg(help_heading = "TLS / Decryption", long)]
    pub allow_coredump: bool,

    /// Read SIP plaintext from the TLS libraries this host is running, using
    /// kernel uprobes. No certificate, no key, and no restart of the process
    /// being observed.
    ///
    /// Every mapped TLS library is probed, not one: a host commonly runs
    /// OpenSSL and wolfSSL together. Narrow with --uprobe-flavor, or name
    /// libraries yourself with --uprobe-library.
    ///
    /// Needs root and a mounted tracefs. Without root: CAP_PERFMON +
    /// CAP_DAC_OVERRIDE where tracefs is root's alone (mode 0700),
    /// plus CAP_SYS_PTRACE to find libraries in other users' processes.
    /// CAP_SYS_ADMIN + CAP_PERFMON alone are refused.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(help_heading = "TLS / Decryption", long = "uprobe-tls")]
    pub uprobe_tls: bool,

    /// Probe this library instead of discovering them. Repeatable.
    ///
    /// Bypasses discovery entirely, so it also reaches a library nothing has
    /// mapped yet. For a process in a container, give the path as sipnab sees
    /// it, through that process's own root: /proc/PID/root/usr/lib/libssl.so.3
    #[arg(
        help_heading = "TLS / Decryption",
        long = "uprobe-library",
        value_name = "PATH"
    )]
    pub uprobe_library: Vec<String>,

    /// Write symbol to probe. Defaults to the one the library's flavor
    /// exports: SSL_write for OpenSSL, wolfSSL_write for wolfSSL.
    #[arg(
        help_heading = "TLS / Decryption",
        long = "uprobe-symbol",
        value_name = "NAME"
    )]
    pub uprobe_symbol: Option<String>,

    /// Probe only these flavors. Repeatable. Default is every one found.
    #[arg(
        help_heading = "TLS / Decryption",
        long = "uprobe-flavor",
        // `--uprobe-flavor` is the spelling; the alias below keeps the one the
        // flag shipped with through 0.5.104 working, because a released flag
        // is a contract rather than a spelling choice.
        //
        // It was briefly removed in 0.5.157 on the argument that keeping it
        // forced the British spelling out of the US-English gate's word list.
        // That argument was wrong: the gate exempts this TOKEN, not the file
        // and not the word, so the alias and a fully-populated word list cost
        // nothing to hold at once. The word stays forbidden in prose
        // everywhere, including in this comment; one flag name is not prose.
        alias = "uprobe-flavour",
        value_name = "NAME",
        value_parser = clap::builder::PossibleValuesParser::new(["openssl", "wolfssl"])
    )]
    pub uprobe_flavor: Vec<String>,

    /// Which uprobe machinery reads the plaintext: `tracefs` or `bpf`.
    ///
    /// `tracefs` is the default and works on any Linux with tracefs mounted.
    /// It sees no socket, so its dialogs name a process rather than a peer.
    ///
    /// `bpf` pairs each write with its `tcp_sendmsg` and so recovers the real
    /// addresses — but needs a sipnab built with `--features bpf` and a kernel
    /// with `CONFIG_DEBUG_INFO_BTF`. Asking for it in a build or on a kernel
    /// without those is refused, never silently downgraded: the addresses are
    /// the only reason to ask.
    #[arg(
        help_heading = "TLS / Decryption",
        long = "uprobe-backend",
        value_name = "NAME",
        default_value = "tracefs",
        value_parser = clap::builder::PossibleValuesParser::new(["tracefs", "bpf"])
    )]
    pub uprobe_backend: String,

    /// List the TLS libraries sipnab would probe, then exit.
    ///
    /// Run this first. It needs the same privileges as the capture and answers
    /// the question that decides whether the capture is worth starting: is the
    /// process you care about actually mapping a library sipnab can read?
    /// With `--uprobe-library` it lists the named libraries instead of
    /// discovering them, and exits 1 when a named path is not a file.
    #[arg(help_heading = "TLS / Decryption", long = "uprobe-list")]
    pub uprobe_list: bool,
}

/// `Privilege` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct PrivilegeArgs {
    /// Drop privileges to this user after opening capture devices.
    #[arg(help_heading = "Privilege", long, value_name = "USER")]
    pub user: Option<String>,

    /// Do not drop privileges after opening capture devices.
    #[arg(help_heading = "Privilege", long, overrides_with = "priv_drop")]
    pub no_priv_drop: bool,

    /// Drop privileges even when `[privilege] no_priv_drop = true`. The last
    /// of `--no-priv-drop` / `--priv-drop` typed wins.
    #[arg(help_heading = "Privilege", long, overrides_with = "no_priv_drop")]
    pub priv_drop: bool,

    /// Chroot to this directory after initialization.
    #[arg(help_heading = "Privilege", long, value_name = "DIR")]
    pub chroot: Option<String>,

    /// Grant this binary the Linux capabilities needed for live capture
    /// (`cap_net_raw,cap_net_admin+ep` via setcap) so it can run without
    /// sudo, then exit. Re-invokes itself through sudo when not already root.
    #[arg(help_heading = "Privilege", long = "setup-caps")]
    pub setup_caps: bool,
}

/// `Resource limits` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct LimitsArgs {
    /// Distinct capture sources remembered by name (`[limits]
    /// max_capture_sources`, default 65536): input files, devices, HEP
    /// senders, traced processes. Must cover every source the run can have.
    #[arg(
        help_heading = "Resource limits",
        long = "max-capture-sources",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub max_capture_sources: Option<u64>,

    /// Maximum concurrent TCP/TLS reassembly sessions.
    #[arg(
        help_heading = "Resource limits",
        long,
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub max_reassembly: Option<u64>,

    /// Seconds an incomplete datagram or half-read TCP stream is held before a
    /// sweep evicts it (default 30). Config: `[limits] reassembly_ttl_secs`.
    ///
    /// `--max-reassembly` bounds how MANY entries are held and says nothing
    /// about how long. Thirty seconds describes IP fragments in flight; a
    /// persistent SIP/TCP or SIP/TLS trunk to a carrier goes quiet for far
    /// longer on any ordinary night, and sweeping its half-read stream means
    /// the next segment re-initializes mid-message — so the peer that sent a
    /// valid message is the one reported broken.
    #[arg(
        help_heading = "Resource limits",
        long = "reassembly-ttl",
        value_name = "SECS",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub reassembly_ttl_secs: Option<u64>,

    /// Bytes one SIP/TCP direction may buffer before sipnab flushes it
    /// (default 65536). Config: `[limits] max_tcp_buffer`.
    ///
    /// The only cap here that DESTROYS data rather than truncating a report.
    /// TCP imposes no such ceiling and neither does RFC 3261: on a carrier
    /// trunk a message carrying ISUP encapsulation, a long `Record-Route` set
    /// or a fat SDP offer passes 64 KiB legitimately, and when it does the
    /// message is dropped, counted and warned: it is in no dialog and no
    /// output, and the stream resumes at the message after it.
    ///
    /// Raising it to N lets one TCP direction hold N bytes, so it is the
    /// operator's statement about the trunk they are watching. The floor is
    /// one SIP header line, below which no message could survive.
    //
    // No clap `default_value`, for the reason given on
    // [`McpArgs::mcp_max_rows`]. The default lives in
    // [`crate::capture::reassembly::DEFAULT_MAX_TCP_BUFFER`].
    #[arg(
        help_heading = "Resource limits",
        long = "max-tcp-buffer",
        value_name = "BYTES",
        value_parser = clap::value_parser!(u64)
            .range(crate::capture::reassembly::MIN_TCP_BUFFER as u64..)
    )]
    pub max_tcp_buffer: Option<u64>,

    /// Bytes of pcapng sipnab reads into memory for embedded names and TLS
    /// secrets (default 2 GiB). Config: `[limits] max_metadata_file_bytes`.
    ///
    /// A `tcpdump -C` or `dumpcap -b` ring member routinely passes the default
    /// on a host with the RAM to spare, and the refusal is fatal. Raising it
    /// lets ONE file claim that much memory — twice over while
    /// `--strip-secrets` writes its copy — on nothing but a file size, before
    /// sipnab can tell the file is a capture at all. Raise it for captures you
    /// produced, not for one that arrived from outside.
    #[arg(
        help_heading = "Resource limits",
        long = "max-metadata-file-bytes",
        value_name = "BYTES",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub max_metadata_file_bytes: Option<u64>,

    /// Bytes a gzip-compressed capture may inflate to (default 1 GiB). Config:
    /// `[limits] max_gunzip_bytes`.
    ///
    /// The documented workaround for the refusal — gunzip the file and open
    /// the plain one — costs the disk the compression was saving, which is why
    /// this moves. It bounds everything sipnab inflates: a `-I capture.pcap.gz`,
    /// every gzip layer of an archive (summed across the layers of one input,
    /// so a nested bomb meets the same ceiling), the embedded names and TLS
    /// secrets in a `.pcapng.gz`, the copy `--strip-secrets` rewrites, and the
    /// whole capture in the browser build.
    ///
    /// It is a gzip-bomb guard: inflation stops one byte past the cap, so
    /// raising it to N lets a few kilobytes claim N bytes of RAM. Raise it for
    /// archives you compressed yourself.
    #[arg(
        help_heading = "Resource limits",
        long = "max-gunzip-bytes",
        value_name = "BYTES",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub max_gunzip_bytes: Option<u64>,

    /// CPU cores. The number means a different resource on each source, and
    /// both are stated because they are not interchangeable.
    ///
    /// With `-I <file>`: N parallel OFFLINE reconstruction workers, sharding
    /// packets by host pair, each with private dialog and RTP-stream stores.
    /// It prints the whole-capture views (`--report`, `--json-dialogs`,
    /// `--analyze`, `--call-report`) and no per-message lines. A flag it does
    /// not carry out (per-message output and matching, detectors, decryption,
    /// DTMF, exec hooks, servers, HEP forwarding, `--replay`, confinement) is
    /// refused with exit 2, naming it: drop `--cores` for those. A run that
    /// asks for no whole-capture view is refused with exit 2 as well.
    ///
    /// With a live device: N capture SOCKETS, which the kernel hash-distributes
    /// the interface across (`PACKET_FANOUT`, Linux only; one socket elsewhere,
    /// with the reason logged). This widens capture only — PROCESSING STAYS ON
    /// ONE THREAD either way, so it buys ring capacity and drainers against a
    /// dropping interface, not N cores of analysis. Note `-B` is per socket, so
    /// N sockets ask the kernel for N rings of that size.
    #[arg(
        help_heading = "Resource limits",
        long,
        value_name = "N",
        default_value = "1",
        value_parser = parse_nonzero_usize
    )]
    pub cores: usize,
}

/// `Token minting` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct TokenArgs {
    /// Mint a signed bearer token from the first configured signing key,
    /// print it to stdout, and exit. TTL comes from --api-token-ttl (or
    /// --mcp-token-ttl); id from --token-id (or auto-derived). Does NOT start
    /// capture or any server.
    #[arg(help_heading = "Token minting", long = "mint-token")]
    pub mint_token: bool,

    /// Token id for --mint-token: the `id` that `--api-revoked-file` and
    /// `--mcp-revoked-file` name to refuse every token minted for it. Defaults
    /// to a derived unique id. Each token also carries a random `jti` of its
    /// own.
    #[arg(help_heading = "Token minting", long = "token-id", value_name = "ID")]
    pub token_id: Option<String>,

    /// Scope for --mint-token: `full` (default), `metrics`, `read`, `actions`,
    /// `admin`, `audio`, `inventory`, `fleet-report`, `fleet-admin` or
    /// `fleet-drill`.
    ///
    /// A `metrics` token reaches `GET /metrics` and nothing else — mint one for
    /// a scrape job rather than handing it a credential that also reads
    /// /v1/dialogs and the message bodies underneath. REST API tokens, and a
    /// fleet center's with `--token-audience fleet`.
    ///
    /// A `read` token reaches the MCP tools annotated read-only and nothing
    /// else — mint one for a diagnostic agent rather than handing it a
    /// credential that can also stop the server, export files, or repoint the
    /// capture. MCP tokens only.
    ///
    /// An `actions` token reaches everything a `full` token does, plus the
    /// actions that change another system, such as TFPS ban and unban, where
    /// the server has enabled them with `--allow-action`. A `full` token never
    /// reaches an action. REST and MCP tokens.
    ///
    /// An `admin` token reaches everything an `actions` token does, and also
    /// lifts a ban another caller placed. A ban belongs to the caller that
    /// placed it, so an `actions` token lifts only its own. REST and MCP tokens.
    ///
    /// An `audio` token reaches the live call audio routes, `GET
    /// /v1/calls/live`, `GET /v1/calls/live/events` and `GET
    /// /v1/calls/{call_id}/audio`, and nothing else; no other scope reaches
    /// them. REST API tokens only.
    ///
    /// An `inventory` token reaches `GET /v1/inventory` and, on a fleet
    /// center, `GET /v1/fleet/members`, and nothing else — mint one for
    /// `sipnab fleet inventory` rather than handing a fleet controller a
    /// credential that reads every call. REST API tokens only.
    ///
    /// A `fleet-report` token reaches a fleet center's `POST
    /// /v1/fleet/ingest` and nothing else, and no other scope reaches it:
    /// its `--token-id` is the member's name. Audience `fleet`.
    ///
    /// A `fleet-admin` token reaches a fleet center's write routes, which no
    /// release serves yet, and nothing else; `admin` does not reach them.
    /// Audience `fleet`.
    ///
    /// A `fleet-drill` token reaches a fleet member's `GET /v1/fleet/drill`
    /// and nothing else, and no other scope reaches it: mint it with the
    /// member's own key and give it to the fleet center. REST API tokens
    /// only.
    #[arg(
        help_heading = "Token minting",
        long = "token-scope",
        value_name = "SCOPE",
        default_value = "full",
        value_parser = ["full", "metrics", "read", "actions", "admin", "audio", "inventory", "fleet-report", "fleet-admin", "fleet-drill"]
    )]
    pub token_scope: String,
    /// The surface the token is for: `api` or `mcp`, which the signing key
    /// sets when this is absent, or `fleet`, a fleet center
    /// (`sipnab fleet serve`), minted from the center's key given as
    /// `--api-signing-key-file`. `fleet-report` and `fleet-admin` tokens are
    /// always `fleet`; a center's `inventory`, `metrics`, `full` or `admin`
    /// reader needs `--token-audience fleet`. An instance's REST API refuses a `fleet`
    /// token, and a center an instance's.
    #[arg(
        help_heading = "Token minting",
        long = "token-audience",
        value_name = "AUDIENCE",
        value_parser = ["api", "mcp", "fleet"]
    )]
    pub token_audience: Option<String>,
    /// The fleet members a center's reader token reaches: patterns,
    /// comma-separated or the flag repeated, in which `*` stands for any
    /// run of characters and `?` for one (`edge-*`). Each reader route of
    /// the center answers about those members only, and `403` about
    /// another. Without it the token reaches every member. Takes
    /// `--token-audience fleet` with `--token-scope inventory` or `full`.
    #[arg(
        help_heading = "Token minting",
        long = "token-members",
        value_name = "PATTERNS",
        value_delimiter = ','
    )]
    pub token_members: Vec<String>,
}

/// `vCon forwarder` flags: the mode that delivers an `--export-vcon-dir`
/// spool to a vCon store over HTTP or HTTPS.
///
/// A separate process from any capture. `--vcon-forward` conflicts with every
/// capture source, listener and export flag, so the capture process keeps
/// making no outbound connection for a container, and the forwarder reads no
/// packet.
#[derive(clap::Args, Debug, Clone)]
pub struct VconForwardArgs {
    /// Run as the vCon forwarder: deliver each container in this
    /// `--export-vcon-dir` spool to --vcon-forward-url, byte for byte, and
    /// move it out of the spool once the store answers. Captures nothing.
    /// Needs a URL and a credential, from a flag or from `[vcon_forward]` in
    /// the config file. Needs the `vcon` feature.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward",
        value_name = "SPOOL_DIR",
        conflicts_with_all = [
            "device", "input", "hep_listen", "hep_send", "bpf_filter",
            "bpf_file", "api", "mcp", "metrics", "export_vcon",
            "export_vcon_when", "export_vcon_dir", "mint_token", "replay",
        ]
    )]
    pub vcon_forward: Option<std::path::PathBuf>,

    /// Print the state of this `--export-vcon-dir` spool as JSON and exit 0:
    /// containers pending, delivered and failed, and the record the
    /// forwarder wrote beside each failed container. A snapshot of the files,
    /// read from the forwarder's default `delivered/` and `failed/`
    /// directories; it sends, moves and deletes nothing. The same answer the
    /// MCP tool `vcon_spool_status` and `GET /v1/vcon/spool` give. Exits 1
    /// when a directory exists and cannot be read. Needs the `vcon` feature.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-spool-status",
        value_name = "SPOOL_DIR",
        conflicts_with_all = [
            "device", "input", "hep_listen", "hep_send", "bpf_filter",
            "bpf_file", "api", "mcp", "metrics", "export_vcon",
            "export_vcon_when", "export_vcon_dir", "mint_token", "replay",
            "vcon_forward", "vcon_fetch",
        ]
    )]
    pub vcon_spool_status: Option<std::path::PathBuf>,

    /// Where the forwarder POSTs each container, `https://`,
    /// path and query included, for example
    /// `https://127.0.0.1:8000/vcon/external-ingress?ingress_list=sipnab`.
    /// With a --vcon-forward-kind other than `generic`, a URL with no path is
    /// the store's base URL and the kind adds its ingest path. Overrides
    /// `[vcon_forward] url`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-url",
        value_name = "URL",
        requires = "vcon_forward"
    )]
    pub vcon_forward_url: Option<String>,

    /// File holding the one header that authenticates the forwarder, as
    /// `Header-Name: value` on one line, for example
    /// `Authorization: Bearer <token>` or `x-conserver-api-token: <key>`.
    /// With a --vcon-forward-kind other than `generic` it may hold the bare
    /// key, and the kind supplies the header. Refused when other users can
    /// read it: chmod 600. The value never appears in a log line, an error or
    /// a failure record. Overrides `[vcon_forward] auth_file`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-auth-file",
        value_name = "FILE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_auth_file: Option<std::path::PathBuf>,

    /// The credential itself, as the auth file would hold it: one line,
    /// `Header-Name: value`, or the bare key with a --vcon-forward-kind other
    /// than `generic`. A flag's value is visible in the process list to
    /// other users of the host: prefer the SIPNAB_VCON_FORWARD_AUTH
    /// environment variable or --vcon-forward-auth-file. Refused beside
    /// --vcon-forward-auth-file or `[vcon_forward] auth_file`, and when
    /// empty. The value never appears in a log line, an error or a failure
    /// record.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-auth",
        value_name = "HEADER",
        env = "SIPNAB_VCON_FORWARD_AUTH",
        hide_env_values = true,
        value_parser = parse_forward_auth,
        conflicts_with = "vcon_forward_auth_file"
    )]
    pub vcon_forward_auth: Option<String>,

    /// What kind of store receives the containers: `generic` (the default:
    /// every setting given explicitly), `vcon-store` or `conserver`. A kind
    /// supplies the ingest path for a base URL and the header for a bare
    /// key; an explicit setting overrides each. No kind changes the
    /// container sent. Overrides `[vcon_forward] kind`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-kind",
        value_name = "KIND",
        value_parser = clap::builder::PossibleValuesParser::new(
            crate::config::FORWARD_KINDS.iter().copied()
        ),
        requires = "vcon_forward"
    )]
    pub vcon_forward_kind: Option<String>,

    /// Where a container goes, under its own name, once the store answers
    /// 2xx. Default: `delivered/` inside the spool. Must be on the spool's
    /// filesystem. Overrides `[vcon_forward] done`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-done",
        value_name = "DIR",
        requires = "vcon_forward"
    )]
    pub vcon_forward_done: Option<std::path::PathBuf>,

    /// Where a container goes when the store refuses it with a 4xx, beside
    /// a `<name>.error.json` record of the status and the store's answer.
    /// Default: `failed/` inside the spool. Must be on the spool's
    /// filesystem. Overrides `[vcon_forward] failed`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-failed",
        value_name = "DIR",
        requires = "vcon_forward"
    )]
    pub vcon_forward_failed: Option<std::path::PathBuf>,

    /// URL template the forwarder PUTs a container to when the POST answers
    /// 409 (the store already holds that uuid). `{uuid}` is replaced with the
    /// container's `uuid`, for example
    /// `https://store.example.com/v1/vcons/{uuid}`. Without it a 409 is a
    /// refusal like any other 4xx. Overrides `[vcon_forward] replace_url`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-replace-url",
        value_name = "TEMPLATE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_replace_url: Option<String>,

    /// Make one pass over the spool and exit: 0 when every container was
    /// delivered (or there was none), 1 when any was refused or is still
    /// waiting, 3 when the store answered 401 or 403. Without it the
    /// forwarder polls until SIGTERM.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-once",
        requires = "vcon_forward"
    )]
    pub vcon_forward_once: bool,

    /// Seconds between passes over the spool, 1 to 3600. Default: 5.
    /// Overrides `[vcon_forward] interval`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-interval",
        value_name = "SECS",
        value_parser = parse_forward_interval,
        requires = "vcon_forward"
    )]
    pub vcon_forward_interval: Option<u64>,

    /// Seconds the forwarder waits to connect, and for each read and write,
    /// before it treats the store as unreachable and retries later, 1 to 600.
    /// It also bounds each SCITT registration, its POST and its polling for
    /// the receipt. Default: 30. Overrides `[vcon_forward] timeout`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-timeout",
        value_name = "SECS",
        value_parser = parse_forward_timeout,
        requires = "vcon_forward"
    )]
    pub vcon_forward_timeout: Option<u64>,

    /// Seconds a container waits after its first failed try (a 5xx, a
    /// timeout or no connection); each failed try after it doubles the wait,
    /// up to --vcon-forward-backoff-cap. 1 to 4294967295, and no longer than
    /// the cap. Default: 2. Overrides `[vcon_forward] backoff_first`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-backoff-first",
        value_name = "SECS",
        value_parser = parse_forward_backoff_first,
        requires = "vcon_forward"
    )]
    pub vcon_forward_backoff_first: Option<u64>,

    /// The longest a container waits between tries, in seconds, 1 to
    /// 4294967295, and no shorter than --vcon-forward-backoff-first.
    /// Default: 300. Overrides `[vcon_forward] backoff_cap`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-backoff-cap",
        value_name = "SECS",
        value_parser = parse_forward_backoff_cap,
        requires = "vcon_forward"
    )]
    pub vcon_forward_backoff_cap: Option<u64>,

    /// The most bytes of a store's status line and headers the forwarder
    /// reads; an answer with more is treated as no answer and the container
    /// is retried. 1 to 4294967295. Default: 65536. Overrides
    /// `[vcon_forward] max_response_head`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-max-response-head",
        value_name = "BYTES",
        value_parser = parse_forward_max_response_head,
        requires = "vcon_forward"
    )]
    pub vcon_forward_max_response_head: Option<u64>,

    /// The most bytes of a store's answer to a refused container that its
    /// `<name>.error.json` record keeps, 1 to 4294967295. Default: 8192.
    /// Overrides `[vcon_forward] max_error_body`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-max-error-body",
        value_name = "BYTES",
        value_parser = parse_forward_max_error_body,
        requires = "vcon_forward"
    )]
    pub vcon_forward_max_error_body: Option<u64>,

    /// The `Content-Type` of a JSON container: `application/json` (the
    /// default), `application/vcon+json` or `application/vcon`. A gzip
    /// format container always goes as `application/vcon+gzip`
    /// (draft-ietf-vcon-vcon-core-05 section 6.4). Overrides
    /// `[vcon_forward] content_type`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-content-type",
        value_name = "TYPE",
        value_parser = parse_forward_content_type,
        requires = "vcon_forward"
    )]
    pub vcon_forward_content_type: Option<String>,

    /// Trust only the CA certificates in this PEM file for an `https://`
    /// store. Without it the forwarder trusts the host's CA bundle.
    /// Overrides `[vcon_forward] ca`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-ca",
        value_name = "FILE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_ca: Option<std::path::PathBuf>,

    /// Trust the CA certificates in this PEM file for an `https://` store in
    /// addition to the host's CA bundle: the store's certificate is accepted
    /// when the host's bundle or this file issued it. Use --vcon-forward-ca
    /// instead to trust only the named file. Either flag replaces both
    /// `[vcon_forward] ca` and `[vcon_forward] extra_ca`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-extra-ca",
        value_name = "FILE",
        requires = "vcon_forward",
        conflicts_with = "vcon_forward_ca"
    )]
    pub vcon_forward_extra_ca: Option<std::path::PathBuf>,

    /// The client certificate (PEM chain, the forwarder's own first) to present to
    /// an `https://` store that asks for one. Needs
    /// --vcon-forward-client-key. Both files are read again when they
    /// change, so a renewed certificate needs no restart. Overrides `[vcon_forward] client_cert`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-client-cert",
        value_name = "FILE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_client_cert: Option<std::path::PathBuf>,

    /// The private key (PEM) of --vcon-forward-client-cert: an ECDSA, Ed25519,
    /// RSA or ML-DSA key. Refused when every user can read or write it.
    /// Overrides `[vcon_forward] client_key`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-client-key",
        value_name = "FILE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_client_key: Option<std::path::PathBuf>,

    /// Register SCITT lifecycle statements (draft-howe-vcon-lifecycle-01)
    /// with the transparency service at this URL: `vcon_created` and
    /// `vcon_sent` for each container delivered, each a signed statement
    /// POSTed to `<URL>/entries` (draft-ietf-scitt-scrapi). A 202's
    /// `Location` is polled for the receipt within --vcon-forward-timeout,
    /// only on this URL's scheme, host and port. A statement holds the hash of
    /// what it says, not the text. Needs --vcon-forward-scitt-sign-key and
    /// --vcon-forward-scitt-issuer. Overrides `[vcon_forward] scitt_url`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-scitt-url",
        value_name = "URL",
        requires = "vcon_forward"
    )]
    pub vcon_forward_scitt_url: Option<String>,

    /// File holding the one header that authenticates to the transparency
    /// service, as `Header-Name: value` on one line. Refused when other users
    /// can read it: chmod 600. Overrides `[vcon_forward] scitt_auth_file`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-scitt-auth-file",
        value_name = "FILE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_scitt_auth_file: Option<std::path::PathBuf>,

    /// Trust only the CA certificates in this PEM file for an `https://`
    /// transparency service. Without it the host's CA bundle. Overrides
    /// `[vcon_forward] scitt_ca`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-scitt-ca",
        value_name = "FILE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_scitt_ca: Option<std::path::PathBuf>,

    /// The PEM private key the lifecycle statements are signed with: ML-DSA
    /// (post-quantum, FIPS 204) signs ML-DSA-44, -65 or -87, RSA signs RS256,
    /// EC P-256 signs ES256. Refused when other users can read
    /// it: chmod 600. Overrides `[vcon_forward] scitt_sign_key`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-scitt-sign-key",
        value_name = "FILE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_scitt_sign_key: Option<std::path::PathBuf>,

    /// The PEM certificate chain of the signing key, leaf first, carried in
    /// each statement's `x5chain`. Its first certificate must be the key's.
    /// Without it each statement names the key by its thumbprint (`kid`,
    /// RFC 9679), which the service has to know.
    /// Overrides `[vcon_forward] scitt_sign_cert`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-scitt-sign-cert",
        value_name = "FILE",
        requires = "vcon_forward"
    )]
    pub vcon_forward_scitt_sign_cert: Option<std::path::PathBuf>,

    /// The issuer each lifecycle statement names (CWT claim `iss`), a URI
    /// such as `https://pbx.example.com/sipnab`. Overrides
    /// `[vcon_forward] scitt_issuer`.
    #[arg(
        help_heading = "vCon forwarder",
        long = "vcon-forward-scitt-issuer",
        value_name = "URI",
        requires = "vcon_forward"
    )]
    pub vcon_forward_scitt_issuer: Option<String>,
}

/// `--vcon-resign`: re-sign a signed vCon for a long-term archive, as
/// draft-ietf-vcon-vcon-core-05 section 6.2.3 describes. A command of its
/// own: it reads one file, writes one, and captures nothing.
#[derive(clap::Args, Debug, Clone)]
pub struct VconResignArgs {
    /// Re-sign the signed vCon in this file (draft-ietf-vcon-vcon-core-05
    /// section 6.2.3): verify it, its signer's certificate within its
    /// validity period now, and sign it whole as the payload of a new JWS
    /// with --vcon-resign-key and --vcon-resign-cert, written to
    /// --vcon-resign-out. --vcon-signer-ca and --vcon-signer-sha256 check
    /// its signer too. Exit 0 written, 1 refused, 2 bad settings. Needs the
    /// `vcon` feature.
    #[arg(
        help_heading = "vCon archive",
        long = "vcon-resign",
        value_name = "FILE",
        requires_all = ["vcon_resign_key", "vcon_resign_cert", "vcon_resign_out"],
        conflicts_with_all = [
            "device", "input", "hep_listen", "hep_send", "bpf_filter",
            "bpf_file", "api", "mcp", "metrics", "export_vcon",
            "export_vcon_when", "export_vcon_dir", "mint_token", "replay",
            "vcon_forward", "vcon_fetch", "vcon_spool_status",
        ]
    )]
    pub vcon_resign: Option<std::path::PathBuf>,

    /// The PEM private key of the new signer: RSA, which signs `RS256`, or
    /// EC P-256, which signs `ES256`. Readable by its owner only.
    #[arg(
        help_heading = "vCon archive",
        long = "vcon-resign-key",
        value_name = "FILE",
        requires = "vcon_resign"
    )]
    pub vcon_resign_key: Option<std::path::PathBuf>,

    /// The PEM certificate chain of --vcon-resign-key, leaf first, carried
    /// in the new signature's `x5c`.
    #[arg(
        help_heading = "vCon archive",
        long = "vcon-resign-cert",
        value_name = "FILE",
        requires = "vcon_resign"
    )]
    pub vcon_resign_cert: Option<std::path::PathBuf>,

    /// Where the re-signed vCon is written, mode 0600. sipnab never
    /// replaces a file that exists.
    #[arg(
        help_heading = "vCon archive",
        long = "vcon-resign-out",
        value_name = "FILE",
        requires = "vcon_resign"
    )]
    pub vcon_resign_out: Option<std::path::PathBuf>,
}

/// `--vcon-audio-fetch`: read back the audio a vCon names by `url`, as a
/// `[[vcon.rule]]` with `audio = "url"` writes it. A command of its own: it
/// reads one container, fetches its recordings, and captures nothing.
#[derive(clap::Args, Debug, Clone)]
pub struct VconAudioFetchArgs {
    /// Read the vCon in this file, in any form `-I` reads, and for each
    /// recording Dialog Object with a `url`: fetch the file over `https://`,
    /// check its `content_hash` (draft-ietf-vcon-vcon-core-05 section 2.2),
    /// decrypt it with --vcon-key when it is a JWE, and write the audio to
    /// `<uuid>-dialog<N>.wav` or `.ogg` in --vcon-audio-fetch-out. Exit 0
    /// every recording written, 1 any refused, 2 bad settings. Needs the
    /// `vcon` feature.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-audio-fetch",
        value_name = "FILE",
        requires = "vcon_audio_fetch_out",
        conflicts_with_all = [
            "device", "input", "hep_listen", "hep_send", "bpf_filter",
            "bpf_file", "api", "mcp", "metrics", "export_vcon",
            "export_vcon_when", "export_vcon_dir", "mint_token", "replay",
            "vcon_forward", "vcon_fetch", "vcon_spool_status", "vcon_resign",
        ]
    )]
    pub vcon_audio_fetch: Option<std::path::PathBuf>,

    /// The directory each recording's audio is written to, mode 0600.
    /// Created, mode 0700, when it does not exist. sipnab never replaces a
    /// file that exists.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-audio-fetch-out",
        value_name = "DIR",
        requires = "vcon_audio_fetch"
    )]
    pub vcon_audio_fetch_out: Option<std::path::PathBuf>,

    /// Read each recording from the directory that holds the vCon, by the
    /// last segment of its `url`, instead of fetching it: for an
    /// `--export-vcon-dir` spool whose files your storage has not served yet.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-audio-fetch-local",
        requires = "vcon_audio_fetch",
        conflicts_with_all = ["vcon_audio_fetch_ca", "vcon_audio_fetch_extra_ca"]
    )]
    pub vcon_audio_fetch_local: bool,

    /// Trust only the CA certificates in this PEM file for the `https://`
    /// server that holds the audio. Without it sipnab trusts the host's CA
    /// bundle.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-audio-fetch-ca",
        value_name = "FILE",
        requires = "vcon_audio_fetch"
    )]
    pub vcon_audio_fetch_ca: Option<std::path::PathBuf>,

    /// Trust the CA certificates in this PEM file for the `https://` server
    /// that holds the audio, in addition to the host's CA bundle.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-audio-fetch-extra-ca",
        value_name = "FILE",
        requires = "vcon_audio_fetch",
        conflicts_with = "vcon_audio_fetch_ca"
    )]
    pub vcon_audio_fetch_extra_ca: Option<std::path::PathBuf>,

    /// The largest audio file read for one recording, in bytes, 1 to
    /// 4294967295. A larger one is refused and nothing is written for it.
    /// Default: 67108864 (64 MiB).
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-audio-fetch-max-size",
        value_name = "BYTES",
        value_parser = parse_fetch_max_size,
        requires = "vcon_audio_fetch"
    )]
    pub vcon_audio_fetch_max_size: Option<u64>,
}

/// `vCon fetcher` flags: the mode that reads stored vCons from a store by
/// uuid and writes each to a file.
///
/// A separate process from any capture, like the forwarder: `--vcon-fetch`
/// conflicts with every capture source, listener and export flag, so the
/// capture process keeps making no outbound connection.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct VconFetchArgs {
    /// Run as the vCon fetcher: read the container with each of these uuids
    /// from the store at --vcon-fetch-url and write it to
    /// `<uuid>.vcon.json` in --vcon-fetch-out. `-` reads the uuids from
    /// standard input, one per line. Captures nothing. Needs a URL and a
    /// credential, from a flag or from `[vcon_fetch]` in the config file.
    /// Needs the `vcon` feature.
    ///
    /// The law regulates capturing or recording calls: see LEGAL at the end
    /// of this help.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch",
        value_name = "UUID",
        num_args = 1..,
        conflicts_with_all = [
            "device", "input", "hep_listen", "hep_send", "bpf_filter",
            "bpf_file", "api", "mcp", "metrics", "export_vcon",
            "export_vcon_when", "export_vcon_dir", "mint_token", "replay",
            "vcon_forward",
        ]
    )]
    pub vcon_fetch: Vec<String>,

    /// The store to read from, `https://`. With a
    /// --vcon-fetch-kind other than `generic`, the store's base URL: the
    /// kind adds its read path after the URL's own path. A URL holding
    /// `{uuid}` is used as written, the uuid filled in, for any kind, and the
    /// `generic` kind needs one. Overrides `[vcon_fetch] url`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-url",
        value_name = "URL",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_url: Option<String>,

    /// File holding the credential, as the forwarder's auth file does: one
    /// `Header-Name: value` line, or, with a --vcon-fetch-kind other than
    /// `generic`, the bare key, which the kind sends in its header. Refused
    /// when other users can read it: chmod 600. The value never appears in a
    /// log line or an error. Overrides `[vcon_fetch] auth_file`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-auth-file",
        value_name = "FILE",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_auth_file: Option<std::path::PathBuf>,

    /// What kind of store holds the containers: `generic` (the default:
    /// --vcon-fetch-url is a template holding `{uuid}`, and the auth file a
    /// full header line), `vcon-store`, `conserver` or `vcon-mcp`. A kind
    /// supplies the read path, the header for a bare key, and the removal of
    /// what the store wraps around the container. Overrides
    /// `[vcon_fetch] kind`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-kind",
        value_name = "KIND",
        value_parser = clap::builder::PossibleValuesParser::new(
            crate::config::FETCH_KINDS.iter().copied()
        ),
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_kind: Option<String>,

    /// The directory each container is written to, as `<uuid>.vcon.json`,
    /// mode 0600. Created, mode 0700, when it does not exist. Default: the
    /// current directory.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-out",
        value_name = "DIR",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_out: Option<std::path::PathBuf>,

    /// Replace a `<uuid>.vcon.json` that already exists in --vcon-fetch-out.
    /// Without it, a uuid whose file exists is not fetched, and the run exits
    /// 1.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-overwrite",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_overwrite: bool,

    /// Seconds the fetcher waits to connect, and for each read and write,
    /// before it gives up on a container, 1 to 600. Default: 30. Overrides
    /// `[vcon_fetch] timeout`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-timeout",
        value_name = "SECS",
        value_parser = parse_fetch_timeout,
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_timeout: Option<u64>,

    /// The largest container the fetcher reads, in bytes, 1 to 4294967295.
    /// A larger answer is refused and nothing is written. Default: 67108864
    /// (64 MiB). Overrides `[vcon_fetch] max_size`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-max-size",
        value_name = "BYTES",
        value_parser = parse_fetch_max_size,
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_max_size: Option<u64>,

    /// The most bytes of a store's status line and headers the fetcher
    /// reads, 1 to 4294967295; an answer with more is refused. Default:
    /// 65536. Overrides `[vcon_fetch] max_response_head`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-max-response-head",
        value_name = "BYTES",
        value_parser = parse_fetch_max_response_head,
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_max_response_head: Option<u64>,

    /// Trust only the CA certificates in this PEM file for an `https://`
    /// store. Without it the fetcher trusts the host's CA bundle. Overrides
    /// `[vcon_fetch] ca`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-ca",
        value_name = "FILE",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_ca: Option<std::path::PathBuf>,

    /// Trust the CA certificates in this PEM file for an `https://` store in
    /// addition to the host's CA bundle: the store's certificate is accepted
    /// when the host's bundle or this file issued it. Use --vcon-fetch-ca
    /// instead to trust only the named file. Either flag replaces both
    /// `[vcon_fetch] ca` and `[vcon_fetch] extra_ca`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-extra-ca",
        value_name = "FILE",
        requires = "vcon_fetch",
        conflicts_with = "vcon_fetch_ca"
    )]
    pub vcon_fetch_extra_ca: Option<std::path::PathBuf>,

    /// The client certificate (PEM chain, the fetcher's own first) to present to
    /// an `https://` store that asks for one. Needs
    /// --vcon-fetch-client-key. Overrides `[vcon_fetch] client_cert`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-client-cert",
        value_name = "FILE",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_client_cert: Option<std::path::PathBuf>,

    /// The private key (PEM) of --vcon-fetch-client-cert: an ECDSA, Ed25519,
    /// RSA or ML-DSA key. Refused when every user can read or write it.
    /// Overrides `[vcon_fetch] client_key`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-client-key",
        value_name = "FILE",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_client_key: Option<std::path::PathBuf>,

    /// Decrypt each encrypted container (draft-ietf-vcon-vcon-core-05 section
    /// 6.3) with the RSA private key in this PEM file, verify its signature,
    /// and write the unsigned vCon inside. The file must be readable by its
    /// owner only. Without it the fetcher writes an encrypted container as the
    /// store holds it. Overrides `[vcon_fetch] decrypt_key`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-decrypt-key",
        value_name = "FILE",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_decrypt_key: Option<std::path::PathBuf>,

    /// Write a signed or decrypted container only when its signing certificate
    /// chains, through the intermediates in its `x5c`, to a CA in this PEM
    /// file, each certificate within its validity period. `system` uses the
    /// host's CA bundle instead; write `./system` for a file of that name. An
    /// encrypted container also needs --vcon-fetch-decrypt-key. Overrides
    /// `[vcon_fetch] signer_ca`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-signer-ca",
        value_name = "FILE|system",
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_signer_ca: Option<std::path::PathBuf>,

    /// Write a signed or decrypted container only when its signing
    /// certificate has this SHA-256 fingerprint: 64 hex digits, plain or
    /// colon-separated, either case, as `openssl x509 -noout -fingerprint
    /// -sha256` prints it. An encrypted container also needs
    /// --vcon-fetch-decrypt-key. Overrides `[vcon_fetch] signer_sha256`.
    #[arg(
        help_heading = "vCon fetcher",
        long = "vcon-fetch-signer-sha256",
        value_name = "HEX",
        value_parser = parse_signer_sha256,
        requires = "vcon_fetch"
    )]
    pub vcon_fetch_signer_sha256: Option<String>,
}

impl VconFetchArgs {
    /// The first fetcher option given without `--vcon-fetch`, or `None`.
    #[must_use]
    pub fn option_without_the_mode(&self) -> Option<&'static str> {
        if !self.vcon_fetch.is_empty() {
            return None;
        }
        [
            ("--vcon-fetch-url", self.vcon_fetch_url.is_some()),
            (
                "--vcon-fetch-auth-file",
                self.vcon_fetch_auth_file.is_some(),
            ),
            ("--vcon-fetch-kind", self.vcon_fetch_kind.is_some()),
            ("--vcon-fetch-out", self.vcon_fetch_out.is_some()),
            ("--vcon-fetch-overwrite", self.vcon_fetch_overwrite),
            ("--vcon-fetch-timeout", self.vcon_fetch_timeout.is_some()),
            ("--vcon-fetch-max-size", self.vcon_fetch_max_size.is_some()),
            (
                "--vcon-fetch-max-response-head",
                self.vcon_fetch_max_response_head.is_some(),
            ),
            ("--vcon-fetch-ca", self.vcon_fetch_ca.is_some()),
            (
                "--vcon-fetch-client-cert",
                self.vcon_fetch_client_cert.is_some(),
            ),
            (
                "--vcon-fetch-client-key",
                self.vcon_fetch_client_key.is_some(),
            ),
        ]
        .into_iter()
        .find_map(|(flag, given)| given.then_some(flag))
    }
}

impl VconForwardArgs {
    /// The first forwarder option given without `--vcon-forward`, or `None`.
    /// `--vcon-forward-auth` is not counted: its environment variable may be
    /// exported for every run on a host, and a capture run ignores it.
    #[must_use]
    pub fn option_without_the_mode(&self) -> Option<&'static str> {
        if self.vcon_forward.is_some() {
            return None;
        }
        [
            ("--vcon-forward-url", self.vcon_forward_url.is_some()),
            (
                "--vcon-forward-auth-file",
                self.vcon_forward_auth_file.is_some(),
            ),
            ("--vcon-forward-kind", self.vcon_forward_kind.is_some()),
            ("--vcon-forward-done", self.vcon_forward_done.is_some()),
            ("--vcon-forward-failed", self.vcon_forward_failed.is_some()),
            (
                "--vcon-forward-replace-url",
                self.vcon_forward_replace_url.is_some(),
            ),
            ("--vcon-forward-once", self.vcon_forward_once),
            (
                "--vcon-forward-interval",
                self.vcon_forward_interval.is_some(),
            ),
            (
                "--vcon-forward-timeout",
                self.vcon_forward_timeout.is_some(),
            ),
            (
                "--vcon-forward-backoff-first",
                self.vcon_forward_backoff_first.is_some(),
            ),
            (
                "--vcon-forward-backoff-cap",
                self.vcon_forward_backoff_cap.is_some(),
            ),
            (
                "--vcon-forward-max-response-head",
                self.vcon_forward_max_response_head.is_some(),
            ),
            (
                "--vcon-forward-max-error-body",
                self.vcon_forward_max_error_body.is_some(),
            ),
            (
                "--vcon-forward-content-type",
                self.vcon_forward_content_type.is_some(),
            ),
            ("--vcon-forward-ca", self.vcon_forward_ca.is_some()),
            (
                "--vcon-forward-client-cert",
                self.vcon_forward_client_cert.is_some(),
            ),
            (
                "--vcon-forward-client-key",
                self.vcon_forward_client_key.is_some(),
            ),
            (
                "--vcon-forward-scitt-url",
                self.vcon_forward_scitt_url.is_some(),
            ),
            (
                "--vcon-forward-scitt-auth-file",
                self.vcon_forward_scitt_auth_file.is_some(),
            ),
            (
                "--vcon-forward-scitt-ca",
                self.vcon_forward_scitt_ca.is_some(),
            ),
            (
                "--vcon-forward-scitt-sign-key",
                self.vcon_forward_scitt_sign_key.is_some(),
            ),
            (
                "--vcon-forward-scitt-sign-cert",
                self.vcon_forward_scitt_sign_cert.is_some(),
            ),
            (
                "--vcon-forward-scitt-issuer",
                self.vcon_forward_scitt_issuer.is_some(),
            ),
        ]
        .into_iter()
        .find_map(|(flag, given)| given.then_some(flag))
    }
}

/// `Config` flags.
///
/// Split out of [`Cli`] so clap's generated parser builds this group in its
/// own stack frame. See the `RUST_MIN_STACK` note this replaced in
/// `.cargo/config.toml`: one function carrying every flag sat just over the
/// 2 MiB libtest thread stack.
#[derive(clap::Args, Debug, Clone)]
pub struct ConfigArgs {
    /// Path to configuration file.
    #[arg(
        help_heading = "Config",
        short = 'f',
        long = "config",
        value_name = "FILE"
    )]
    pub config: Option<String>,

    /// Skip loading any configuration file.
    #[arg(help_heading = "Config", short = 'F', long = "no-config")]
    pub no_config: bool,

    /// Print which configuration file sipnab loaded and the keys it sets, then exit.
    ///
    /// The keys print as TOML, after expansion. Built-in defaults and
    /// command-line flags are not shown: a section the file does not set
    /// prints empty. A header names the file read, or says none was.
    #[arg(help_heading = "Config", short = 'D', long = "dump-config")]
    pub dump_config: bool,

    /// Panic immediately after startup (crash-handling self-test: verifies
    /// the `[crash]` report/backtrace/core policy end to end).
    #[arg(help_heading = "Config", long = "panic-selftest", hide = true)]
    pub panic_selftest: bool,

    /// Generate a shell completion script on stdout and exit.
    /// Example: `sipnab --completions bash > /etc/bash_completion.d/sipnab`.
    #[arg(help_heading = "Config", long = "completions", value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}

/// A named capture profile: a snaplen chosen for a purpose rather than a
/// number chosen by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum CaptureProfile {
    /// Keep every SIP header, drop the media payload.
    Signaling,
    /// Keep the whole frame, which is what sipnab has always done.
    Full,
}

impl CaptureProfile {
    /// The snaplen this profile asks for.
    ///
    /// 1500 for `signaling`, not the 200-400 the backlog first suggested. One
    /// SIP INVITE carrying a full `Record-Route` set, a long `Contact`, ISUP
    /// encapsulation or a fat SDP offer passes 400 bytes routinely, and a
    /// snaplen that cuts a header is far worse than one that keeps some
    /// payload: the message stops parsing, and the peer that sent a perfectly
    /// valid message is the one reported as broken. One MTU keeps every
    /// realistic signaling message whole while still dropping the bulk of an
    /// RTP stream, which is where the saving actually is.
    #[must_use]
    pub fn snaplen(self) -> u32 {
        match self {
            CaptureProfile::Signaling => 1500,
            CaptureProfile::Full => 65535,
        }
    }
}

/// The MCP server's transport (`--mcp-transport`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum McpTransport {
    /// JSON-RPC over stdin and stdout.
    #[default]
    Stdio,
    /// JSON-RPC over HTTP (needs the mcp-http feature).
    Http,
}

/// Source-address strategy for the scanner-kill response packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum KillSpoof {
    /// Spoof the victim's ip:port via a raw socket when `CAP_NET_RAW` is
    /// available, else fall back to an ephemeral UDP source.
    #[default]
    Auto,
    /// Require raw-socket spoofing; error if it cannot be opened.
    Raw,
    /// Never spoof; always send from an ephemeral UDP source.
    Ephemeral,
}

/// How much of a path sandbox a run wants.
///
/// One flag rather than a boolean plus `--require-sandbox`: the two would have
/// to agree, and "required but not enabled" is a state nobody means. Maps to
/// [`crate::sandbox::SandboxMode`], which is where the behavior lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum SandboxModeArg {
    /// No sandbox. The default, so no existing run changes behavior.
    #[default]
    Off,
    /// Install what this kernel supports; capture either way.
    BestEffort,
    /// Install it or refuse to capture.
    Required,
}

impl From<SandboxModeArg> for crate::sandbox::SandboxMode {
    fn from(mode: SandboxModeArg) -> Self {
        match mode {
            SandboxModeArg::Off => Self::Off,
            SandboxModeArg::BestEffort => Self::BestEffort,
            SandboxModeArg::Required => Self::Required,
        }
    }
}

/// How much syscall recording a run wants.
///
/// Deliberately separate from [`SandboxModeArg`]. They are different controls
/// with different failure modes — Landlock denies an open and the run goes
/// on, while seccomp `log` denies nothing and `enforce` kills the process —
/// and folding them into one flag would let an operator believe that asking
/// for a sandbox had asked for a syscall filter too.
///
/// `off` is the default because a mis-derived allowlist kills the process on
/// a capture box during the incident the capture was started for:
/// `docs/design/syscall-sandbox.md`
/// [section 8, "Recommendation"](https://github.com/NormB/sipnab/blob/main/docs/design/syscall-sandbox.md#8-recommendation).
/// `enforce` exists, and refuses to run without an allowlist derived on the
/// host that runs the capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum SeccompModeArg {
    /// No filter. The default, and the only mode fit for a live capture.
    #[default]
    Off,
    /// Record every call and allow every call.
    Log,
    /// Refuse every call outside the derived allowlist, fatally.
    ///
    /// The only mode that is a control, and the only one that can end a run.
    /// A call the list does not carry kills the process, with its number in
    /// the kernel log.
    ///
    /// It reads its allowlist from `SIPNAB_SECCOMP_ALLOWLIST` and refuses
    /// without one. No list ships in the binary for it to fall back on, and
    /// that is a measurement rather than caution: the reference list settled
    /// across sixteen run shapes and 29,048 records on one machine, and killed
    /// the process on the first run on another of the same architecture. An
    /// allowlist is per-HOST.
    ///
    /// Produce yours with `scripts/derive-seccomp-allowlist.sh`, on the host
    /// that will run the capture, against this build, exercising the features
    /// that capture uses.
    Enforce,
}

/// From/To column display mode selectable on the command line.
///
/// clap renders the variants in kebab-case (`default`, `host-port`, `user`,
/// `user-host-port`), matching the `[display] from_to` config spellings and
/// `tui::FromToMode::as_config_str`. Variant semantics mirror
/// `tui::FromToMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FromToModeArg {
    /// Username if present, else `host[:port]`.
    Default,
    /// `host[:port]` only.
    HostPort,
    /// Username only (the legacy behavior).
    User,
    /// `user@host:port` when both exist, else whichever exists.
    UserHostPort,
}

impl FromToModeArg {
    /// The canonical config/string spelling for this mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::HostPort => "host-port",
            Self::User => "user",
            Self::UserHostPort => "user-host-port",
        }
    }
}

/// A yes/no setting from its "on" flag, its "off" flag, its config key and
/// its default: the flag typed wins, then the key, then the default.
///
/// The two flags are declared with clap's `overrides_with` against each other,
/// so at most one arrives set and the last one typed is the one that does.
/// One rule for every switch, because the inline `flag || key` it replaces
/// left a file that turned a setting on with no way to turn it off again
/// short of `--no-config`.
#[must_use]
pub fn switch(on: bool, off: bool, key: Option<bool>, default: bool) -> bool {
    if on {
        true
    } else if off {
        false
    } else {
        key.unwrap_or(default)
    }
}

/// Why a listener's certificate/key pair is incomplete, or `None` when both
/// or neither were given.
///
/// One rule for every listener that serves TLS itself (the REST API, MCP over
/// HTTP, the metrics endpoint), and for the two places each is checked:
/// startup validation, and the listener itself, which a library caller
/// reaches without the CLI. Either half alone is refused rather than ignored,
/// because ignoring it would serve plain HTTP on a port the operator meant
/// for HTTPS.
///
/// # Arguments
///
/// * `flags` — the listener's `(certificate flag, key flag)`, as an operator
///   types them: [`API_TLS_FLAGS`], [`MCP_TLS_FLAGS`] or
///   [`METRICS_TLS_FLAGS`].
/// * `first_file` — the certificate chain's path, if given.
/// * `second_file` — the private key's path, if given.
///
/// # Returns
///
/// The refusal, naming the file that was given and the flag that was not.
pub fn tls_pair_problem(
    flags: (&str, &str),
    first_file: Option<&str>,
    second_file: Option<&str>,
) -> Option<String> {
    // `first` names the chain's flag and `second` the private key's, and the
    // two files are their PATHS. Neutral names on purpose: CodeQL's
    // cleartext-logging query reads a variable named for a certificate or a
    // key as that certificate or key, and the message names only a flag and a
    // path.
    let (first, second) = flags;
    let (given_flag, file, missing) = match (first_file, second_file) {
        (Some(file), None) => (first, file, second),
        (None, Some(file)) => (second, file, first),
        _ => return None,
    };
    Some(format!(
        "{given_flag} {file} was given without {missing}: HTTPS needs both, and \
         sipnab will not serve plain HTTP on a port meant for HTTPS"
    ))
}

/// The alert settings one run resolves from its flags and `[security]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertSettings {
    /// The `--alert` values, else `[security] alert`: channels and rules.
    pub sources: Vec<String>,
    /// The setting `sources` came from, for a refusal to name.
    pub from: &'static str,
    /// The command an alert runs: `--alert-exec`, else `[security]
    /// alert_exec`.
    pub exec: Option<String>,
    /// Alerts go to syslog: `--syslog`, or `syslog` among `sources`.
    pub syslog: bool,
    /// Alerts are written as JSON lines: `--alert-json`, or `json` among
    /// `sources`.
    pub json: bool,
}

/// The REST API's certificate and key flags, for [`tls_pair_problem`].
pub const API_TLS_FLAGS: (&str, &str) = ("--api-tls-cert", "--api-tls-key");

/// MCP over HTTP's certificate and key flags, for [`tls_pair_problem`].
pub const MCP_TLS_FLAGS: (&str, &str) = ("--mcp-tls-cert", "--mcp-tls-key");

/// The metrics endpoint's certificate and key flags, for
/// [`tls_pair_problem`].
pub const METRICS_TLS_FLAGS: (&str, &str) = ("--metrics-tls-cert", "--metrics-tls-key");

/// [`tls_pair_problem`] for the REST API's `--api-tls-cert` /
/// `--api-tls-key`.
pub fn api_tls_pair_problem(first_file: Option<&str>, second_file: Option<&str>) -> Option<String> {
    tls_pair_problem(API_TLS_FLAGS, first_file, second_file)
}

/// What a client-certificate refusal calls a listener's four TLS settings:
/// flag names (`--api-tls-client-ca`), or a flag and its key
/// (`--api-tls-client-ca (or [api] tls_client_ca)`).
#[derive(Debug, Clone, Copy)]
pub struct ClientAuthLabels<'a> {
    /// The client CA setting.
    pub ca: &'a str,
    /// The client-auth mode setting.
    pub mode: &'a str,
    /// The first setting of the listener's TLS pair: its certificate chain.
    ///
    /// Named `first` and `second`, as [`tls_pair_problem`]'s halves are,
    /// because CodeQL's cleartext-logging query reads a value named for a
    /// certificate or a key as that certificate or key. These hold flag
    /// names, and the refusals print nothing else.
    pub first: &'a str,
    /// The second setting of the listener's TLS pair: its private key.
    pub second: &'a str,
}

/// The REST API's client-certificate flags, for [`client_auth_problem`].
pub const API_CLIENT_AUTH_LABELS: ClientAuthLabels<'static> = ClientAuthLabels {
    ca: "--api-tls-client-ca",
    mode: "--api-tls-client-auth",
    first: API_TLS_FLAGS.0,
    second: API_TLS_FLAGS.1,
};

/// MCP over HTTP's client-certificate flags, for [`client_auth_problem`].
pub const MCP_CLIENT_AUTH_LABELS: ClientAuthLabels<'static> = ClientAuthLabels {
    ca: "--mcp-tls-client-ca",
    mode: "--mcp-tls-client-auth",
    first: MCP_TLS_FLAGS.0,
    second: MCP_TLS_FLAGS.1,
};

/// Why a listener's client-certificate settings cannot be served: `Err` with
/// the refusal, `Ok` when they can.
///
/// One rule for startup validation and for the listener itself, as
/// [`tls_pair_problem`] is. Each refusal stops the run rather than serving a
/// listener that checks less than the operator asked for:
///
/// * `optional` or `required` with no client CA: there is nothing to verify
///   a certificate against.
/// * A client CA on a listener that serves plain HTTP, unless the mode is
///   `off`: a client certificate is asked for only in a TLS handshake.
///
/// A client CA with the mode set to `off` is accepted, and `off` wins, so a
/// command line can turn off client certificates a config file asks for.
///
/// # Arguments
///
/// * `labels` — what to call the settings in the message.
/// * `setting` — the resolved CA file and mode.
/// * `serves_tls` — whether both the certificate and the key are set.
///
/// # Errors
///
/// The refusal, naming the settings by `labels`.
pub fn client_auth_problem(
    labels: ClientAuthLabels<'_>,
    setting: &crate::config::ClientCertAuth,
    serves_tls: bool,
) -> Result<(), String> {
    use crate::config::ClientAuthMode;
    let ClientAuthLabels {
        ca: ca_label,
        mode: mode_label,
        first,
        second,
    } = labels;
    match (setting.ca.as_deref(), setting.mode) {
        (None, Some(mode @ (ClientAuthMode::Optional | ClientAuthMode::Required))) => Err(format!(
            "{mode_label} {} needs {ca_label}: name the CA that issues the client \
                 certificates",
            mode.name()
        )),
        // `off` wins over a client CA: a command line can turn off what the
        // config file asks for, and the listener says it does not read the CA.
        (None, _) | (Some(_), Some(ClientAuthMode::Off)) => Ok(()),
        (Some(file), _) if !serves_tls => Err(format!(
            "{ca_label} {file} needs {first} and {second}: a client certificate is asked \
             for only in a TLS handshake"
        )),
        (Some(_), _) => Ok(()),
    }
}

/// `DO, gb,,do` → `["DO", "GB"]`: one rule for the flag and the config key.
pub fn parse_destination_list(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split(',') {
        let iso = part.trim().to_ascii_uppercase();
        if !iso.is_empty() && !out.contains(&iso) {
            out.push(iso);
        }
    }
    out
}

/// The two ceilings one MCP `find_in_captures` sweep runs under.
///
/// Resolved once per run by [`Cli::mcp_sweep_limits`] from
/// `--mcp-sweep-max-files` / `--mcp-sweep-deadline-ms` and their `[limits]`
/// keys, and carried to the MCP server as one value. A per-call request is
/// reduced to them by [`Self::clamp`], the one place that rule is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpSweepLimits {
    /// Files one sweep may open.
    pub max_files: usize,
    /// Wall-clock one sweep may spend, in milliseconds.
    pub deadline_ms: u64,
}

impl Default for McpSweepLimits {
    /// The shipped ceilings, [`Cli::DEFAULT_MCP_SWEEP_MAX_FILES`] and
    /// [`Cli::DEFAULT_MCP_SWEEP_DEADLINE_MS`].
    fn default() -> Self {
        Self {
            max_files: usize::try_from(Cli::DEFAULT_MCP_SWEEP_MAX_FILES).unwrap_or(usize::MAX),
            deadline_ms: Cli::DEFAULT_MCP_SWEEP_DEADLINE_MS,
        }
    }
}

/// The bounds on the `find_in_captures` jobs one MCP server holds: sweeps
/// running at once, finished results waiting for collection, and how long
/// one waits.
///
/// Resolved once per run by [`Cli::mcp_sweep_job_limits`] from
/// `--mcp-sweep-max-running`, `--mcp-sweep-max-held-results` and
/// `--mcp-sweep-result-retention-secs` and their `[limits]` keys, and carried
/// to the MCP server as one value. Separate from [`McpSweepLimits`] because
/// these bound the server's table of jobs, not one sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpSweepJobLimits {
    /// Sweeps one server runs at once.
    pub max_running: usize,
    /// Finished results one server holds for collection at once.
    pub max_held_results: usize,
    /// Seconds a finished result waits for its poll, from the moment the
    /// sweep finished.
    pub result_retention_secs: u64,
}

impl Default for McpSweepJobLimits {
    /// The shipped bounds, [`Cli::DEFAULT_MCP_SWEEP_MAX_RUNNING`],
    /// [`Cli::DEFAULT_MCP_SWEEP_MAX_HELD_RESULTS`] and
    /// [`Cli::DEFAULT_MCP_SWEEP_RESULT_RETENTION_SECS`].
    fn default() -> Self {
        Self {
            max_running: usize::try_from(Cli::DEFAULT_MCP_SWEEP_MAX_RUNNING).unwrap_or(usize::MAX),
            max_held_results: usize::try_from(Cli::DEFAULT_MCP_SWEEP_MAX_HELD_RESULTS)
                .unwrap_or(usize::MAX),
            result_retention_secs: Cli::DEFAULT_MCP_SWEEP_RESULT_RETENTION_SECS,
        }
    }
}

impl McpSweepLimits {
    /// The limits one call runs under: each requested value clamped to the
    /// ceiling in `self`, and `0` or no request meaning the ceiling itself.
    #[must_use]
    pub fn clamp(self, max_files: Option<u32>, deadline_ms: Option<u64>) -> Self {
        Self {
            max_files: match max_files {
                Some(0) | None => self.max_files,
                Some(n) => usize::try_from(n).unwrap_or(usize::MAX).min(self.max_files),
            },
            deadline_ms: match deadline_ms {
                Some(0) | None => self.deadline_ms,
                Some(n) => n.min(self.deadline_ms),
            },
        }
    }
}

impl Cli {
    /// Built-in caps, used when neither the CLI nor `[limits]` names one.
    ///
    /// These were `default_value` attributes on the flags themselves, which is
    /// why `[limits]` could never take effect: clap filled the field in
    /// whether or not the operator passed anything, so "not given" and "given
    /// the default" were indistinguishable and the config key had nothing to
    /// override. The flags are now `Option`, and the default lives here.
    pub const DEFAULT_DIALOG_LIMIT: u64 = 100_000;
    /// Default RTP stream table cap — see [`Self::DEFAULT_DIALOG_LIMIT`].
    pub const DEFAULT_MAX_STREAMS: u64 = 50_000;
    /// Default TCP reassembly session cap — see [`Self::DEFAULT_DIALOG_LIMIT`].
    pub const DEFAULT_MAX_REASSEMBLY: u64 = 10_000;
    /// Default MCP response row ceiling — see [`Self::DEFAULT_DIALOG_LIMIT`].
    pub const DEFAULT_MCP_MAX_ROWS: u64 = 1_000;
    /// Default MCP body/snippet ceiling, in bytes — see
    /// [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// The number lives here rather than in `mcp::shape` because this module
    /// is compiled into every native build while that one is not, so a single
    /// definition can serve both — `mcp::shape::DEFAULT_MAX_BODY_BYTES` reads
    /// it from here.
    pub const DEFAULT_MCP_MAX_BODY_BYTES: u64 = 4_096;
    /// Default ceiling on one whole paged MCP response, in bytes — see
    /// [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// 1 MiB, chosen so that no response sipnab gave before the budget
    /// existed changes. Measured over every capture in `tests/pcap-samples`
    /// that loads, at the default `limit` and at `limit: 1000`, on the paged
    /// tools: the largest response was 561,420 bytes (`list_dialogs` with
    /// `limit: 1000` over `sipp-branch-scenario.pcapng`), and the largest at
    /// the default `limit` was 52,809 bytes (`get_dialog` over
    /// `DTMFsipinfo.pcap`). 1 MiB is under twice the first and twenty times
    /// the second, so the budget only binds on a page far larger than any
    /// of those, or when a caller or operator asks for less.
    ///
    /// Lives here for the reason [`Self::DEFAULT_MCP_MAX_BODY_BYTES`]
    /// records.
    pub const DEFAULT_MCP_MAX_RESPONSE_BYTES: u64 = 1_048_576;
    /// Default ceiling on one `await_condition` wait, in seconds — see
    /// [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// The number lives here rather than in `mcp::tools::await_condition`
    /// for the reason [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records: this
    /// module is compiled into every native build while that one is not, so
    /// a single definition can serve both.
    pub const DEFAULT_MCP_MAX_WAIT_SECONDS: u64 = 60;
    /// Default ceiling on the files one `find_in_captures` sweep opens — see
    /// [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// Twenty answers "which of the recent ones" without turning one tool
    /// call into a read of a spool that may hold months. Lives here for the
    /// reason [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records.
    pub const DEFAULT_MCP_SWEEP_MAX_FILES: u64 = 20;
    /// Default ceiling on the wall-clock one `find_in_captures` sweep spends,
    /// in milliseconds — see [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// Lives here for the reason [`Self::DEFAULT_MCP_MAX_BODY_BYTES`]
    /// records.
    pub const DEFAULT_MCP_SWEEP_DEADLINE_MS: u64 = 30_000;
    /// Default number of `find_in_captures` sweeps one server runs at once —
    /// see [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// Each sweep is an OS thread reading capture files from one disk, so
    /// sweeps past a handful compete for the same disk and finish no sooner
    /// together than one after another. Four lets an agent run a few
    /// questions side by side without letting a loop of calls start a thread
    /// per call. Lives here for the reason
    /// [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records.
    pub const DEFAULT_MCP_SWEEP_MAX_RUNNING: u64 = 4;
    /// Default number of finished `find_in_captures` results one server
    /// holds for collection — see [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// An agent that never polls would otherwise leave one result behind per
    /// sweep. Sixteen is four rounds of
    /// [`Self::DEFAULT_MCP_SWEEP_MAX_RUNNING`]. Lives here for the reason
    /// [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records.
    pub const DEFAULT_MCP_SWEEP_MAX_HELD_RESULTS: u64 = 16;
    /// Default seconds a finished `find_in_captures` result waits for its
    /// poll: ten minutes from the moment the sweep finished — see
    /// [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// Long enough for an agent that started a sweep, did other work and came
    /// back; short enough that results nobody collects do not outlive the
    /// conversation that asked for them. Lives here for the reason
    /// [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records.
    pub const DEFAULT_MCP_SWEEP_RESULT_RETENTION_SECS: u64 = 600;
    /// Default color mode. `auto` means "color when stdout is a terminal".
    pub const DEFAULT_COLOR: &'static str = "auto";
    /// Default scanner-kill response code. `200 OK` is the conventional default: it
    /// ends the scan without telling the scanner anything about the target.
    pub const DEFAULT_KILL_RESPONSE: u16 = 200;
    /// Default HEP global ingest ceiling — see [`Self::DEFAULT_DIALOG_LIMIT`].
    pub const DEFAULT_HEP_RATE_LIMIT: u64 = 50_000;
    /// Default registration-flood threshold, in REGISTER/s from one source.
    pub const DEFAULT_REG_FLOOD_THRESHOLD: u32 = 50;
    /// Default ceiling on scanner-kill responses per second.
    ///
    /// Ten, and deliberately small: this bounds packets sipnab TRANSMITS in
    /// reply to packets an attacker sent, so the failure it guards is sipnab
    /// becoming a reflector aimed at whoever the attacker forged as the
    /// source. The same figure as `--exec-rate-limit`, so an operator who has
    /// tuned one has tuned their intuition for the other.
    pub const DEFAULT_KILL_RATE_LIMIT: u32 = 10;
    /// Default cap on findings one lint rule may report for one dialog.
    pub const DEFAULT_LINT_MAX_PER_RULE: u64 = 25;
    /// Default number of security findings held in memory.
    pub const DEFAULT_FINDINGS_HISTORY: u64 = 1_000;
    /// Floor under the derived detector-state sweep age, in seconds.
    ///
    /// The age this run shipped with before the age became derived. See
    /// [`Self::security_sweep_max_age`] for why it stays a floor rather than
    /// being replaced outright.
    pub const SHIPPED_SWEEP_MAX_AGE: u64 = 120;
    /// Default REST response row ceiling — see [`Self::DEFAULT_DIALOG_LIMIT`].
    ///
    /// Defined here rather than in `output::api` for the reason
    /// [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records: this module is compiled
    /// into every native build and that one is not.
    pub const DEFAULT_API_MAX_ROWS: u64 = 1_000;
    /// Default REST requests one client IP may make per second. `0` disables
    /// the cap, the reading every per-peer rate knob here gives it.
    pub const DEFAULT_API_RATE_LIMIT_PER_PEER: u32 = 100;
    /// Default distinct peers one rate-limit window may hold.
    ///
    /// The number lives here, beside the other defaults, rather than in
    /// `crate::rate_limit` — which reads it from here — for the reason
    /// [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records: that module is compiled
    /// only for a `hep` or `mcp` build, and this resolver answers for every
    /// native one.
    ///
    /// The matching FLOOR lives further out still, on
    /// [`crate::config::MIN_TRACKED_PEERS`], because `config` is compiled in
    /// builds that have no CLI at all and a key whose floor is enforced in
    /// some builds and not others is worse than one with no floor.
    pub const DEFAULT_MAX_TRACKED_PEERS: usize = 4096;
    /// Default findings one MCP server accepts before refusing further writes.
    ///
    /// The number lives here rather than in `crate::mcp::findings` — which is
    /// `pub(in crate::mcp)` and compiled only for an `mcp` build — for the
    /// reason [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records: `Selection` carries
    /// the resolved figure through `start_servers`, which is compiled whether
    /// or not the server behind it is.
    pub const DEFAULT_MCP_MAX_FINDINGS: u64 = 1_000;
    /// Default metrics scrapes served at once before further ones get `503`.
    ///
    /// The number lives here rather than in `crate::output::prometheus_server`
    /// — which reads it from here — for the reason
    /// [`Self::DEFAULT_MCP_MAX_BODY_BYTES`] records: that module is compiled
    /// only for a `metrics` build, and this resolver answers for every native
    /// one. `Selection` carries the resolved figure through `start_servers`,
    /// which is compiled whether or not the server behind it is.
    pub const DEFAULT_METRICS_MAX_CONN: usize = 16;

    /// Whether this run writes call content to disk: a vCon writer
    /// ([`Self::exports_vcon`]: an export flag or a `[[vcon.rule]]`), `-O`,
    /// `--export-audio`, or `--mcp-file-root`, where the MCP tools write
    /// captures, audio and evidence packages.
    ///
    /// Every one of them obeys the persistence gate, which reads its ceiling
    /// from here. The list names the writer of `-O` as well as the vCon
    /// writers, so `authorized` over REST tells what the run does, and
    /// closing the gate stops all of them.
    ///
    /// THE rule for "this run writes content". The REST gate's ceiling is read
    /// off it, and so is the `--redact` refusal, so the two cannot disagree
    /// about a run. Both sources count because both are the operator's own
    /// choice, made before the run started: a config file is chosen at the
    /// terminal like a flag, and only a network request is a lesser authority.
    /// While this read the flags alone, a run whose only writer was a
    /// configured rule got a gate that was never authorized, and adding
    /// `--api` or `--mcp` silently stopped the rule writing.
    ///
    /// A rule counts only in a build with the vCon exporter: without it the
    /// rule writes nothing, and a gate reporting `authorized: true` would be
    /// reporting a writer that does not exist. A flag needs no such test,
    /// because [`Self::validate`] refuses an export flag in that build.
    ///
    /// A flag or key added later that writes content belongs here, and
    /// `persists_content_names_every_flag_that_writes_content` is where that
    /// is stated, so the omission breaks a test rather than shipping a gate
    /// that reports no authority over a run that is writing.
    #[must_use]
    pub fn persists_content(&self, config: &crate::config::Config) -> bool {
        self.exports_vcon(config) || self.writes_content_outside_vcon()
    }

    /// Whether this run writes call content other than vCon containers:
    /// `-O`, `--save-calls`, `--export-audio`, `--export-mermaid-dir`, or
    /// `--mcp-file-root`, where the MCP tools write captures, audio and
    /// evidence packages.
    ///
    /// The part of [`Self::persists_content`] a TUI run carries out: the TUI
    /// loop runs no vCon exporter, so its gate counts these and not
    /// [`Self::exports_vcon`].
    #[must_use]
    pub fn writes_content_outside_vcon(&self) -> bool {
        self.capture_args.output.is_some()
            || self.capture_args.save_calls.is_some()
            || self.call_query_args.export_audio.is_some()
            || self.call_query_args.export_mermaid_dir.is_some()
            || self.mcp_args.mcp_file_root.is_some()
    }

    /// Whether this run writes vCon containers: `--export-vcon`,
    /// `--export-vcon-when`, or a `[[vcon.rule]]` in the config file.
    ///
    /// The part of [`Self::persists_content`] that only the vCon exporter
    /// carries out. Asked on its own where the answer depends on that
    /// exporter: the `--redact` refusal (redaction rewrites a container) and
    /// the TUI refusal (the TUI loop runs no exporter). A rule counts only in
    /// a build with the exporter, for the reason `persists_content` gives.
    #[must_use]
    pub fn exports_vcon(&self, config: &crate::config::Config) -> bool {
        self.output_args.export_vcon.is_some()
            || self.output_args.export_vcon_when.is_some()
            || (cfg!(feature = "vcon") && !config.vcon.rule.is_empty())
    }

    /// Whether this run redacts what it exports.
    ///
    /// The companion of [`Self::exports_vcon`], which names the flags and
    /// rules that write a container: redaction acts on what that writes, so a
    /// run where one is true and the other false is an operator asking for a
    /// guarantee over nothing.
    ///
    /// A method rather than a bare field read, so the flag and the checks that
    /// depend on it cannot drift: [`Self::validate`] refuses an inert
    /// `--redact`, and the export path builds a policy from the same answer.
    #[must_use]
    pub fn redacting(&self) -> bool {
        self.output_args.redact
    }

    /// Whether this run writes its vCon containers WHILE it runs: the
    /// `--export-vcon-when` spool, or the one `--export-vcon <CALL-ID>` call.
    ///
    /// A live capture (a device, or `--hep-listen`) never reaches the end of
    /// its input, and the usual way it ends is a stop signal, which writes
    /// nothing. So a live run writes each matching call's container (or the
    /// one named call's) on the periodic sweep, soon after the call ends. A
    /// `-I` run reads to the end and writes everything there, as it always has.
    ///
    /// THE rule for "live export": the receive loop and [`Self::validate`]
    /// both ask it, so the run that exports live and the run whose
    /// end-of-run-only flags are refused cannot drift apart.
    #[must_use]
    pub fn exports_vcon_live(&self) -> bool {
        !self.has_input()
            && (self.output_args.export_vcon_when.is_some()
                || self.output_args.export_vcon.is_some())
    }

    /// Dialog cap: `--limit`, else `[limits] dialog_limit`, else the default.
    ///
    /// The explicit flag wins because it is the more specific instruction —
    /// the same precedence the boolean settings use (`cli.capture_args.no_rtp ||
    /// config.capture.no_rtp`), stated here because a numeric setting cannot
    /// express it with an `||`.
    #[must_use]
    pub fn dialog_limit(&self, config: &crate::config::Config) -> usize {
        self.dialog_args
            .limit
            .or(config.limits.dialog_limit)
            .unwrap_or(Self::DEFAULT_DIALOG_LIMIT) as usize
    }

    /// Declared one-way delay: `--one-way-delay`, else `[media] one_way_delay_ms`.
    ///
    /// `None` means the operator declared nothing, which is DIFFERENT from
    /// declaring the default — the resolver then falls back to what the far
    /// end reported, and only then to the assumption.
    #[must_use]
    pub fn declared_one_way_delay_ms(&self, config: &crate::config::Config) -> Option<f64> {
        self.mcp_args
            .one_way_delay_ms
            .or(config.media.one_way_delay_ms)
    }

    /// MCP response ceiling: `--mcp-max-rows`, else `[limits] mcp_max_rows`,
    /// else the default. See [`Self::dialog_limit`] for the precedence rule.
    ///
    /// Bounds rows in ONE list-style MCP response. Unrelated to
    /// [`Self::dialog_limit`], which bounds dialogs tracked over the whole run
    /// and defaults 100x higher -- the two are confused often enough that the
    /// difference is worth stating here.
    /// MCP tool selection: `--mcp-tools`, else `[mcp] tools`, else `full`.
    /// Custom bundles always come from `[mcp.bundles]`.
    ///
    /// # Errors
    ///
    /// The resolver's message, naming the flag or the key it came from, for
    /// an empty or unknown name or a malformed custom bundle.
    pub fn mcp_tool_selection(
        &self,
        config: &crate::config::Config,
    ) -> Result<crate::mcp_profile::ToolSelection, String> {
        let (asked, from): (Vec<String>, &str) = match (&self.mcp_args.mcp_tools, &config.mcp.tools)
        {
            (Some(flag), _) => (flag.split(',').map(str::to_string).collect(), "--mcp-tools"),
            (None, Some(list)) => (list.clone(), "[mcp] tools"),
            // Still resolved, so a malformed `[mcp.bundles]` refuses the run
            // before anything names it.
            (None, None) => (vec![crate::mcp_profile::FULL.to_string()], "[mcp.bundles]"),
        };
        crate::mcp_profile::resolve(&asked, &config.mcp.bundles).map_err(|e| format!("{from}: {e}"))
    }

    /// Whether the MCP server sends output schemas: `--mcp-output-schemas`,
    /// else `[mcp] output_schemas`, else off.
    #[must_use]
    pub fn mcp_output_schemas(&self, config: &crate::config::Config) -> bool {
        self.mcp_args
            .mcp_output_schemas
            .or(config.mcp.output_schemas)
            .unwrap_or(false)
    }

    #[must_use]
    pub fn mcp_row_cap(&self, config: &crate::config::Config) -> usize {
        self.mcp_args
            .mcp_max_rows
            .or(config.limits.mcp_max_rows)
            .unwrap_or(Self::DEFAULT_MCP_MAX_ROWS) as usize
    }

    /// MCP body/snippet ceiling: `--mcp-max-body-bytes`, else
    /// `[limits] mcp_max_body_bytes`, else the default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// Bounds the WIDTH of a row where [`Self::mcp_row_cap`] bounds their
    /// number. A caller can always ask for fewer rows; nothing it can send
    /// widens one, which is why this needed an operator setting more than the
    /// row cap did.
    #[must_use]
    pub fn mcp_body_cap(&self, config: &crate::config::Config) -> usize {
        self.mcp_args
            .mcp_max_body_bytes
            .or(config.limits.mcp_max_body_bytes)
            .unwrap_or(Self::DEFAULT_MCP_MAX_BODY_BYTES) as usize
    }

    /// MCP whole-response ceiling: `--mcp-max-response-bytes`, else
    /// `[limits] mcp_max_response_bytes`, else the default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// Bounds the whole page where [`Self::mcp_row_cap`] bounds its rows and
    /// [`Self::mcp_body_cap`] the width of one body in a row.
    #[must_use]
    pub fn mcp_response_cap(&self, config: &crate::config::Config) -> usize {
        let bytes = self
            .mcp_args
            .mcp_max_response_bytes
            .or(config.limits.mcp_max_response_bytes)
            .unwrap_or(Self::DEFAULT_MCP_MAX_RESPONSE_BYTES);
        usize::try_from(bytes).unwrap_or(usize::MAX)
    }

    /// MCP wait ceiling: `--mcp-max-wait-seconds`, else
    /// `[limits] mcp_max_wait_seconds`, else the default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// Bounds the DURATION of one `await_condition` call where
    /// [`Self::mcp_row_cap`] and [`Self::mcp_body_cap`] bound the size of an
    /// answer. It is the only one of the three that bounds a resource the
    /// caller holds while returning nothing.
    #[must_use]
    pub fn mcp_wait_cap(&self, config: &crate::config::Config) -> u64 {
        self.mcp_args
            .mcp_max_wait_seconds
            .or(config.limits.mcp_max_wait_seconds)
            .unwrap_or(Self::DEFAULT_MCP_MAX_WAIT_SECONDS)
    }

    /// MCP sweep ceilings: `--mcp-sweep-max-files` / `--mcp-sweep-deadline-ms`,
    /// else `[limits] mcp_sweep_max_files` / `mcp_sweep_deadline_ms`, else the
    /// defaults. See [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The ceilings `find_in_captures` clamps a per-call request to, with
    /// [`McpSweepLimits::clamp`].
    #[must_use]
    pub fn mcp_sweep_limits(&self, config: &crate::config::Config) -> McpSweepLimits {
        let files = self
            .mcp_args
            .mcp_sweep_max_files
            .or(config.limits.mcp_sweep_max_files)
            .unwrap_or(Self::DEFAULT_MCP_SWEEP_MAX_FILES);
        McpSweepLimits {
            // Bounded by `MAX_MCP_SWEEP_MAX_FILES`, which is `u32::MAX`, so
            // this fits `usize` on every target sipnab builds for.
            max_files: usize::try_from(files).unwrap_or(usize::MAX),
            deadline_ms: self
                .mcp_args
                .mcp_sweep_deadline_ms
                .or(config.limits.mcp_sweep_deadline_ms)
                .unwrap_or(Self::DEFAULT_MCP_SWEEP_DEADLINE_MS),
        }
    }

    /// MCP sweep job bounds: `--mcp-sweep-max-running`,
    /// `--mcp-sweep-max-held-results` and `--mcp-sweep-result-retention-secs`,
    /// else `[limits] mcp_sweep_max_running`, `mcp_sweep_max_held_results` and
    /// `mcp_sweep_result_retention_secs`, else the defaults. See
    /// [`Self::dialog_limit`] for the precedence rule.
    #[must_use]
    pub fn mcp_sweep_job_limits(&self, config: &crate::config::Config) -> McpSweepJobLimits {
        let running = self
            .mcp_args
            .mcp_sweep_max_running
            .or(config.limits.mcp_sweep_max_running)
            .unwrap_or(Self::DEFAULT_MCP_SWEEP_MAX_RUNNING);
        let held = self
            .mcp_args
            .mcp_sweep_max_held_results
            .or(config.limits.mcp_sweep_max_held_results)
            .unwrap_or(Self::DEFAULT_MCP_SWEEP_MAX_HELD_RESULTS);
        McpSweepJobLimits {
            // Both are bounded by small maxima (`MAX_MCP_SWEEP_MAX_RUNNING`,
            // `MAX_MCP_SWEEP_MAX_HELD_RESULTS`), so they fit `usize` on every
            // target sipnab builds for.
            max_running: usize::try_from(running).unwrap_or(usize::MAX),
            max_held_results: usize::try_from(held).unwrap_or(usize::MAX),
            result_retention_secs: self
                .mcp_args
                .mcp_sweep_result_retention_secs
                .or(config.limits.mcp_sweep_result_retention_secs)
                .unwrap_or(Self::DEFAULT_MCP_SWEEP_RESULT_RETENTION_SECS),
        }
    }

    /// Per-stream loss-log retention: `--max-lost-sequences`, else
    /// `[limits] max_lost_sequences`, else the shipped default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The default is sourced from
    /// [`crate::rtp::stream::DEFAULT_LOST_SEQ_LOG_CAP`] rather than restated,
    /// so the shipped figure has one definition and the resolver cannot
    /// disagree with the code it feeds.
    #[must_use]
    pub fn lost_sequence_log_cap(&self, config: &crate::config::Config) -> usize {
        self.rtp_args
            .max_lost_sequences
            .or(config.limits.max_lost_sequences)
            .map_or(crate::rtp::stream::DEFAULT_LOST_SEQ_LOG_CAP, |v| v as usize)
    }

    /// Quality-snapshot period: `--quality-interval`, else
    /// `[limits] quality_interval_secs`, else the shipped default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The default is sourced from
    /// [`crate::rtp::stream::DEFAULT_QUALITY_INTERVAL_SECS`] rather than
    /// restated, so the shipped figure has one definition and the resolver
    /// cannot disagree with the code it feeds.
    #[must_use]
    pub fn quality_interval_secs(&self, config: &crate::config::Config) -> i64 {
        self.rtp_args
            .quality_interval_secs
            .or(config.limits.quality_interval_secs)
            .and_then(|v| i64::try_from(v).ok())
            .unwrap_or(crate::rtp::stream::DEFAULT_QUALITY_INTERVAL_SECS)
    }

    /// `--group-by` caps: the flags, else `[limits] max_groups` /
    /// `max_grouped_messages`, else the shipped pair.
    ///
    /// Resolved as a PAIR because that is how `GroupBuffer` consumes them, and
    /// a resolver per cap is a resolver a call site can half-apply.
    #[must_use]
    pub fn group_caps(&self, config: &crate::config::Config) -> crate::output::group::GroupCaps {
        let shipped = crate::output::group::GroupCaps::default();
        crate::output::group::GroupCaps {
            groups: self
                .output_args
                .max_groups
                .or(config.limits.max_groups)
                .map_or(shipped.groups, |v| v as usize),
            buffered: self
                .output_args
                .max_grouped_messages
                .or(config.limits.max_grouped_messages)
                .map_or(shipped.buffered, |v| v as usize),
        }
    }

    /// In-memory pcapng ceiling: `--max-metadata-file-bytes`, else
    /// `[limits] max_metadata_file_bytes`, else the shipped default.
    ///
    /// A memory-exhaustion guard, so the shipped default stays where it is and
    /// raising it is the operator's declaration that they trust the file. See
    /// [`crate::capture::pcapng_meta::DEFAULT_MAX_METADATA_FILE_BYTES`] for
    /// what that exposes.
    #[must_use]
    pub fn metadata_file_byte_cap(&self, config: &crate::config::Config) -> u64 {
        self.limits_args
            .max_metadata_file_bytes
            .or(config.limits.max_metadata_file_bytes)
            .unwrap_or(crate::capture::pcapng_meta::DEFAULT_MAX_METADATA_FILE_BYTES)
    }

    /// SIP/TCP reassembly ceiling: `--max-tcp-buffer`, else
    /// `[limits] max_tcp_buffer`, else the shipped default.
    ///
    /// The default is sourced from
    /// [`crate::capture::reassembly::DEFAULT_MAX_TCP_BUFFER`] rather than
    /// restated, so the figure the warning quotes and the figure the flush
    /// enforces cannot drift apart.
    #[must_use]
    pub fn tcp_buffer_cap(&self, config: &crate::config::Config) -> usize {
        self.limits_args
            .max_tcp_buffer
            .or(config.limits.max_tcp_buffer)
            .map_or(crate::capture::reassembly::DEFAULT_MAX_TCP_BUFFER, |v| {
                v as usize
            })
    }

    /// Whether RTP is left out of this run: `--no-rtp` / `--rtp` (the last
    /// typed), else `[capture] no_rtp`, else analyzed.
    #[must_use]
    pub fn no_rtp(&self, config: &crate::config::Config) -> bool {
        switch(
            self.capture_args.no_rtp,
            self.capture_args.rtp,
            config.capture.no_rtp,
            false,
        )
    }

    /// The ingest method filter, `(drop, only)`: `[capture] drop_methods`
    /// and `only_methods` with `--drop-method` / `--only-method` added (the
    /// settings table's `Merge::Union`). Both empty: nothing is dropped.
    #[must_use]
    pub fn method_filter(&self, config: &crate::config::Config) -> (Vec<String>, Vec<String>) {
        let cap = &config.capture;
        let mut drop = cap.drop_methods.clone().unwrap_or_default();
        drop.extend(self.capture_args.drop_method.iter().cloned());
        let mut only = cap.only_methods.clone().unwrap_or_default();
        only.extend(self.capture_args.only_method.iter().cloned());
        (drop, only)
    }

    /// Whether times show as deltas: `--delta-time` / `--no-delta-time`, else
    /// `[display] delta_time`, else absolute.
    #[must_use]
    pub fn delta_time(&self, config: &crate::config::Config) -> bool {
        switch(
            self.output_args.delta_time,
            self.output_args.no_delta_time,
            config.display.delta_time,
            false,
        )
    }

    /// Whether the TUI runs in sngrep mode: `--sngrep-mode` /
    /// `--no-sngrep-mode`, else `[display] sngrep_mode`, else off.
    #[must_use]
    pub fn sngrep_mode(&self, config: &crate::config::Config) -> bool {
        switch(
            self.output_args.sngrep_mode,
            self.output_args.no_sngrep_mode,
            config.display.sngrep_mode,
            false,
        )
    }

    /// Whether privileges are kept: `--no-priv-drop` / `--priv-drop`, else
    /// `[privilege] no_priv_drop`, else dropped.
    #[must_use]
    pub fn no_priv_drop(&self, config: &crate::config::Config) -> bool {
        switch(
            self.privilege_args.no_priv_drop,
            self.privilege_args.priv_drop,
            config.privilege.no_priv_drop,
            false,
        )
    }

    /// Whether fraud detection runs: `--fraud-detect` / `--no-fraud-detect`,
    /// else `[security] fraud_detect`, else off.
    #[must_use]
    pub fn fraud_detect(&self, config: &crate::config::Config) -> bool {
        switch(
            self.security_args.fraud_detect,
            self.security_args.no_fraud_detect,
            config.security.fraud_detect,
            false,
        )
    }

    /// Whether scanners are answered: `--kill-scanner` / `--no-kill-scanner`,
    /// else `[security] kill_scanner`, else off.
    #[must_use]
    pub fn kill_scanner(&self, config: &crate::config::Config) -> bool {
        switch(
            self.security_args.kill_scanner,
            self.security_args.no_kill_scanner,
            config.security.kill_scanner,
            false,
        )
    }

    /// Whether scanner detection is detect-only: `--kill-scanner-detect-only`
    /// / `--no-kill-scanner-detect-only`, else `[security]
    /// kill_scanner_detect_only`, else off. Detect-only builds the scanner
    /// detector and never answers a scanner.
    #[must_use]
    pub fn kill_scanner_detect_only(&self, config: &crate::config::Config) -> bool {
        switch(
            self.security_args.kill_scanner_detect_only,
            self.security_args.no_kill_scanner_detect_only,
            config.security.kill_scanner_detect_only,
            false,
        )
    }

    /// Whether this run builds the scanner detector: [`Self::kill_scanner`]
    /// or [`Self::kill_scanner_detect_only`].
    #[must_use]
    pub fn scanner_detection(&self, config: &crate::config::Config) -> bool {
        self.kill_scanner(config) || self.kill_scanner_detect_only(config)
    }

    /// Whether reverse-DNS lookups run: `--reverse-dns` / `--no-reverse-dns`,
    /// else `[names] reverse_dns`, else off; never under `--no-resolve`.
    #[must_use]
    pub fn reverse_dns(&self, config: &crate::config::Config) -> bool {
        !self.name_args.no_resolve
            && switch(
                self.name_args.reverse_dns,
                self.name_args.no_reverse_dns,
                config.names.reverse_dns,
                false,
            )
    }

    /// Whether names are shown for addresses. `--no-resolve` turns it off
    /// whatever else would turn it on; otherwise any of `--resolve`,
    /// `[names] enabled`, reverse DNS, a `--names` file, `[names] hosts_file`
    /// or a non-empty `[names.manual]` turns it on.
    #[must_use]
    pub fn resolve_names(&self, config: &crate::config::Config) -> bool {
        let cfg = &config.names;
        !self.name_args.no_resolve
            && (switch(self.name_args.resolve, false, cfg.enabled, false)
                || self.reverse_dns(config)
                || !self.name_args.names.is_empty()
                || cfg.hosts_file.is_some()
                || cfg.manual.as_ref().is_some_and(|m| !m.is_empty()))
    }

    /// Whether HEP-encapsulated SIP in the capture is unwrapped: `-E` /
    /// `--no-hep-parse` (the last typed), else `[capture] hep_parse`, else off.
    #[must_use]
    pub fn hep_parse(&self, config: &crate::config::Config) -> bool {
        switch(
            self.hep_args.hep_parse,
            self.hep_args.no_hep_parse,
            config.capture.hep_parse,
            false,
        )
    }

    /// The HEP listener's address and where it came from: `--hep-listen`,
    /// else `[hep] listen`.
    ///
    /// The key is not read in a run that reads capture files (`-I`). Such a
    /// run with `-L` typed is refused for a security reason
    /// (`refuse_conflicting_sources`); a key that stands in the file must
    /// not turn every `sipnab -I capture.pcap` into that refusal.
    /// [`Self::inert_key_warnings`] says so when it happens.
    #[must_use]
    pub fn hep_listen_with_origin<'a>(
        &'a self,
        config: &'a crate::config::Config,
    ) -> Option<(&'a str, crate::settings::Origin)> {
        use crate::settings::Origin;
        if let Some(addr) = self.hep_args.hep_listen.as_deref() {
            return Some((addr, Origin::CommandLine));
        }
        if self.has_input() {
            return None;
        }
        config
            .hep
            .listen
            .as_deref()
            .map(|addr| (addr, Origin::ConfigFile))
    }

    /// The HEP listener's address: `--hep-listen`, else `[hep] listen`; `None`
    /// when this run starts no listener. See [`Self::hep_listen_with_origin`].
    #[must_use]
    pub fn hep_listen<'a>(&'a self, config: &'a crate::config::Config) -> Option<&'a str> {
        self.hep_listen_with_origin(config).map(|(addr, _)| addr)
    }

    /// The HEP listener's source allowlist: every `--hep-allow` when the flag
    /// is given at least once, else `[hep] allow`.
    #[must_use]
    pub fn hep_allow<'a>(&'a self, config: &'a crate::config::Config) -> &'a [String] {
        if self.hep_args.hep_allow.is_empty() {
            &config.hep.allow
        } else {
            &self.hep_args.hep_allow
        }
    }

    /// A HEP flag given on a run that starts neither side that reads it.
    ///
    /// The parser used to refuse these with `requires`, which reads the
    /// command line alone: with the listener started by `[hep] listen` it
    /// refused `--hep-senders` on a run that has a listener. The rule is the
    /// same, asked once the config file is known.
    ///
    /// # Returns
    ///
    /// The refusal, naming every such flag; `None` when each flag given has
    /// its side.
    #[must_use]
    pub fn hep_side_flags_problem(&self, config: &crate::config::Config) -> Option<String> {
        let h = &self.hep_args;
        let listener = self.hep_listen(config).is_some();
        let sender = h.hep_send.is_some();
        let given = |rows: &[(&'static str, bool)]| -> Vec<&'static str> {
            rows.iter()
                .filter(|(_, given)| *given)
                .map(|(flag, _)| *flag)
                .collect()
        };
        let listener_only = given(&[
            ("--hep-allow", !h.hep_allow.is_empty()),
            ("--hep-listen-transport", h.hep_listen_transport.is_some()),
            ("--hep-hmac-window", h.hep_hmac_window_secs.is_some()),
            ("--hep-silence-warn", h.hep_silence_warn_secs.is_some()),
            ("--hep-senders", h.hep_senders),
            ("--th-mappings", h.th_mappings),
            ("--hep-rate-limit", h.hep_rate_limit.is_some()),
            (
                "--hep-rate-limit-per-peer",
                h.hep_rate_limit_per_peer != PerPeerLimit::Off,
            ),
        ]);
        if !listener && !listener_only.is_empty() {
            return Some(format!(
                "{} applies to the HEP listener, which this run does not start. Start it \
                 with --hep-listen/-L, or with [hep] listen in the config file.",
                listener_only.join(", ")
            ));
        }
        let either_side = given(&[
            ("--hep-auth-file", h.hep_auth_file.is_some()),
            ("--hep-auth-mode", h.hep_auth_mode != HepAuthMode::default()),
        ]);
        if !listener && !sender && !either_side.is_empty() {
            return Some(format!(
                "{} applies to the HEP listener and the HEP sender, and this run starts \
                 neither. Start one with --hep-listen/-L, with [hep] listen in the config \
                 file, or with --hep-send/-H.",
                either_side.join(", ")
            ));
        }
        None
    }

    /// SIP-over-WebSocket port set: `--ws-portrange`, else
    /// `[capture] ws_ports`, else the shipped set.
    ///
    /// Returns `None` for "nobody declared a range", which is NOT the same as
    /// an empty set: unwrapping then happens on
    /// [`crate::capture::websocket::WS_PORTS`]. Both sources are parsed by
    /// `crate::config::parse_portrange`, the same function `--portrange` uses,
    /// so the two flags cannot come to disagree about what a range looks like.
    ///
    /// # Errors
    ///
    /// When the spec is not two ports separated by `-` with start <= end:
    /// `crate::Error::CliValidation` for the flag, such as "Invalid
    /// --ws-portrange: Expected format 'start-end' (e.g., '5060-5061'), got
    /// '80'", and `crate::Error::ConfigInvalid` naming `[capture] ws_ports` for the
    /// key. The kind is the origin: the caller derives the exit code from it.
    pub fn ws_port_range(
        &self,
        config: &crate::config::Config,
    ) -> Result<Option<(u16, u16)>, crate::Error> {
        if let Some(spec) = self.capture_args.ws_portrange.as_deref() {
            return crate::config::parse_portrange(spec)
                .map(Some)
                .map_err(|e| crate::Error::CliValidation(format!("Invalid --ws-portrange: {e}")));
        }
        let Some(spec) = config.capture.ws_ports.as_deref() else {
            return Ok(None);
        };
        crate::config::parse_portrange(spec)
            .map(Some)
            .map_err(|e| crate::Error::ConfigInvalid(format!("[capture] ws_ports: {e}")))
    }

    /// Gzip inflation ceiling: `--max-gunzip-bytes`, else
    /// `[limits] max_gunzip_bytes`, else the shipped default.
    ///
    /// A gzip-bomb guard, on the same terms as
    /// [`Self::metadata_file_byte_cap`] — see
    /// [`crate::capture::pcap_reader::DEFAULT_MAX_GUNZIP_BYTES`].
    #[must_use]
    pub fn gunzip_byte_cap(&self, config: &crate::config::Config) -> u64 {
        self.limits_args
            .max_gunzip_bytes
            .or(config.limits.max_gunzip_bytes)
            .unwrap_or(crate::capture::pcap_reader::DEFAULT_MAX_GUNZIP_BYTES)
    }

    /// Reverse-DNS cache size: `--dns-cache-entries`, else
    /// `[names] dns_cache_entries`, else the resolver's own default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The default is read from
    /// [`crate::names::MAX_DNS_CACHE_ENTRIES`] rather than restated here, so
    /// the figure an operator is told and the cap the cache enforces cannot
    /// drift apart. The worker queue's depth is derived from the result by
    /// [`crate::names::dns_queue_capacity`] rather than resolved separately.
    #[must_use]
    pub fn dns_cache_entries(&self, config: &crate::config::Config) -> usize {
        self.name_args
            .dns_cache_entries
            .or(config.names.dns_cache_entries)
            .map_or(crate::names::MAX_DNS_CACHE_ENTRIES, |v| v as usize)
    }

    /// HEP HMAC acceptance window: `--hep-hmac-window`, else
    /// `[security] hep_hmac_window_secs`, else the shipped width. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The default is read from
    /// [`crate::capture::hep::DEFAULT_HMAC_WINDOW_SECS`] rather than restated
    /// here, so the window an operator is told, the window the verifier
    /// applies, and the number the refusal warning quotes are all one figure.
    #[cfg(feature = "hep")]
    #[must_use]
    pub fn hep_hmac_window_secs(&self, config: &crate::config::Config) -> u64 {
        self.hep_args
            .hep_hmac_window_secs
            .or(config.security.hep_hmac_window_secs)
            .unwrap_or(crate::capture::hep::DEFAULT_HMAC_WINDOW_SECS)
    }

    /// How long a HEP listener may go without admitting a packet before it
    /// warns: `--hep-silence-warn`, else the shipped threshold.
    ///
    /// The default is read from
    /// [`crate::capture::hep_roster::HEP_IDLE_WARN_AFTER`] rather than
    /// restated, so the threshold `--help` implies and the one the listener
    /// applies are one figure. Zero is kept as zero: it turns the warning off.
    #[must_use]
    pub fn hep_silence_warn_after(&self) -> std::time::Duration {
        self.hep_args.hep_silence_warn_secs.map_or(
            crate::capture::hep_roster::HEP_IDLE_WARN_AFTER,
            std::time::Duration::from_secs,
        )
    }

    /// MCP findings budget: `--mcp-max-findings`, else
    /// `[limits] mcp_max_findings`, else the default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// Bounds how much an agent may WRITE into the operator's journal, which is
    /// the opposite direction from [`Self::mcp_row_cap`] and
    /// [`Self::mcp_body_cap`]. Past the budget the write is refused out loud
    /// rather than dropped, and nothing is evicted to make room: a finding is a
    /// log line the journal already holds, so there is no retained copy for a
    /// newer one to displace.
    #[must_use]
    pub fn mcp_findings_cap(&self, config: &crate::config::Config) -> u64 {
        self.mcp_args
            .mcp_max_findings
            .or(config.limits.mcp_max_findings)
            .unwrap_or(Self::DEFAULT_MCP_MAX_FINDINGS)
    }

    /// Metrics connection ceiling: `--metrics-max-conn`, else
    /// `[limits] metrics_max_conn`, else the server's own default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The default is [`Self::DEFAULT_METRICS_MAX_CONN`], which the accept
    /// loop's own `DEFAULT_MAX_CONCURRENT_CONNECTIONS` reads from, so the
    /// figure an operator is told and the gate the loop builds cannot disagree.
    #[must_use]
    pub fn metrics_conn_cap(&self, config: &crate::config::Config) -> usize {
        self.listener_args
            .metrics_max_conn
            .or(config.limits.metrics_max_conn)
            .map_or(Self::DEFAULT_METRICS_MAX_CONN, |v| v as usize)
    }

    /// REST response ceiling: `--api-max-rows`, else `[limits] api_max_rows`,
    /// else the default. See [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The REST twin of [`Self::mcp_row_cap`], bounding rows in ONE list-style
    /// response rather than dialogs held over the run. The two surfaces
    /// document the same policy — the consumer owns the ceiling — and now read
    /// it from the same kind of setting.
    #[must_use]
    pub fn api_row_cap(&self, config: &crate::config::Config) -> usize {
        self.listener_args
            .api_max_rows
            .or(config.limits.api_max_rows)
            .unwrap_or(Self::DEFAULT_API_MAX_ROWS) as usize
    }

    /// Whether the REST API serves the web console: `--api-console`, else
    /// `[api] console`, else off.
    #[must_use]
    pub fn api_console(&self, config: &crate::config::Config) -> bool {
        self.listener_args
            .api_console
            .or(config.api.console)
            .unwrap_or(false)
    }

    /// Whether `--api-console` asked for the web console on a run with no
    /// `--api`.
    ///
    /// The REST API listener serves the console, which has no listener of
    /// its own, so the flag without `--api` asks for something this run
    /// cannot give. `[api] console = true` is not asked about: the key says
    /// to serve the console whenever the API is on, and with the API off it
    /// is unused, as every other `[api]` key is. `--api-console=false` asks
    /// for nothing.
    #[must_use]
    pub fn console_flag_without_api(&self) -> bool {
        self.listener_args.api_console == Some(true) && self.listener_args.api.is_none()
    }

    /// The REST API's `Host` allowlist additions: `--api-allowed-host`, else
    /// `[api] allowed_hosts`, else none. The flag REPLACES the key's list
    /// rather than adding to it, as `--mcp-tools` replaces `[mcp] tools`: a
    /// command line that names the hosts is the whole answer.
    #[must_use]
    pub fn api_allowed_hosts(&self, config: &crate::config::Config) -> Vec<String> {
        if self.listener_args.api_allowed_host.is_empty() {
            config.api.allowed_hosts.clone().unwrap_or_default()
        } else {
            self.listener_args.api_allowed_host.clone()
        }
    }

    /// The metrics endpoint's `Host` allowlist additions:
    /// `--metrics-allowed-host`, else `[metrics] allowed_hosts`, else none.
    /// The flag replaces the key's list, as `--api-allowed-host` does.
    #[must_use]
    pub fn metrics_allowed_hosts(&self, config: &crate::config::Config) -> Vec<String> {
        if self.listener_args.metrics_allowed_host.is_empty() {
            config.metrics.allowed_hosts.clone().unwrap_or_default()
        } else {
            self.listener_args.metrics_allowed_host.clone()
        }
    }

    /// The REST API's certificate and key: each flag, else its `[api]` key.
    ///
    /// Each half resolves on its own, so a file can hold the key while the
    /// command line names a renewed certificate. Whether the two make a pair
    /// is checked on the result by [`Self::tls_settings_problem`].
    #[must_use]
    pub fn api_tls_files(
        &self,
        config: &crate::config::Config,
    ) -> (Option<String>, Option<String>) {
        (
            self.listener_args
                .api_tls_cert
                .clone()
                .or_else(|| config.api.tls_cert.clone()),
            self.listener_args
                .api_tls_key
                .clone()
                .or_else(|| config.api.tls_key.clone()),
        )
    }

    /// MCP over HTTP's certificate and key: each flag, else its `[mcp]` key.
    /// See [`Self::api_tls_files`].
    #[must_use]
    pub fn mcp_tls_files(
        &self,
        config: &crate::config::Config,
    ) -> (Option<String>, Option<String>) {
        (
            self.mcp_args
                .mcp_tls_cert
                .clone()
                .or_else(|| config.mcp.tls_cert.clone()),
            self.mcp_args
                .mcp_tls_key
                .clone()
                .or_else(|| config.mcp.tls_key.clone()),
        )
    }

    /// The plain HTTP each listener may serve: on loopback when its
    /// `--*-plain-http` flag, else its `plain_http` key, says so; on any
    /// address when its `--*-insecure-plain-http-on-network` flag, else its
    /// `insecure_plain_http_on_network` key, does.
    #[must_use]
    pub fn plain_http(
        &self,
        config: &crate::config::Config,
    ) -> crate::plain_http::PlainHttpListeners {
        let allowed = |loopback: [Option<bool>; 2], network: [Option<bool>; 2]| {
            let on = |[flag, key]: [Option<bool>; 2]| flag.or(key).unwrap_or(false);
            crate::plain_http::PlainHttp {
                on_loopback: on(loopback),
                on_network: on(network),
            }
        };
        let (l, m) = (&self.listener_args, &self.mcp_args);
        crate::plain_http::PlainHttpListeners {
            api: allowed(
                [l.api_plain_http, config.api.plain_http],
                [
                    l.api_insecure_plain_http_on_network,
                    config.api.insecure_plain_http_on_network,
                ],
            ),
            mcp: allowed(
                [m.mcp_plain_http, config.mcp.plain_http],
                [
                    m.mcp_insecure_plain_http_on_network,
                    config.mcp.insecure_plain_http_on_network,
                ],
            ),
            metrics: allowed(
                [l.metrics_plain_http, config.metrics.plain_http],
                [
                    l.metrics_insecure_plain_http_on_network,
                    config.metrics.insecure_plain_http_on_network,
                ],
            ),
        }
    }

    /// The TLS profile of this run: `--tls-profile`, else `[tls] profile`,
    /// else `hybrid`.
    #[must_use]
    pub const fn tls_profile(&self, config: &crate::config::Config) -> crate::config::TlsProfile {
        crate::config::TlsProfile::effective(self.listener_args.tls_profile, config.tls.profile)
    }

    /// Whether a TLS peer without a post-quantum key exchange will do:
    /// `--allow-classical-tls` / `--no-classical-tls` (the last typed), else
    /// `[tls] allow_classical_tls`, else yes.
    #[must_use]
    pub fn allow_classical_tls(&self, config: &crate::config::Config) -> bool {
        switch(
            self.listener_args.allow_classical_tls,
            self.listener_args.no_classical_tls,
            config.tls.allow_classical_tls,
            true,
        )
    }

    /// The signature algorithms that count in this run:
    /// `--signature-algorithms`, else `[signatures] algorithms`; `None`
    /// allows all.
    #[must_use]
    pub fn signature_algorithms(
        &self,
        config: &crate::config::Config,
    ) -> Option<Vec<crate::config::SignatureAlgorithm>> {
        self.capture_args
            .signature_algorithms
            .clone()
            .or_else(|| config.signatures.algorithms.clone())
    }

    /// The REST API's client-certificate settings: each flag, else its
    /// `[api]` key, resolved on its own as [`Self::api_tls_files`] does.
    #[must_use]
    pub fn api_client_auth(&self, config: &crate::config::Config) -> crate::config::ClientCertAuth {
        crate::config::ClientCertAuth {
            ca: self
                .listener_args
                .api_tls_client_ca
                .clone()
                .or_else(|| config.api.tls_client_ca.clone()),
            mode: self
                .listener_args
                .api_tls_client_auth
                .or(config.api.tls_client_auth),
        }
    }

    /// MCP over HTTP's client-certificate settings: each flag, else its
    /// `[mcp]` key. See [`Self::api_client_auth`].
    #[must_use]
    pub fn mcp_client_auth(&self, config: &crate::config::Config) -> crate::config::ClientCertAuth {
        crate::config::ClientCertAuth {
            ca: self
                .mcp_args
                .mcp_tls_client_ca
                .clone()
                .or_else(|| config.mcp.tls_client_ca.clone()),
            mode: self
                .mcp_args
                .mcp_tls_client_auth
                .or(config.mcp.tls_client_auth),
        }
    }

    /// The metrics endpoint's certificate and key: each flag, else its
    /// `[metrics]` key. See [`Self::api_tls_files`].
    #[must_use]
    pub fn metrics_tls_files(
        &self,
        config: &crate::config::Config,
    ) -> (Option<String>, Option<String>) {
        (
            self.listener_args
                .metrics_tls_cert
                .clone()
                .or_else(|| config.metrics.tls_cert.clone()),
            self.listener_args
                .metrics_tls_key
                .clone()
                .or_else(|| config.metrics.tls_key.clone()),
        )
    }

    /// The HEP sender's trust, as `(replace-with CA, add-to-host CA)`.
    ///
    /// ONE setting rather than two keys: when the command line names either
    /// `--hep-tls-ca` or `--hep-tls-extra-ca`, it replaces both `[hep]
    /// tls_ca` and `[hep] tls_extra_ca`. Resolved key by key, a file's
    /// `tls_ca` and a flag's extra CA would make a pair that means "only this
    /// file" and "the host's roots too" at once.
    #[must_use]
    pub fn hep_tls_trust(
        &self,
        config: &crate::config::Config,
    ) -> (Option<std::path::PathBuf>, Option<std::path::PathBuf>) {
        crate::config::trust_pair(
            (
                self.hep_args.hep_tls_ca.as_ref(),
                self.hep_args.hep_tls_extra_ca.as_ref(),
            ),
            (config.hep.tls_ca.as_ref(), config.hep.tls_extra_ca.as_ref()),
        )
    }

    /// The HEP listener's certificate and key: each flag, else its `[hep]`
    /// key. See [`Self::api_tls_files`].
    #[must_use]
    pub fn hep_tls_files(
        &self,
        config: &crate::config::Config,
    ) -> (Option<std::path::PathBuf>, Option<std::path::PathBuf>) {
        (
            self.hep_args
                .hep_tls_cert
                .clone()
                .or_else(|| config.hep.tls_cert.clone()),
            self.hep_args
                .hep_tls_key
                .clone()
                .or_else(|| config.hep.tls_key.clone()),
        )
    }

    /// Why the resolved TLS settings cannot start this run, or `None`.
    ///
    /// Checked on the values after flags and `sipnab.toml` are combined,
    /// because a pair can be split across the two: either half alone from
    /// either source is refused, naming the half that was given and both ways
    /// to give the other. Also refused: `[hep] tls_ca` beside `[hep]
    /// tls_extra_ca`, and a TLS HEP listener with no certificate or key.
    ///
    /// Keys for a listener this run does not start are checked too. A file
    /// holding half a pair is broken whichever run reads it, and saying so on
    /// the run that does not need it is earlier than on the one that does.
    #[must_use]
    pub fn tls_settings_problem(&self, config: &crate::config::Config) -> Option<String> {
        self.tls_settings_refusal(config)
            .map(|(_, message)| message)
    }

    /// [`Self::tls_settings_problem`], with where the refused setting came
    /// from: the command line when it supplied any part of the refused pair
    /// (or asked for the TLS HEP listener), else the config file.
    #[must_use]
    pub fn tls_settings_refusal(
        &self,
        config: &crate::config::Config,
    ) -> Option<(crate::settings::Origin, String)> {
        use crate::settings::Origin;
        fn label(flag: &str, section: &str, key: &str) -> String {
            format!("{flag} (or [{section}] {key})")
        }
        let (l, m) = (&self.listener_args, &self.mcp_args);
        let pairs = [
            (
                "api",
                API_TLS_FLAGS,
                self.api_tls_files(config),
                l.api_tls_cert.is_some() || l.api_tls_key.is_some(),
            ),
            (
                "mcp",
                MCP_TLS_FLAGS,
                self.mcp_tls_files(config),
                m.mcp_tls_cert.is_some() || m.mcp_tls_key.is_some(),
            ),
            (
                "metrics",
                METRICS_TLS_FLAGS,
                self.metrics_tls_files(config),
                l.metrics_tls_cert.is_some() || l.metrics_tls_key.is_some(),
            ),
        ];
        for (section, (first, second), (first_file, second_file), flag_given) in pairs {
            let first_label = label(first, section, "tls_cert");
            let second_label = label(second, section, "tls_key");
            if let Some(problem) = tls_pair_problem(
                (&first_label, &second_label),
                first_file.as_deref(),
                second_file.as_deref(),
            ) {
                return Some((Origin::of(flag_given), problem));
            }
        }
        let client_auth = [
            (
                "api",
                API_CLIENT_AUTH_LABELS,
                self.api_client_auth(config),
                self.api_tls_files(config),
                l.api_tls_client_ca.is_some() || l.api_tls_client_auth.is_some(),
            ),
            (
                "mcp",
                MCP_CLIENT_AUTH_LABELS,
                self.mcp_client_auth(config),
                self.mcp_tls_files(config),
                m.mcp_tls_client_ca.is_some() || m.mcp_tls_client_auth.is_some(),
            ),
        ];
        for (section, flags, setting, (first_file, second_file), flag_given) in client_auth {
            let (ca, mode) = (
                label(flags.ca, section, "tls_client_ca"),
                label(flags.mode, section, "tls_client_auth"),
            );
            let (first, second) = (
                label(flags.first, section, "tls_cert"),
                label(flags.second, section, "tls_key"),
            );
            let labels = ClientAuthLabels {
                ca: &ca,
                mode: &mode,
                first: &first,
                second: &second,
            };
            let serves_tls = first_file.is_some() && second_file.is_some();
            if let Err(problem) = client_auth_problem(labels, &setting, serves_tls) {
                return Some((Origin::of(flag_given), problem));
            }
        }
        if config.hep.tls_ca.is_some()
            && config.hep.tls_extra_ca.is_some()
            && self.hep_args.hep_tls_ca.is_none()
            && self.hep_args.hep_tls_extra_ca.is_none()
        {
            return Some((
                Origin::ConfigFile,
                crate::config::trust_keys_conflict("hep", "tls_ca", "tls_extra_ca"),
            ));
        }
        let (hep_cert, hep_key) = self.hep_tls_files(config);
        if self.hep_listen_transport() == HepTransport::Tls
            && (hep_cert.is_none() || hep_key.is_none())
        {
            return Some((
                Origin::CommandLine,
                "--hep-listen-transport tls needs --hep-tls-cert (or [hep] tls_cert) \
                 and --hep-tls-key (or [hep] tls_key); a TLS server with nothing to \
                 present cannot complete a handshake"
                    .to_string(),
            ));
        }
        None
    }

    /// REST per-peer request rate: `--api-rate-limit-per-peer`, else
    /// `[limits] api_rate_limit_per_peer`, else the default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// `0` passes through as `0`, which the limiter reads as "no cap" — the
    /// same convention `--mcp-rate-limit-per-peer` and `--hep-rate-limit`
    /// carry, so an operator who has learned it once has learned it for every
    /// listener.
    #[must_use]
    pub fn api_peer_rate_limit(&self, config: &crate::config::Config) -> u32 {
        self.listener_args
            .api_rate_limit_per_peer
            .or_else(|| {
                config
                    .limits
                    .api_rate_limit_per_peer
                    .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
            })
            .unwrap_or(Self::DEFAULT_API_RATE_LIMIT_PER_PEER)
    }

    /// Rate-limit peer-table capacity: `[limits] max_tracked_peers`, else the
    /// shipped default.
    ///
    /// Config-only, and deliberately: it is a property of how many agents feed
    /// one collector, which is a deployment fact that belongs in the file
    /// beside the rest of the deployment rather than on every command line.
    /// The floor is applied inside the limiter as well, so a value below
    /// [`crate::config::MIN_TRACKED_PEERS`] that survives config validation is
    /// clamped rather than obeyed.
    #[must_use]
    pub fn tracked_peer_capacity(&self, config: &crate::config::Config) -> usize {
        config
            .limits
            .max_tracked_peers
            .map_or(Self::DEFAULT_MAX_TRACKED_PEERS, |v| {
                usize::try_from(v).unwrap_or(usize::MAX)
            })
    }

    /// Color mode: `--color`, else `[display] color`, else the default.
    ///
    /// Both this and [`Self::kill_response_code`] exist because the flags used
    /// to carry a clap `default_value`, which made their config keys dead —
    /// the field was already populated, so there was nothing left to override.
    #[must_use]
    pub fn color_mode(&self, config: &crate::config::Config) -> String {
        self.output_args
            .color
            .clone()
            .or_else(|| config.display.color.clone())
            .unwrap_or_else(|| Self::DEFAULT_COLOR.to_string())
    }

    /// Scanner-kill response code: `--kill-response`, else
    /// `[security] kill_response`, else the default.
    ///
    /// A config value outside 100..=699 is refused by
    /// [`crate::config::Config::validate`] rather than clamped here — the flag
    /// is range-checked by clap, and the key must not be the lenient way in.
    #[must_use]
    pub fn kill_response_code(&self, config: &crate::config::Config) -> u16 {
        self.security_args
            .kill_response
            .or(config.security.kill_response)
            .unwrap_or(Self::DEFAULT_KILL_RESPONSE)
    }

    /// RTP stream cap: `--max-streams`, else `[limits] max_streams`, else the
    /// default. See [`Self::dialog_limit`] for the precedence rule.
    #[must_use]
    pub fn max_streams_limit(&self, config: &crate::config::Config) -> usize {
        self.rtp_args
            .max_streams
            .or(config.limits.max_streams)
            .unwrap_or(Self::DEFAULT_MAX_STREAMS) as usize
    }

    /// TCP reassembly cap: `--max-reassembly`, else `[limits] max_reassembly`,
    /// else the default. See [`Self::dialog_limit`].
    #[must_use]
    pub fn max_reassembly_limit(&self, config: &crate::config::Config) -> usize {
        self.limits_args
            .max_reassembly
            .or(config.limits.max_reassembly)
            .unwrap_or(Self::DEFAULT_MAX_REASSEMBLY) as usize
    }

    /// Reassembly retention: `--reassembly-ttl`, else
    /// `[limits] reassembly_ttl_secs`, else the shipped wait. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The default is read from
    /// [`crate::capture::reassembly::DEFAULT_TTL`] rather than restated here,
    /// so the wait an operator is told and the wait the sweep applies cannot
    /// drift apart.
    #[must_use]
    pub fn reassembly_ttl_secs(&self, config: &crate::config::Config) -> u64 {
        self.limits_args
            .reassembly_ttl_secs
            .or(config.limits.reassembly_ttl_secs)
            .unwrap_or_else(|| crate::capture::reassembly::DEFAULT_TTL.as_secs())
    }

    /// Capture-source table size: `--max-capture-sources`, else `[limits]
    /// max_capture_sources`, else the default. See [`Self::dialog_limit`].
    #[must_use]
    pub fn max_capture_sources(&self, config: &crate::config::Config) -> usize {
        self.limits_args
            .max_capture_sources
            .or(config.limits.max_capture_sources)
            .map_or(crate::capture::packet::DEFAULT_MAX_CAPTURE_SOURCES, |v| {
                usize::try_from(v).unwrap_or(usize::MAX)
            })
    }

    /// HEP global ingest ceiling: `--hep-rate-limit`, else
    /// `[limits] hep_rate_limit`, else the default. See [`Self::dialog_limit`].
    ///
    /// `0` disables the ceiling, and that is a real setting rather than
    /// "unset" — which is exactly why this is an `Option` and not a `u64`
    /// defaulted to 0.
    #[must_use]
    pub fn hep_rate_limit_resolved(&self, config: &crate::config::Config) -> u64 {
        self.hep_args
            .hep_rate_limit
            .or(config.limits.hep_rate_limit)
            .unwrap_or(Self::DEFAULT_HEP_RATE_LIMIT)
    }

    /// Registration-flood threshold: `--reg-flood-threshold`, else
    /// `[security] reg_flood_threshold`, else the default. See
    /// [`Self::dialog_limit`] for the precedence rule.
    #[must_use]
    pub fn reg_flood_threshold(&self, config: &crate::config::Config) -> u32 {
        self.security_args
            .reg_flood_threshold
            .or(config.security.reg_flood_threshold)
            .unwrap_or(Self::DEFAULT_REG_FLOOD_THRESHOLD)
    }

    /// Registration-flood policy: each flag, else its `[security]` key, else
    /// the built-in. See [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The threshold is read through [`Self::reg_flood_threshold`], so the one
    /// knob that predates the policy resolves in exactly one place.
    #[must_use]
    pub fn reg_flood_policy(
        &self,
        config: &crate::config::Config,
    ) -> crate::security::RegFloodPolicy {
        let built_in = crate::security::RegFloodPolicy::BUILT_IN;
        crate::security::RegFloodPolicy {
            threshold: self.reg_flood_threshold(config),
            window_secs: self
                .security_args
                .reg_flood_window_secs
                .or(config.security.reg_flood_window_secs)
                .unwrap_or(built_in.window_secs),
            transaction_timeout_ms: self
                .security_args
                .reg_flood_transaction_timeout_ms
                .or(config.security.reg_flood_transaction_timeout_ms)
                .unwrap_or(built_in.transaction_timeout_ms),
        }
    }

    /// Scanner-kill transmit ceiling: `--kill-rate-limit`, else
    /// `[security] kill_rate_limit`, else the default.
    ///
    /// Returns the number itself rather than an `Option`, because the worker
    /// reads `None` as "apply your own default" and a resolver that can return
    /// `None` is a resolver a caller can silently bypass. With a number
    /// the cap the operator set always reaches the worker.
    #[must_use]
    pub fn kill_rate_limit(&self, config: &crate::config::Config) -> u32 {
        self.security_args
            .kill_rate_limit
            .or(config.security.kill_rate_limit)
            .unwrap_or(Self::DEFAULT_KILL_RATE_LIMIT)
    }

    /// Declared business hours: `--business-hours`, else
    /// `[security] business_hours`, else none.
    ///
    /// `None` means the operator declared nothing, which is DIFFERENT from
    /// declaring a window: with no window there is no "outside", so the
    /// off-hours detection stays off rather than guessing office hours.
    ///
    /// # Errors
    ///
    /// `crate::Error::ConfigInvalid` when the spec is not two whole hours in
    /// `0..=23` separated by `-`.
    pub fn business_hours(
        &self,
        config: &crate::config::Config,
    ) -> Result<Option<(u8, u8)>, crate::Error> {
        match self
            .security_args
            .business_hours
            .as_deref()
            .or(config.security.business_hours.as_deref())
        {
            Some(spec) => crate::config::parse_business_hours(spec).map(Some),
            None => Ok(None),
        }
    }

    /// The node name this run reports: `--node-name`, else `[capture]
    /// node_name`, each trimmed and clipped by
    /// [`crate::provenance::clip_node_name`]. An empty value never reaches
    /// here: clap refuses `--node-name ""` and [`crate::config::Config`]
    /// refuses `node_name = ""`. A value of only whitespace passes to the
    /// next source. `None` leaves the hostname.
    #[must_use]
    pub fn node_name(&self, config: &crate::config::Config) -> Option<String> {
        [
            self.mcp_args.node_name.as_deref(),
            config.capture.node_name.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find_map(crate::provenance::clip_node_name)
    }

    /// The fraud destination watch list: `--fraud-destination`, else
    /// `[security] fraud_destination`, each normalized by
    /// [`parse_destination_list`]. A flag that lists nothing leaves the key's
    /// list in force.
    #[must_use]
    pub fn fraud_watch(&self, config: &crate::config::Config) -> Vec<String> {
        let watch = self.fraud_destinations();
        if watch.is_empty() {
            parse_destination_list(config.security.fraud_destination.as_deref().unwrap_or(""))
        } else {
            watch
        }
    }

    /// The manual name files this run loads, in load order: every `--names`
    /// file, then `[names] hosts_file`.
    #[must_use]
    pub fn names_files(&self, config: &crate::config::Config) -> Vec<String> {
        self.name_args
            .names
            .iter()
            .cloned()
            .chain(config.names.hosts_file.clone())
            .collect()
    }

    /// The From header pattern in force, with the setting it came from:
    /// `--from`, else `[filter] from`.
    #[must_use]
    pub fn filter_from<'a>(
        &'a self,
        config: &'a crate::config::Config,
    ) -> Option<(&'a str, &'static str)> {
        self.matching_args
            .from
            .as_deref()
            .map(|p| (p, "--from"))
            .or_else(|| config.filter.from.as_deref().map(|p| (p, "[filter] from")))
    }

    /// The To header pattern in force, with the setting it came from:
    /// `--to`, else `[filter] to`.
    #[must_use]
    pub fn filter_to<'a>(
        &'a self,
        config: &'a crate::config::Config,
    ) -> Option<(&'a str, &'static str)> {
        self.matching_args
            .to
            .as_deref()
            .map(|p| (p, "--to"))
            .or_else(|| config.filter.to.as_deref().map(|p| (p, "[filter] to")))
    }

    /// One warning for each deprecated flag this run was given.
    ///
    /// A deprecated flag is still accepted, so a command line that carries it
    /// keeps working; the warning is how the operator learns it does nothing
    /// and which release removes it.
    #[must_use]
    pub fn deprecated_flag_warnings(&self) -> Vec<String> {
        self.mcp_args
            .mcp_sampling_budget
            .map(|_| {
                "--mcp-sampling-budget is deprecated and has no effect: sipnab never sends \
                 an MCP sampling request, because SEP-2577 deprecates MCP sampling. No \
                 observation goes to the client's model. Drop the flag before 0.6.0, \
                 which removes it"
                    .to_string()
            })
            .into_iter()
            .collect()
    }

    /// One warning for each config-file key set for a HEP side this run does
    /// not start.
    ///
    /// The flags for these settings `require` their side and are refused
    /// without it. A config file serves runs with and without a listener, so
    /// the same setting there is not refused; it is named, so an operator who
    /// believes it is in force can see that it is not.
    ///
    /// # Arguments
    ///
    /// * `config` — the loaded config file.
    ///
    /// # Returns
    ///
    /// One sentence per key, naming the key and the flag that starts the
    /// side it applies to; empty when every key set here applies.
    #[must_use]
    pub fn inert_key_warnings(&self, config: &crate::config::Config) -> Vec<String> {
        const LISTENER: &str = "the HEP listener (--hep-listen/-L)";
        const SENDER: &str = "the HEP sender (--hep-send/-H)";
        let listener = self.hep_listen(config).is_some();
        let sender = self.hep_args.hep_send.is_some();
        let rows = [
            (
                "[hep] allow",
                !config.hep.allow.is_empty(),
                listener,
                LISTENER,
            ),
            (
                "[limits] hep_rate_limit",
                config.limits.hep_rate_limit.is_some(),
                listener,
                LISTENER,
            ),
            (
                "[security] hep_hmac_window_secs",
                config.security.hep_hmac_window_secs.is_some(),
                listener,
                LISTENER,
            ),
            (
                "[hep] tls_cert",
                config.hep.tls_cert.is_some(),
                listener,
                LISTENER,
            ),
            (
                "[hep] tls_key",
                config.hep.tls_key.is_some(),
                listener,
                LISTENER,
            ),
            ("[hep] tls_ca", config.hep.tls_ca.is_some(), sender, SENDER),
            (
                "[hep] tls_extra_ca",
                config.hep.tls_extra_ca.is_some(),
                sender,
                SENDER,
            ),
            (
                "[hep] send_queue_mib",
                config.hep.send_queue_mib.is_some(),
                sender,
                SENDER,
            ),
            (
                "[hep] send_timeout_secs",
                config.hep.send_timeout_secs.is_some(),
                sender,
                SENDER,
            ),
        ];
        let mut warnings: Vec<String> = rows
            .into_iter()
            .filter(|&(_, set, started, _)| set && !started)
            .map(|(key, _, _, side)| {
                format!(
                    "{key} is set in the config file and does nothing in this run: it \
                     applies to {side}, which this run does not start"
                )
            })
            .collect();
        // The one key that would START that side, and is not read here.
        if config.hep.listen.is_some() && !listener && self.has_input() {
            warnings.push(
                "[hep] listen is set in the config file and is not used in this run: a run \
                 that reads capture files (-I) starts no HEP listener"
                    .to_string(),
            );
        }
        warnings
    }

    /// The alert settings: `--alert`, else `[security] alert`;
    /// `--alert-exec`, else `[security] alert_exec`; and the syslog and JSON
    /// channels, which `--syslog` and `--alert-json` turn on beside whatever
    /// `sources` names.
    #[must_use]
    pub fn alert_settings(&self, config: &crate::config::Config) -> AlertSettings {
        use crate::security::alerting::names_channel;
        let a = &self.security_args;
        let (sources, from) = if a.alert.is_empty() {
            (
                config.security.alert.clone().unwrap_or_default(),
                "[security] alert",
            )
        } else {
            (a.alert.clone(), "--alert")
        };
        let named = |channel: &str| sources.iter().any(|s| names_channel(s, channel));
        AlertSettings {
            syslog: a.syslog || named("syslog"),
            json: a.alert_json || named("json"),
            exec: a
                .alert_exec
                .clone()
                .or_else(|| config.security.alert_exec.clone()),
            from,
            sources,
        }
    }

    /// The actions this run may take, from `--allow-action` and `[actions]`.
    ///
    /// # Errors
    ///
    /// A message naming an unknown target or surface in the config file (the
    /// flag's values were checked when parsed).
    pub fn action_policy(
        &self,
        config: &crate::config::Config,
    ) -> Result<crate::security::actions::ActionPolicy, String> {
        crate::security::actions::ActionPolicy::from_settings(
            &self.security_args.allow_action,
            &config.actions.entries(),
        )
    }

    /// The port of `--rtpengine-control`, on which a captured `ng` request is
    /// read for the engine it reached. `None` when the flag is not given or
    /// does not parse as an address and port.
    #[must_use]
    pub fn rtpengine_control_port(&self) -> Option<u16> {
        self.rtp_args
            .rtpengine_control
            .as_deref()?
            .parse::<std::net::SocketAddr>()
            .ok()
            .map(|a| a.port())
    }

    /// The engine rules this run chooses a call's relay engine by, from
    /// `--rtpengine-ng-engine`, `[relay] ng_engines`, `--rtpengine-engine`,
    /// `[relay] engines`, `--rtpengine-trust-sdp-address` and
    /// `--relay-previous-engine`.
    ///
    /// `None` when no rule is configured: every question goes to
    /// `--rtpengine-control`, as before engine selection existed.
    ///
    /// # Errors
    ///
    /// [`crate::Error::CliValidation`] when the refused setting came from the
    /// command line, [`crate::Error::ConfigInvalid`] when it came from
    /// `[relay] engines` or `[relay] ng_engines`: a row that does not parse,
    /// rows that overlap or name one engine twice, a map beside trusted SDP
    /// addresses, a rule without `--rtpengine-control`, or the previous-engine
    /// option without a rule.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn engine_selection(
        &self,
        config: &crate::config::Config,
    ) -> Result<Option<crate::relay::engines::EngineSelection>, crate::Error> {
        use crate::relay::engines::{
            EngineMap, EngineRow, EngineRule, EngineRules, EngineSelection, NgEngineMap,
            NgEngineRow,
        };
        let rtp = &self.rtp_args;
        let mut rows: Vec<EngineRow> = rtp.rtpengine_engine.clone();
        for row in &config.relay.engines {
            rows.push(
                row.parse::<EngineRow>()
                    .map_err(|e| engine_refusal(false, format!("[relay] engines: {e}")))?,
            );
        }
        let mut ng_rows: Vec<NgEngineRow> = rtp.rtpengine_ng_engine.clone();
        for row in &config.relay.ng_engines {
            ng_rows.push(
                row.parse::<NgEngineRow>()
                    .map_err(|e| engine_refusal(false, format!("[relay] ng_engines: {e}")))?,
            );
        }
        // A bare address takes the port of `--rtpengine-control`: captured
        // requests are read only on that port, so every engine listens on it.
        if let Some(port) = rtp
            .rtpengine_control
            .as_deref()
            .and_then(|c| c.parse::<std::net::SocketAddr>().ok())
            .map(|c| c.port())
        {
            ng_rows = ng_rows
                .into_iter()
                .map(|r| r.with_default_port(port))
                .collect();
        }
        let ng_from_flag = !rtp.rtpengine_ng_engine.is_empty();
        let ng = NgEngineMap::new(ng_rows).map_err(|e| {
            engine_refusal(
                ng_from_flag,
                format!("--rtpengine-ng-engine / [relay] ng_engines: {e}"),
            )
        })?;
        let rows_from_flag = !rtp.rtpengine_engine.is_empty();
        let previous = rtp.relay_previous_engine;
        let (sdp, from_flag) = match (rows.is_empty(), rtp.rtpengine_trust_sdp_address) {
            (true, None) => (None, ng_from_flag),
            (false, Some(_)) => {
                return Err(engine_refusal(
                    true,
                    "--rtpengine-trust-sdp-address and an engine map \
                     (--rtpengine-engine or [relay] engines) are two rules for one \
                     question; the map is an allowlist and trusting SDP is none. Give \
                     one of them"
                        .to_string(),
                ));
            }
            (true, Some(control_port)) => (Some(EngineRule::TrustSdp { control_port }), true),
            (false, None) => (
                Some(EngineRule::Map(EngineMap::new(rows).map_err(|e| {
                    engine_refusal(
                        rows_from_flag,
                        format!("--rtpengine-engine / [relay] engines: {e}"),
                    )
                })?)),
                rows_from_flag,
            ),
        };
        if sdp.is_none() && ng.is_empty() {
            if previous {
                return Err(engine_refusal(
                    true,
                    "--relay-previous-engine needs an engine rule to name a previous \
                     engine: add --rtpengine-engine rows, [relay] engines, \
                     --rtpengine-trust-sdp-address, or --rtpengine-ng-engine rows"
                        .to_string(),
                ));
            }
            return Ok(None);
        }
        if rtp.rtpengine_control.is_none() {
            let rule = match &sdp {
                Some(EngineRule::Map(_)) => "--rtpengine-engine (or [relay] engines)",
                Some(EngineRule::TrustSdp { .. }) => "--rtpengine-trust-sdp-address",
                None => "--rtpengine-ng-engine (or [relay] ng_engines)",
            };
            return Err(engine_refusal(
                from_flag,
                format!(
                    "{rule} needs --rtpengine-control as well: that engine is asked \
                     first, it alone answers the relay's statistic names, and it \
                     answers about a call whose engine no ng offer, SDP or engine \
                     list names. Name one engine's listen-ng address, for example \
                     --rtpengine-control 192.0.2.5:2223"
                ),
            ));
        }
        Ok(Some(EngineSelection {
            rules: EngineRules { sdp, ng },
            previous,
        }))
    }

    /// Where the actions journal lives: `--journal-dir`, else `[journal]
    /// dir`, else `/var/lib/sipnab/journal`.
    #[must_use]
    pub fn journal_dir(&self, config: &crate::config::Config) -> std::path::PathBuf {
        self.security_args
            .journal_dir
            .clone()
            .or_else(|| config.journal.dir.clone())
            .unwrap_or_else(|| std::path::PathBuf::from("/var/lib/sipnab/journal"))
    }

    /// The action limits: `[action_limits]` over the shipped values.
    ///
    /// # Errors
    ///
    /// A message naming the problem when a limit is `0` or the default ban
    /// lifetime is over the maximum.
    pub fn action_limits(
        &self,
        config: &crate::config::Config,
    ) -> Result<crate::security::actions::ActionLimits, String> {
        let shipped = crate::security::actions::ActionLimits::default();
        let c = &config.action_limits;
        // `[action_limits]` has no flags, so every refused value came from
        // the file; the message names the key that holds it.
        let rates = [
            ("per_minute", c.per_minute),
            ("per_caller_per_minute", c.per_caller_per_minute),
            ("address_cooldown_secs", c.address_cooldown_secs),
        ];
        let bans = [
            ("default_ban_secs", c.default_ban_secs),
            ("max_ban_secs", c.max_ban_secs),
        ];
        crate::security::actions::ActionLimits::new(
            c.per_minute.unwrap_or(shipped.per_minute()),
            c.per_caller_per_minute
                .unwrap_or(shipped.per_caller_per_minute()),
            c.address_cooldown_secs
                .map_or(shipped.address_cooldown(), std::time::Duration::from_secs),
        )
        .map_err(|e| action_limits_refusal(&rates, &e))?
        .with_ban_lifetimes(
            c.default_ban_secs.unwrap_or(shipped.default_ban_secs()),
            c.max_ban_secs.unwrap_or(shipped.max_ban_secs()),
        )
        .map_err(|e| action_limits_refusal(&bans, &e))
    }

    /// Where the G.729 table file is: `--g729-tables`, else `[g729] tables`,
    /// else `default` (see [`crate::rtp::g729_tables`]). Nothing is read here.
    #[must_use]
    pub fn g729_table_location(
        &self,
        config: &crate::config::Config,
        default: Option<std::path::PathBuf>,
    ) -> crate::rtp::g729_tables::TableLocation {
        crate::rtp::g729_tables::TableLocation {
            flag: self.rtp_args.g729_tables.clone(),
            key: config.g729.tables.clone(),
            default,
        }
    }

    /// Where `tfps_ctl` is: the flag, else `[tfps] ctl`, else `PATH` at call
    /// time; `[tfps] db` rides along. Nothing is probed here.
    #[must_use]
    pub fn tfps_locator(
        &self,
        config: &crate::config::Config,
    ) -> crate::security::tfps::TfpsLocator {
        crate::security::tfps::TfpsLocator::resolve(
            self.security_args.tfps_ctl.as_deref(),
            config.tfps.ctl.as_deref(),
            config.tfps.db.as_deref(),
        )
    }

    /// The `--fraud-destination` watch list: upper-cased, trimmed, empty entries
    /// dropped, duplicates removed, first-seen order kept. Empty when absent.
    pub fn fraud_destinations(&self) -> Vec<String> {
        parse_destination_list(
            self.security_args
                .fraud_destination
                .as_deref()
                .unwrap_or(""),
        )
    }

    /// Fraud trigger points: each flag, else its `[security]` key, else the
    /// built-in. See [`Self::dialog_limit`] for the precedence rule.
    #[must_use]
    pub fn fraud_thresholds(
        &self,
        config: &crate::config::Config,
    ) -> crate::security::fraud_detect::FraudThresholds {
        let built_in = crate::security::fraud_detect::FraudThresholds::BUILT_IN;
        let sec = &config.security;
        crate::security::fraud_detect::FraudThresholds {
            short_call_secs: self
                .security_args
                .fraud_short_call_secs
                .or(sec.fraud_short_call_secs)
                .unwrap_or(built_in.short_call_secs),
            wangiri_calls: self
                .security_args
                .fraud_wangiri_calls
                .or(sec.fraud_wangiri_calls)
                .unwrap_or(built_in.wangiri_calls),
            sequential_calls: self
                .security_args
                .fraud_sequential_calls
                .or(sec.fraud_sequential_calls)
                .map_or(built_in.sequential_calls, |v| v as usize),
            volume_multiplier: self
                .security_args
                .fraud_volume_multiplier
                .or(sec.fraud_volume_multiplier)
                .unwrap_or(built_in.volume_multiplier),
            volume_min_calls: self
                .security_args
                .fraud_volume_min_calls
                .or(sec.fraud_volume_min_calls)
                .unwrap_or(built_in.volume_min_calls),
            volume_window_secs: self
                .security_args
                .fraud_volume_window_secs
                .or(sec.fraud_volume_window_secs)
                .unwrap_or(built_in.volume_window_secs),
            wangiri_window_secs: self
                .security_args
                .fraud_wangiri_window_secs
                .or(sec.fraud_wangiri_window_secs)
                .unwrap_or(built_in.wangiri_window_secs),
        }
    }

    /// How long detector state survives a sweep, derived from the widest
    /// window this run's detectors reason over.
    ///
    /// Not a setting of its own, because it is not an independent choice: the
    /// sweep is what ages a detector's memory out, so a sweep shorter than a
    /// detector's window truncates that window to the sweep and the operator's
    /// declared width silently stops applying. Twice the widest window, so
    /// every detector sees a full window of history at every point in the
    /// sweep cycle rather than only just after one.
    ///
    /// Floored at the shipped 120 seconds, so narrowing a window can only ever
    /// leave detector memory where every deployment already has it. The
    /// derivation reaches 120 on its own today — the sequential-scanning
    /// window is a fixed 60 and counts toward the widest — and the floor is
    /// what keeps that guarantee true whichever windows the set holds later.
    ///
    /// The registration-flood window and transaction timeout count toward the
    /// widest as well: the sweep drops a source together with the REGISTERs it
    /// has pending, so a sweep shorter than the declared Timer F discards the
    /// transactions a late challenge would settle.
    #[must_use]
    pub fn security_sweep_max_age(&self, config: &crate::config::Config) -> std::time::Duration {
        let reg_flood = self.reg_flood_policy(config);
        let widest = self
            .fraud_thresholds(config)
            .widest_window_secs()
            .max(self.scanner_thresholds(config).window_secs)
            .max(reg_flood.window_secs)
            .max(reg_flood.transaction_timeout_ms.div_ceil(1000));
        std::time::Duration::from_secs(widest.saturating_mul(2).max(Self::SHIPPED_SWEEP_MAX_AGE))
    }

    /// Scanner trigger points: each flag, else its `[security]` key, else the
    /// built-in. See [`Self::dialog_limit`] for the precedence rule.
    ///
    /// [`crate::security::scanner_detect::ScannerThresholds::window_secs`] is
    /// resolved here alongside the counts because it is the only one of them
    /// that can reach a sweep paced more slowly than the window: the counts are
    /// all per-window, so under a five-second window a probe every ten seconds
    /// leaves every counter at one whatever they are set to.
    #[must_use]
    pub fn scanner_thresholds(
        &self,
        config: &crate::config::Config,
    ) -> crate::security::scanner_detect::ScannerThresholds {
        let built_in = crate::security::scanner_detect::ScannerThresholds::BUILT_IN;
        let sec = &config.security;
        crate::security::scanner_detect::ScannerThresholds {
            behavioral_probes: self
                .security_args
                .scanner_behavioral_probes
                .or(sec.scanner_behavioral_probes)
                .unwrap_or(built_in.behavioral_probes),
            enumeration_targets: self
                .security_args
                .scanner_enumeration_targets
                .or(sec.scanner_enumeration_targets)
                .map_or(built_in.enumeration_targets, |v| v as usize),
            rejected_probes: self
                .security_args
                .scanner_rejected_probes
                .or(sec.scanner_rejected_probes)
                .unwrap_or(built_in.rejected_probes),
            unanswered_probes: self
                .security_args
                .scanner_unanswered_probes
                .or(sec.scanner_unanswered_probes)
                .unwrap_or(built_in.unanswered_probes),
            window_secs: self
                .security_args
                .scanner_window_secs
                .or(sec.scanner_window_secs)
                .unwrap_or(built_in.window_secs),
            established_factor: self
                .security_args
                .scanner_established_factor
                .or(sec.scanner_established_factor)
                .unwrap_or(built_in.established_factor),
            answer_grace_ms: self
                .security_args
                .scanner_answer_grace_ms
                .or(sec.scanner_answer_grace_ms)
                .unwrap_or(built_in.answer_grace_ms),
        }
    }

    /// Findings-history depth: `--findings-history`, else
    /// `[security] findings_history`, else the default.
    #[must_use]
    pub fn findings_history(&self, config: &crate::config::Config) -> usize {
        self.security_args
            .findings_history
            .or(config.security.findings_history)
            .unwrap_or(Self::DEFAULT_FINDINGS_HISTORY) as usize
    }

    /// B2BUA timing-heuristic window: `--leg-correlation-window`, else
    /// `[sip] leg_correlation_window_ms`, else the shipped width.
    ///
    /// The default is read from the store's own constant rather than restated
    /// here, so the number an operator is told and the number the heuristic
    /// applies cannot drift apart.
    #[must_use]
    pub fn leg_correlation_window_ms(&self, config: &crate::config::Config) -> u64 {
        self.security_args
            .leg_correlation_window_ms
            .or(config.sip.leg_correlation_window_ms)
            .unwrap_or(crate::sip::dialog_store::DEFAULT_LEG_CORRELATION_WINDOW_MS)
    }

    /// Active-dialog idle window: `--active-idle-window`, else
    /// `[sip] active_idle_window_secs`, else the shipped hour. See
    /// [`Self::dialog_limit`] for the precedence rule.
    ///
    /// The default is read from
    /// [`crate::sip::dialog_store::DEFAULT_ACTIVE_IDLE_WINDOW`] rather than
    /// restated here, so the window an operator is told and the window the two
    /// gauges apply cannot drift apart.
    #[must_use]
    pub fn active_idle_window_secs(&self, config: &crate::config::Config) -> u64 {
        self.security_args
            .active_idle_window_secs
            .or(config.sip.active_idle_window_secs)
            .unwrap_or_else(|| {
                crate::sip::dialog_store::DEFAULT_ACTIVE_IDLE_WINDOW
                    .num_seconds()
                    .max(0) as u64
            })
    }

    /// Hook-command queue depth: `--exec-queue-depth`, else
    /// `[limits] exec_queue_depth`, else the shipped ceiling.
    ///
    /// The default is read from the enforcement site's own constant rather
    /// than restated here, so the number an operator is told and the number
    /// the engine applies cannot drift apart.
    #[must_use]
    pub fn exec_queue_depth(&self, config: &crate::config::Config) -> usize {
        self.exec_args
            .exec_queue_depth
            .or(config.limits.exec_queue_depth)
            .map_or(crate::output::event_exec::DEFAULT_QUEUE_DEPTH, |v| {
                v as usize
            })
    }

    /// The variables passed to the hook commands by name: `[security]
    /// exec_pass_env` with `--exec-pass-env` added.
    #[must_use]
    pub fn exec_pass_env(&self, config: &crate::config::Config) -> Vec<String> {
        let mut names = config.security.exec_pass_env.clone().unwrap_or_default();
        names.extend(self.exec_args.exec_pass_env.iter().cloned());
        names
    }

    /// Lint per-rule cap: `--lint-max-per-rule`, else
    /// `[limits] lint_max_per_rule`, else the default.
    #[must_use]
    pub fn lint_max_per_rule(&self, config: &crate::config::Config) -> usize {
        self.output_args
            .lint_max_per_rule
            .or(config.limits.lint_max_per_rule)
            .unwrap_or(Self::DEFAULT_LINT_MAX_PER_RULE) as usize
    }

    /// Signaling diagnosis thresholds: each flag, else its `[diagnosis]` key,
    /// else the standards figure.
    #[must_use]
    pub fn signaling_thresholds(
        &self,
        config: &crate::config::Config,
    ) -> crate::sip::diagnosis::SignalingThresholds {
        let built_in = crate::sip::diagnosis::SignalingThresholds::BUILT_IN;
        let d = &config.diagnosis;
        crate::sip::diagnosis::SignalingThresholds {
            post_dial_delay_sec: self
                .mcp_args
                .pdd_threshold_secs
                .or(d.post_dial_delay_secs)
                .unwrap_or(built_in.post_dial_delay_sec),
            ack_timeout_sec: self
                .mcp_args
                .ack_timeout_secs
                .or(d.ack_timeout_secs)
                .unwrap_or(built_in.ack_timeout_sec),
            no_final_response_sec: self
                .mcp_args
                .no_final_response_secs
                .or(d.no_final_response_secs)
                .unwrap_or(built_in.no_final_response_sec),
        }
    }

    /// The numbers the diagnostic filter aliases compare against.
    ///
    /// Composed from the three resolved threshold sets rather than resolved
    /// again here, so `--problems` cannot disagree with the diagnosis it
    /// reports, the color an operator sees, or the fraud detector's idea of a
    /// short call. Each part has already applied its own
    /// flag-over-key-over-default precedence; a fourth chain here is exactly
    /// the drift this replaces.
    #[must_use]
    pub fn alias_thresholds(
        &self,
        config: &crate::config::Config,
    ) -> crate::sip::dsl::AliasThresholds {
        crate::sip::dsl::AliasThresholds::from_parts(
            &self.signaling_thresholds(config),
            &self.quality_bands(config),
            &self.fraud_thresholds(config),
        )
    }

    /// Media asymmetry thresholds: each flag, else its `[diagnosis]` key, else
    /// the built-in.
    #[must_use]
    pub fn asymmetry_thresholds(
        &self,
        config: &crate::config::Config,
    ) -> crate::rtp::diagnosis::AsymmetryThresholds {
        let built_in = crate::rtp::diagnosis::AsymmetryThresholds::BUILT_IN;
        let d = &config.diagnosis;
        crate::rtp::diagnosis::AsymmetryThresholds {
            duration_pct_delta: self
                .mcp_args
                .duration_asymmetry_pct
                .or(d.duration_asymmetry_pct)
                .unwrap_or(built_in.duration_pct_delta),
            duration_min_delta_sec: self
                .mcp_args
                .duration_asymmetry_secs
                .or(d.duration_asymmetry_secs)
                .unwrap_or(built_in.duration_min_delta_sec),
            late_media_threshold_ms: self
                .mcp_args
                .late_media_ms
                .or(d.late_media_ms)
                .unwrap_or(built_in.late_media_threshold_ms),
            cn_suppression_ratio: self
                .mcp_args
                .cn_suppression_ratio
                .or(d.cn_suppression_ratio)
                .unwrap_or(built_in.cn_suppression_ratio),
        }
    }

    /// The exit code and message for a refused resolved band set, naming
    /// each boundary by the source that set it: the flag when the operator
    /// typed one (exit 2, an argument error), else its `[quality]` key
    /// (exit 1, a config error). `msg` is
    /// [`crate::rtp::bands::QualityBands::validate`]'s, which names keys.
    #[must_use]
    pub fn quality_band_refusal(&self, msg: &str) -> (i32, String) {
        let a = &self.mcp_args;
        let sources = [
            (
                "jitter_warn_ms",
                "--jitter-warn-ms",
                a.jitter_warn_ms.is_some(),
            ),
            (
                "jitter_bad_ms",
                "--jitter-bad-ms",
                a.jitter_bad_ms.is_some(),
            ),
            (
                "loss_warn_pct",
                "--loss-warn-pct",
                a.loss_warn_pct.is_some(),
            ),
            ("loss_bad_pct", "--loss-bad-pct", a.loss_bad_pct.is_some()),
            ("mos_warn", "--mos-warn", a.mos_warn.is_some()),
            ("mos_bad", "--mos-bad", a.mos_bad.is_some()),
            ("rtt_warn_ms", "--rtt-warn-ms", a.rtt_warn_ms.is_some()),
            ("rtt_bad_ms", "--rtt-bad-ms", a.rtt_bad_ms.is_some()),
        ];
        let mut out = msg.to_string();
        let mut from_flag = false;
        for (key, flag, set) in sources {
            if !out.contains(key) {
                continue;
            }
            if set {
                out = out.replace(key, flag);
                from_flag = true;
            } else {
                out = out.replace(key, &format!("[quality] {key}"));
            }
        }
        (crate::settings::Origin::of(from_flag).exit_code(), out)
    }

    /// Quality color bands: each flag, else its `[quality]` key, else the
    /// shipped boundary. See [`Self::dialog_limit`] for the precedence rule.
    ///
    /// Resolved ONCE, at startup, and handed to the views. That is the whole
    /// point of the type: `QualityBands` exists because four panes each banded
    /// jitter and loss with their own numbers and disagreed about the same
    /// stream. A config every view read for itself would rebuild that defect
    /// with extra steps, so no view constructs a band set — each is given the
    /// one this returns.
    ///
    /// The result is checked by [`crate::rtp::bands::QualityBands::validate`]
    /// in `crate::app::bootstrap::load_config`, not here. An unreachable
    /// middle is a property of the PAIR, and either half of a pair may come
    /// from the file while the other comes from the command line.
    #[must_use]
    pub fn quality_bands(&self, config: &crate::config::Config) -> crate::rtp::bands::QualityBands {
        let built_in = crate::rtp::bands::QualityBands::default();
        let q = &config.quality;
        crate::rtp::bands::QualityBands {
            jitter_warn_ms: self
                .mcp_args
                .jitter_warn_ms
                .or(q.jitter_warn_ms)
                .unwrap_or(built_in.jitter_warn_ms),
            jitter_bad_ms: self
                .mcp_args
                .jitter_bad_ms
                .or(q.jitter_bad_ms)
                .unwrap_or(built_in.jitter_bad_ms),
            loss_warn_pct: self
                .mcp_args
                .loss_warn_pct
                .or(q.loss_warn_pct)
                .unwrap_or(built_in.loss_warn_pct),
            loss_bad_pct: self
                .mcp_args
                .loss_bad_pct
                .or(q.loss_bad_pct)
                .unwrap_or(built_in.loss_bad_pct),
            mos_warn: self
                .mcp_args
                .mos_warn
                .or(q.mos_warn)
                .unwrap_or(built_in.mos_warn),
            mos_bad: self
                .mcp_args
                .mos_bad
                .or(q.mos_bad)
                .unwrap_or(built_in.mos_bad),
            rtt_warn_ms: self
                .mcp_args
                .rtt_warn_ms
                .or(q.rtt_warn_ms)
                .unwrap_or(built_in.rtt_warn_ms),
            rtt_bad_ms: self
                .mcp_args
                .rtt_bad_ms
                .or(q.rtt_bad_ms)
                .unwrap_or(built_in.rtt_bad_ms),
        }
    }

    /// Whether any `-I` was given.
    #[must_use]
    pub fn has_input(&self) -> bool {
        !self.capture_args.input.is_empty()
    }

    /// The first `-I` argument, for labeling and for the single-file paths
    /// that predate multi-file input.
    ///
    /// This is the *spec* as typed, which may be a directory or a glob rather
    /// than a file. Callers that need actual files must resolve them through
    /// [`crate::capture::input_set::resolve`]; the features still using this
    /// (Wireshark hand-off, embedded-secret loading, `--strip-secrets`) act on
    /// one concrete file by nature.
    #[must_use]
    pub fn primary_input(&self) -> Option<&str> {
        self.capture_args.input.first().map(String::as_str)
    }

    /// How `-I` arguments should be expanded.
    ///
    /// `native`-only: resolution opens each candidate through libpcap to
    /// order the set and to tell a capture from a README, so it cannot
    /// exist in a build with no capture backend.
    #[cfg(feature = "native")]
    #[must_use]
    pub fn input_resolve_options(&self) -> crate::capture::input_set::ResolveOptions {
        crate::capture::input_set::ResolveOptions {
            recursive: self.capture_args.recursive,
            name_glob: self.capture_args.input_name.clone(),
            refuse_unwrap: false,
        }
    }

    /// Parse CLI arguments from the real process arguments.
    ///
    /// # Side effects
    /// Reads the process argument list and the environment variables an
    /// `env` attribute names (e.g. `SIPNAB_API_KEY`); on a parse error,
    /// `--help`, or `--version`, clap prints to stdout/stderr and exits
    /// the process without returning.
    pub fn parse_args() -> Self {
        // Not `Cli::parse`: clap prints `--help` and `--version` through
        // std's stdout, which reports a write to an unwritable standard
        // output as a success, and exits 0.
        let mut cli = match Cli::checked(Cli::try_parse()) {
            Ok(cli) => cli,
            Err(e) => std::process::exit(crate::output::stdout::clap_exit_code(&e)),
        };
        cli.normalize();
        cli
    }

    /// clap's parse `parsed`, refused as a usage error when the capture
    /// filter holds an option or starts with a subcommand
    /// ([`argv_order::misplaced_filter_word`]), and without clap's tip to
    /// pass an unknown option after `--`, which would put it in the filter
    /// ([`argv_order::without_trailing_value_tip`]), and without the value it
    /// is about ([`given::without_value`]). The one check every
    /// parse of the capture command line passes, before any capture opens.
    ///
    /// # Errors
    /// clap's error, or the refusal as a `clap::Error` that exits 2.
    fn checked(parsed: Result<Self, clap::Error>) -> Result<Self, clap::Error> {
        use clap::CommandFactory as _;
        let cli =
            parsed.map_err(|e| given::without_value(argv_order::without_trailing_value_tip(e)))?;
        match argv_order::misplaced_filter_word(&cli.bpf_filter) {
            None => Ok(cli),
            Some(msg) => Err(Cli::command().error(clap::error::ErrorKind::ArgumentConflict, msg)),
        }
    }

    /// Apply the "implies" relationships between flags, once, at the parse
    /// boundary, so every consumer downstream reads one already-settled truth.
    ///
    /// `--call-report` implies `-N`. That was always the stated contract —
    /// [`Cli::validate`] waives the `-N` requirement for it on exactly those
    /// grounds — but nothing applied it, and four separate places derived
    /// interactivity for themselves from the raw `no_tui` flag:
    /// [`crate::app::bootstrap::plan`] chose the run mode, `app::batch` gated
    /// `--hexdump`, per-message output and `--report` on it, and
    /// [`crate::app::bootstrap::init_logging`] silenced logs for a TUI that was
    /// not going to start. So `sipnab -I capture.pcap --call-report <id>
    /// --markdown > report.md` launched the TUI and wrote 122 bytes of
    /// alt-screen and mouse-tracking escape codes, exit 0 — `call_report` is
    /// read only in `app::batch`, so the TUI did not override the flag, it
    /// discarded it. Six published invocations used that spelling.
    ///
    /// Normalizing here rather than at each reader is deliberate: the next
    /// output gate added to `app::batch` will be written `&& cli.mode_args.no_tui` like
    /// the three before it, and that is only correct if `no_tui` already means
    /// "non-interactive" rather than "the user typed `-N`".
    ///
    /// `validate` still carries its own `call_report.is_none()` guard, because
    /// a `Cli` built directly in a test never passes through here.
    ///
    /// `--export-vcon` is normalized alongside it and for the same reason. It
    /// is a one-shot document written to stdout, so a run that raised the TUI
    /// instead would emit alt-screen escape codes over the container and exit
    /// 0 — the identical failure, reached by a flag added years later.
    ///
    /// It takes one more implication that `--call-report` does not need. A
    /// call report is prose, and a per-message stream printed above it is
    /// untidy; a vCon is a single JSON document, and anything else on the same
    /// descriptor makes it unparseable. `sipnab -N -I x.pcap --export-vcon
    /// <id> > call.vcon` is the obvious invocation and it would have produced
    /// a file no vCon consumer could read, exit 0. So the container OWNS
    /// stdout when it is going there — and only then, because with
    /// `--vcon-out` the container is elsewhere and suppressing `--json` beside
    /// it would discard output the operator asked for.
    fn normalize(&mut self) {
        // `--mcp` is here for the same reason the three below are: its help
        // says "Implies --no-tui", and it used to refuse the operator for not
        // typing what it had promised to set. An agent host reading that help
        // wrote an invocation that failed on first run.
        //
        // Only the stdio transport, though. Its JSON-RPC wire is stdout, which
        // the TUI draws on; over HTTP the wire is a socket, and the operator
        // can watch the capture in the TUI while an agent queries it.
        //
        // A build without the `tui` feature has no TUI to start, so every run
        // of it is the run `-N` asks for. Settled here with the implications
        // because the readers of `no_tui` are the same: the run mode, the
        // per-message output of `app::batch`, the log level and the
        // output-flag check. Left unset, such a build read a capture, printed
        // nothing and exited 0 (NO-TUI-BUILD-SILENT).
        let implied = self.implying_no_tui().iter().any(|flag| flag.active);
        // Recorded before `no_tui` is set, while "the user asked" and "the
        // build has no TUI" can still be told apart. Once set it stays set,
        // so a second `normalize` of the same flags changes nothing.
        self.mode_args.no_tui_by_build |=
            cfg!(not(feature = "tui")) && !self.mode_args.no_tui && !implied;
        if cfg!(not(feature = "tui")) || implied {
            self.mode_args.no_tui = true;
        }
        if self.output_args.export_vcon.is_some() && self.output_args.vcon_out.is_none() {
            self.output_args.no_cli_print = true;
        }
        // `--vcon-digest` writes `sha256sum` lines to stdout, which its help
        // promises can be redirected straight into a file `sha256sum -c`
        // reads, so no message line may share the stream.
        if self.output_args.vcon_digest {
            self.output_args.no_cli_print = true;
        }
        // The post-capture JSON outputs are documented as pipeable to `jq`,
        // and the default per-message text line printed ahead of them made
        // the stream unparseable unless `--no-cli-print` was also typed
        // (#823). Only that default line goes: a per-message format the
        // operator chose stays on, since `--json` beside them is still
        // NDJSON and the others were asked for by name.
        //
        // A run that asks about one named call is the same case: the answer
        // came after every message of the capture, and a Call-ID typed wrong
        // drew the messages of every call before its one line of error.
        if (self.output_args.writes_post_capture_json() || self.asks_about_a_named_call())
            && !self.output_args.chose_per_message_format()
        {
            self.output_args.no_cli_print = true;
        }
    }

    /// Whether the run reports on calls named by their Call-ID.
    fn asks_about_a_named_call(&self) -> bool {
        self.output_args.call_report.is_some()
            || self.call_query_args.call_tree.is_some()
            || self.call_query_args.correlate.is_some()
            || self.call_query_args.compare_dialogs.is_some()
            || self.call_query_args.export_mermaid.is_some()
    }

    /// Why an MCP opt-in cannot be used with the TUI up, if one is set.
    ///
    /// MCP over HTTP serves beside the TUI, reading the stores the TUI shows.
    /// Five opt-ins act on the process or on another system rather than read
    /// the capture, and each is wrong with an operator at the terminal:
    ///
    /// - `--mcp-allow-shutdown`: `shutdown_server` stops the capture and the
    ///   servers, and the TUI, which does not watch that flag, stays on screen
    ///   showing a run that has stopped.
    /// - `--mcp-allow-open-capture`: `open_capture` clears the stores the TUI
    ///   is showing and loads another file into them.
    /// - `--mcp-allow-tls-capture`: `start_tls_capture` adds a second writer
    ///   to those stores.
    /// - `--mcp-allow-save-findings`: `save_findings` writes the annotation to
    ///   the log, and a TUI run logs only errors, so the annotation would be
    ///   accepted and lost.
    /// - `--mcp-allow-relay-query`: `query_relay` transmits to the relay on
    ///   the run's one transmit permit, and in a TUI run the relay-statistics
    ///   view holds it; the tool would answer that it needs a live source on
    ///   a run that has one.
    ///
    /// Each is accepted with `-N`, as before.
    fn mcp_beside_tui_refusal(&self) -> Option<String> {
        if !self.mcp_args.mcp || self.mode_args.no_tui {
            return None;
        }
        let refused: Vec<&str> = [
            (self.mcp_args.mcp_allow_shutdown, "--mcp-allow-shutdown"),
            (
                self.mcp_args.mcp_allow_open_capture,
                "--mcp-allow-open-capture",
            ),
            (
                self.mcp_args.mcp_allow_tls_capture,
                "--mcp-allow-tls-capture",
            ),
            (
                self.mcp_args.mcp_allow_save_findings,
                "--mcp-allow-save-findings",
            ),
            (
                self.mcp_args.mcp_allow_relay_query,
                "--mcp-allow-relay-query",
            ),
        ]
        .iter()
        .filter(|(set, _)| *set)
        .map(|(_, flag)| *flag)
        .collect();
        (!refused.is_empty()).then(|| {
            format!(
                "{}: these opt-ins act on the sipnab process or the relay, and \
                 with the TUI up the operator at the terminal owns both. Add -N \
                 to serve MCP headless with them, or remove them to query this \
                 capture beside the TUI",
                refused.join(", ")
            )
        })
    }

    /// Why `--since`/`--until` cannot be used as given, if they cannot.
    ///
    /// Two refusals. An `--until` at or before `--since` is an empty window by
    /// construction, and a run that answered it would report "nothing matched"
    /// for a typo. And the window narrows the batch outputs (`--report`,
    /// `--json-dialogs`, the per-message stream, the queries), none of which
    /// the TUI shows, so a run that would raise the TUI refuses it rather than
    /// ignore it; the TUI's own time range is the call-list filter dialog.
    fn time_window_refusal(&self) -> Option<String> {
        let m = &self.matching_args;
        if let (Some(since), Some(until)) = (m.since, m.until)
            && until <= since
        {
            return Some(format!(
                "--until {} is not after --since {}: the window [--since, --until) \
                 would hold no instant",
                until.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                since.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            ));
        }
        if (m.since.is_some() || m.until.is_some()) && !self.mode_args.no_tui {
            return Some(
                "--since/--until narrow the batch outputs and require -N/--no-tui \
                 mode. In the TUI, set the time range in the call list's filter \
                 dialog"
                    .to_string(),
            );
        }
        None
    }

    /// The flags of this command line that match single messages, which
    /// choose what the run prints and never which calls a report holds.
    #[must_use]
    pub fn message_match_flags(&self) -> Vec<&'static str> {
        let m = &self.matching_args;
        [
            (m.match_expr.is_some(), "--match"),
            (m.from.is_some(), "--from"),
            (m.to.is_some(), "--to"),
            (m.contact.is_some(), "--contact"),
            (m.ua.is_some(), "--ua"),
        ]
        .into_iter()
        .filter_map(|(given, flag)| given.then_some(flag))
        .collect()
    }

    /// Why `--save-calls` cannot be used as given, if it cannot.
    fn save_calls_refusal(&self) -> Option<String> {
        let out = self.capture_args.save_calls.as_ref()?;
        if !self.has_input() {
            return Some(
                "--save-calls copies the packets of finished calls out of a capture file and \
                 needs -I <FILE>. Record the live traffic with -O first"
                    .to_string(),
            );
        }
        let matches = self.message_match_flags();
        if !matches.is_empty() {
            return Some(format!(
                "--save-calls writes whole calls, and {} only chooses the messages a run \
                 prints. Choose the calls with --filter",
                matches.join(", ")
            ));
        }
        if self
            .capture_args
            .output
            .as_deref()
            .map(std::path::Path::new)
            == Some(out.as_path())
        {
            return Some("--save-calls and -O/--output name the same file".to_string());
        }
        None
    }

    /// Every one-shot query flag's declaration, from the four query groups.
    ///
    /// The single list `normalize` and `validate` read: a flag declared in its
    /// group's `one_shots` is made headless, required to run with `-N`, or
    /// refused beside `--mcp` on stdio from that declaration alone.
    #[must_use]
    pub fn one_shots(&self) -> Vec<OneShot> {
        let mut shots = self.aggregate_args.one_shots();
        shots.extend(self.call_query_args.one_shots());
        shots.extend(self.file_job_args.one_shots());
        shots.extend(self.gate_args.one_shots());
        #[cfg(test)]
        shots.extend(self.test_one_shots.iter().copied());
        shots
    }

    /// Every flag that implies `-N`, with whether this command line set it.
    ///
    /// The flags [`Self::normalize`] handles by name, then every one-shot that
    /// declares `implies_no_tui`. [`one_shot::listing`] writes the names to
    /// `.config/implies-no-tui.txt` for `scripts/check-cookbook.py`.
    #[must_use]
    pub fn implying_no_tui(&self) -> Vec<one_shot::ImpliesNoTui> {
        let named = |name, active| one_shot::ImpliesNoTui {
            name,
            active,
            unless: None,
        };
        let mut flags = vec![
            named("--call-report", self.output_args.call_report.is_some()),
            named("--export-vcon", self.output_args.export_vcon.is_some()),
            named(
                "--export-vcon-when",
                self.output_args.export_vcon_when.is_some(),
            ),
            named("--save-calls", self.capture_args.save_calls.is_some()),
            one_shot::ImpliesNoTui {
                name: "--mcp",
                active: self.mcp_owns_stdout(),
                unless: Some(("--mcp-transport", "http")),
            },
        ];
        flags.extend(
            self.one_shots()
                .into_iter()
                .filter(|shot| shot.implies_no_tui)
                .map(|shot| named(shot.name, shot.active)),
        );
        flags
    }

    /// The line a run prints on stderr when it is non-interactive only
    /// because the build has no TUI, or `None` when it prints nothing.
    ///
    /// Such a build prints each message as `-N` does, where a build with the
    /// TUI would have opened it. Output nobody asked for, with no reason
    /// given, reads as a fault, so the run says why once. It says nothing
    /// when the user asked for the non-interactive run (`-N`, or a flag that
    /// implies it), when the user asked for an output (an output flag or a
    /// one-shot query), or when stderr is not a terminal: a script that
    /// redirects stderr reads no line it did not expect.
    ///
    /// `stderr_is_terminal` is an argument so both sides can be tested.
    #[must_use]
    pub fn no_tui_build_notice(&self, stderr_is_terminal: bool) -> Option<&'static str> {
        let asked_for_output = !self.stdout_answer_flags().is_empty()
            || !one_shot::needing_no_tui(&self.one_shots()).is_empty();
        (self.mode_args.no_tui_by_build && stderr_is_terminal && !asked_for_output)
            .then_some(NO_TUI_BUILD_NOTICE)
    }

    /// The flags on this command line that write their answer to standard
    /// output.
    ///
    /// One list for both rules that depend on it: each needs `-N` (under the
    /// TUI the answer would be written over the terminal, or never printed),
    /// and each is refused beside `--mcp` on stdio (it would write into the
    /// JSON-RPC wire). `--call-report` and `--export-vcon` also write to
    /// stdout but run headless on their own, so the `--mcp` check adds them,
    /// with `--evidence-out -` and a headless `--relay-stats-interval`, which
    /// write to stdout only in those forms.
    pub(crate) fn stdout_answer_flags(&self) -> Vec<&'static str> {
        [
            (self.output_args.json, "--json"),
            (self.output_args.json_dialogs, "--json-dialogs"),
            (self.output_args.json_pretty, "--json-pretty"),
            (self.output_args.report, "--report"),
            (self.output_args.stun, "--stun"),
            (self.output_args.json_stun, "--json-stun"),
            (self.output_args.analyze, "--analyze"),
            (self.output_args.json_analyze, "--json-analyze"),
            (self.output_args.yang_analyze, "--yang-analyze"),
            (self.output_args.hexdump, "--hexdump"),
            (self.output_args.fail2ban, "--fail2ban"),
            (self.output_args.group_by.is_some(), "--group-by"),
            (self.output_args.wireshark, "--wireshark"),
            (self.output_args.tshark_filter.is_some(), "--tshark-filter"),
            // The RFC conformance findings, printed once the capture ends.
            (self.output_args.lint, "--lint"),
            // `sha256sum` lines for the containers `--export-vcon-dir` wrote.
            (self.output_args.vcon_digest, "--vcon-digest"),
            // A block of root-shell commands, printed once the capture ends.
            (
                self.security_args.recommend_block.is_some(),
                "--recommend-block",
            ),
        ]
        .iter()
        .filter(|(active, _)| *active)
        .map(|(_, name)| *name)
        .collect()
    }

    /// Whether this run serves MCP on stdout: `--mcp` with any transport but
    /// `http`. Such a run cannot draw the TUI, because stdout is the JSON-RPC
    /// wire.
    ///
    /// The one rule for both readers: `normalize` sets `-N` from it, and
    /// `bootstrap::select_run_mode` reads it for a `Cli` built without
    /// passing through `normalize`.
    #[must_use]
    pub fn mcp_owns_stdout(&self) -> bool {
        self.mcp_args.mcp && self.mcp_args.mcp_transport != McpTransport::Http
    }

    /// Whether the dialog store evicts the oldest dialog at `--limit` capacity.
    /// Defaults to `true` (SNB-0004): a privileged sniffer must bound dialog
    /// state safely without dropping new legitimate calls. `--no-rotate` opts out.
    pub fn rotate_enabled(&self) -> bool {
        !self.dialog_args.no_rotate
    }

    /// Parse CLI arguments from an iterator (for testing).
    ///
    /// # Arguments
    /// * `args` - full argument list; the first item must be the binary
    ///   name, exactly as in a real `argv`.
    ///
    /// # Side effects
    /// Reads the environment variables an `env` attribute names; on a parse
    /// error clap prints the error and exits the process.
    pub fn parse_from_args<I, T>(args: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let mut cli = match Cli::checked(Cli::try_parse_from(args)) {
            Ok(cli) => cli,
            Err(e) => e.exit(),
        };
        cli.normalize();
        cli
    }

    /// Parse CLI arguments from an iterator, returning clap's error instead
    /// of exiting, and apply the same normalization as [`Cli::parse_args`].
    ///
    /// # Arguments
    /// * `args` - full argument list; the first item must be the binary
    ///   name, exactly as in a real `argv`.
    ///
    /// # Errors
    /// The `clap::Error` the binary would print, carrying its exit code.
    ///
    /// # Side effects
    /// Reads the environment variables an `env` attribute names.
    pub fn try_parse_from_args<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let mut cli = Cli::checked(Cli::try_parse_from(args))?;
        cli.normalize();
        Ok(cli)
    }

    /// Validate argument combinations and return an error message if invalid.
    ///
    /// Checks that output-only flags (`--json`, `--report`, `--hexdump`,
    /// `--fail2ban`) require non-interactive mode (`-N`) unless `--call-report`
    /// is specified (which implies non-interactive output). Also rejects
    /// `--mcp` without `-N`, `--mcp` combined with stdout-writing flags
    /// (MCP owns stdout for the JSON-RPC wire), and any malformed
    /// `--kill-target` spec.
    ///
    /// # Errors
    /// `crate::Error::CliValidation` with a user-facing message for each
    /// rejected combination. Pure — no side effects.
    /// The refusal a build without the `vcon` exporter owes every vCon flag
    /// it was given, or `None` when there is nothing to refuse.
    ///
    /// Every flag here is read only by the exporter, so in a build without it
    /// each one is inert, and an inert flag on a run that exits 0 is a claim
    /// the run never kept: `--export-vcon-when` with `--export-vcon-dir` used
    /// to write nothing and say nothing (VCON-NOFEAT-1). `has_exporter` is a
    /// parameter rather than `cfg!` so the rule can be driven both ways in
    /// the builds that run tests, all of which carry the feature.
    pub(crate) fn vcon_refusal(&self, has_exporter: bool) -> Option<String> {
        if has_exporter {
            return None;
        }
        let out = &self.output_args;
        let given: Vec<&str> = [
            (out.export_vcon.is_some(), "--export-vcon"),
            (out.export_vcon_when.is_some(), "--export-vcon-when"),
            (out.export_vcon_dir.is_some(), "--export-vcon-dir"),
            (out.vcon_digest, "--vcon-digest"),
            (
                out.vcon_max_inline_media.is_some(),
                "--vcon-max-inline-media",
            ),
            (
                self.listener_args.api_allow_vcon_fetch,
                "--api-allow-vcon-fetch",
            ),
            (self.mcp_args.mcp_allow_vcon_fetch, "--mcp-allow-vcon-fetch"),
        ]
        .into_iter()
        .filter_map(|(set, flag)| set.then_some(flag))
        .collect();
        if given.is_empty() {
            return None;
        }
        Some(format!(
            "{} {} the 'vcon' Cargo feature, which this build does not carry. \
             Rebuild with --features vcon (or --features full); `sipnab \
             --version` lists the features a binary was built with",
            given.join(", "),
            if given.len() == 1 { "needs" } else { "need" },
        ))
    }

    /// The refusal a live `--export-vcon-when` or `--export-vcon` owes a flag
    /// that only does its work at the end of a run, or `None` when there is
    /// nothing to refuse.
    ///
    /// A live run writes each container on a sweep while it captures, and a
    /// live run stopped by a signal writes nothing at its end, because
    /// stopping sipnab must leave no residual data behind. `--redact` (with
    /// its `--redact-map`) and `--content-deny-tombstone` write their reverse
    /// map and their tombstones at the END of a run, which a stopped live run
    /// never reaches: accepting them would promise a file that is never
    /// written. They work with `-I`, which always reaches its end.
    pub(crate) fn live_vcon_refusal(&self) -> Option<String> {
        let export = if self.output_args.export_vcon.is_some() {
            "--export-vcon"
        } else {
            "--export-vcon-when"
        };
        self.live_export_refusal(self.exports_vcon_live(), export)
    }

    /// The refusal for a redaction flag on a run that exports no container,
    /// or `None`. Whether the run exports is [`Self::exports_vcon`]'s
    /// answer, which counts a `[[vcon.rule]]` in `config` as the flags.
    ///
    /// Refused rather than ignored, because the failure it prevents is the one
    /// that gets somebody hurt: an operator who passed --redact and got output
    /// back believes the output is redacted. Every other inert-flag bug in this
    /// tree (#35, #55, #63, #83) cost a feature; this one would cost a
    /// disclosure.
    #[must_use]
    pub fn inert_redaction_refusal(&self, config: &crate::config::Config) -> Option<crate::Error> {
        (self.redacting() && !self.exports_vcon(config)).then(|| {
            crate::Error::CliValidation(
                "--redact rewrites an EXPORTED container and this run exports \
                 none. Pair it with --export-vcon, --export-vcon-when or a \
                 [[vcon.rule]], or drop it — a run that accepted --redact and \
                 wrote nothing redacted would read as a redacted capture"
                    .to_string(),
            )
        })
    }

    /// The refusal [`Self::live_vcon_refusal`] gives, for any export that
    /// writes while a live run captures: `export` names it in the message.
    /// The one wording for the flags and for a `[[vcon.rule]]`.
    pub(crate) fn live_export_refusal(&self, live: bool, export: &str) -> Option<String> {
        if !live {
            return None;
        }
        let out = &self.output_args;
        let given: Vec<&str> = [
            (out.redact, "--redact"),
            (out.redact_map.is_some(), "--redact-map"),
            (out.content_deny_tombstone, "--content-deny-tombstone"),
        ]
        .into_iter()
        .filter_map(|(set, flag)| set.then_some(flag))
        .collect();
        if given.is_empty() {
            return None;
        }
        Some(format!(
            "{} cannot be used with {export} on a live capture. A live run writes \
             each call's container shortly after the call ends, and a run stopped \
             by a signal writes nothing more, so the redaction map and tombstones \
             this run would write at its end are never written. Use {} with -I on \
             a saved capture, which always runs to its end",
            given.join(", "),
            if given.len() == 1 { "it" } else { "them" },
        ))
    }

    pub fn validate(&self) -> Result<(), crate::Error> {
        if self
            .gate_args
            .listing_cap_without_a_relay(self.rtp_args.rtpengine_control.is_some())
        {
            return Err(crate::Error::CliValidation(
                "--relay-holdings-max sets how many held calls a relay ask covers and needs --rtpengine-control"
                    .to_string(),
            ));
        }
        if let Some(why) = self.save_calls_refusal() {
            return Err(crate::Error::CliValidation(why));
        }
        // A forwarder option names something only the forwarder does. clap's
        // `requires = "vcon_forward"` does not fire when an argument that
        // conflicts with `--vcon-forward` (a capture input) is present, so the
        // rule is stated here too, for every run.
        if let Some(flag) = self.vcon_forward_args.option_without_the_mode() {
            return Err(crate::Error::CliValidation(format!(
                "{flag} is a vCon forwarder setting and needs --vcon-forward"
            )));
        }
        if let Some(flag) = self.vcon_fetch_args.option_without_the_mode() {
            return Err(crate::Error::CliValidation(format!(
                "{flag} is a vCon fetcher setting and needs --vcon-fetch"
            )));
        }

        // Decrypted export needs the decryption it writes out (PCAPX-DEC).
        #[cfg(not(feature = "tls"))]
        if self.tls_args.pcap_export_mode == crate::capture::PcapExportMode::Decrypted {
            return Err(crate::Error::CliValidation(
                "--pcap-export-mode decrypted requires the 'tls' feature (not compiled in): \
                 use raw for original packets without keys"
                    .to_string(),
            ));
        }

        // Two keylog sources are ambiguous, and picking one silently is the
        // failure this whole area exists to remove: the run would decrypt
        // nothing the operator expected and report nothing wrong.
        if let Some(fd) = self.tls_args.keylog_fd {
            if self.tls_args.keylog.is_some() {
                return Err(crate::Error::CliValidation(
                    "--keylog and --keylog-fd name different sources of the same \
                     secrets; pass one, not both"
                        .to_string(),
                ));
            }
            if fd < 0 {
                return Err(crate::Error::CliValidation(format!(
                    "--keylog-fd must be a descriptor sipnab inherited, got {fd}"
                )));
            }
        }

        // Refused here rather than at the point of use, because the point of
        // use is inside the detector setup: a bad spec accepted at startup
        // becomes a fraud run with off-hours detection silently missing, which
        // is the failure mode this whole change exists to remove. `[security]
        // business_hours` is checked by `SecurityConfig::validate` for the
        // same reason; clap cannot check a range spec by itself.
        if let Some(raw) = self.security_args.fraud_destination.as_deref()
            && let Some(bad) = crate::security::destination::unknown_destination(raw)
        {
            return Err(crate::Error::CliValidation(format!(
                "--fraud-destination {bad:?} is not a destination sipnab can match: \
                 give ISO 3166-1 alpha-2 codes the dial plan labels (NANP for \
                 +1 numbers), comma-separated"
            )));
        }
        if let Some(spec) = self.security_args.business_hours.as_deref() {
            crate::config::business_hours_window(spec).map_err(|reason| {
                crate::Error::CliValidation(format!("--business-hours {reason}"))
            })?;
        }
        // A trail that would record nothing. `--tui-audit-file` records what an
        // OPERATOR did at the terminal, and there is no operator and no
        // terminal in `-N` mode -- so accepting it there would create the
        // exact state the flag exists to prevent: a run that reads as audited
        // and has no trail. The remedy names the flag that DOES cover a
        // headless run, because "wrong mode" and "wrong flag" are otherwise
        // indistinguishable to whoever wrote the command.
        //
        // A build without the `tui` feature is always in that mode
        // (`normalize` sets `no_tui`), and there "drop -N" is no remedy: the
        // refusal names the feature the build lacks.
        #[cfg(not(feature = "tui"))]
        if self.security_args.tui_audit_file.is_some() {
            return Err(crate::Error::CliValidation(
                "--tui-audit-file requires the 'tui' feature (not compiled in): this \
                 build runs no TUI. Use --run-provenance-file to record how a run was \
                 invoked"
                    .to_string(),
            ));
        }
        if self.security_args.tui_audit_file.is_some() && self.mode_args.no_tui {
            return Err(crate::Error::CliValidation(
                "--tui-audit-file records what an operator did in the TUI, and \
                 -N/--no-tui runs no TUI. Use --run-provenance-file to record how \
                 a headless run was invoked, or drop -N"
                    .to_string(),
            ));
        }

        if let Some(refusal) = self.time_window_refusal() {
            return Err(crate::Error::CliValidation(refusal));
        }

        let mut output_flags_used = self.stdout_answer_flags();
        // Every one-shot query flag that does not imply -N, from the registry
        // rather than a line here per flag: see `cli::one_shot`.
        output_flags_used.extend(one_shot::needing_no_tui(&self.one_shots()));

        if !output_flags_used.is_empty()
            && !self.mode_args.no_tui
            && self.output_args.call_report.is_none()
            && self.output_args.export_vcon.is_none()
        {
            return Err(crate::Error::CliValidation(format!(
                "Output flags ({}) require -N/--no-tui mode (or --call-report, or --export-vcon)",
                output_flags_used.join(", ")
            )));
        }

        if self.call_query_args.export_mermaid.as_deref() == Some(EVERY_CALL)
            && self.call_query_args.export_mermaid_dir.is_none()
        {
            return Err(crate::Error::CliValidation(
                "--export-mermaid all writes one file per call: name the directory with \
                 --export-mermaid-dir <DIR>"
                    .to_string(),
            ));
        }

        // A vCon export from a build with no exporter in it. Refused HERE, not
        // at the point of use: the point of use is after the whole capture has
        // been read, so an operator would pay for the read and then be told the
        // binary could never have written the file. The remedy names both the
        // feature and where to check which one this binary carries, because
        // "not compiled in" is otherwise indistinguishable from a typo in the
        // Call-ID.
        if let Some(refusal) = self.vcon_refusal(cfg!(feature = "vcon")) {
            return Err(crate::Error::CliValidation(refusal));
        }
        if let Some(refusal) = self.live_vcon_refusal() {
            return Err(crate::Error::CliValidation(refusal));
        }

        // A redaction flag on a run that exports no container is refused when
        // the run is planned, by `inert_redaction_refusal`: whether the run
        // exports depends on the config file's `[[vcon.rule]]` too, which is
        // not read yet here.

        // The same argument as `--export-vcon` above, and refused in the same
        // place: a build with no exporter cannot redact one.
        if self.redacting() && !cfg!(feature = "vcon") {
            return Err(crate::Error::CliValidation(
                "--redact acts on the vCon exporter, which needs the 'vcon' \
                 Cargo feature this build does not carry. Rebuild with \
                 --features vcon (or --features full); `sipnab --version` \
                 lists the features a binary was built with"
                    .to_string(),
            ));
        }

        // Reject an unknown --group-by field at startup. This flag previously
        // parsed into the struct and was never read, so any value — including a
        // typo — was accepted and silently produced ungrouped output.
        if let Some(ref field) = self.output_args.group_by {
            crate::output::group::GroupField::parse(field).map_err(crate::Error::CliValidation)?;
        }

        // MCP beside the TUI: the operator at the terminal owns the run, so
        // the tools that act on the process itself are refused with the TUI up.
        if let Some(refusal) = self.mcp_beside_tui_refusal() {
            return Err(crate::Error::CliValidation(refusal));
        }

        // MCP on stdio owns stdout (the JSON-RPC wire); reject any flag
        // combination that would also try to write to stdout. Over HTTP the
        // wire is a socket and stdout is free, so `mcp_owns_stdout`, the rule
        // `normalize` sets `-N` from, decides, not `--mcp` alone.
        if self.mcp_owns_stdout() {
            // No `!no_tui` refusal here: `normalize` sets it, which is what
            // "Implies --no-tui" means. The stdout conflicts below are a
            // different question -- those flags would write to the wire MCP
            // owns, and the operator asked for them explicitly.
            let mut stdout_flags = self.stdout_answer_flags();
            stdout_flags.extend(
                [
                    (self.output_args.call_report.is_some(), "--call-report"),
                    // Only when it lands on stdout: `--export-vcon --vcon-out
                    // file.vcon` writes to a path and never touches the
                    // JSON-RPC wire, so refusing that combination would deny an
                    // agent the one spelling that is safe.
                    (
                        self.output_args.export_vcon.is_some()
                            && self.output_args.vcon_out.is_none(),
                        "--export-vcon",
                    ),
                    // Evidence lines go to stdout only for `-`; a path is a
                    // file and never touches the wire.
                    (
                        self.security_args.evidence_out.as_deref() == Some("-"),
                        "--evidence-out -",
                    ),
                ]
                .iter()
                .filter(|(active, _)| *active)
                .map(|(_, name)| *name),
            );
            // Every one-shot query flag whose answer goes to stdout, from the
            // registry: see `cli::one_shot`.
            stdout_flags.extend(one_shot::writing_stdout(&self.one_shots()));
            if !stdout_flags.is_empty() {
                return Err(crate::Error::CliValidation(format!(
                    "--mcp uses stdout for the JSON-RPC wire and cannot be combined with \
                     stdout-writing flags ({})",
                    stdout_flags.join(", ")
                )));
            }
            // Token + bind validation for non-loopback HTTP transport happens
            // in the http transport module; for stdio there is no
            // network surface to validate.
        }

        // The MCP certificate pair configures the HTTP transport's listener.
        // On stdio there is no listener, so the flags would do nothing while
        // the operator believes the server is on HTTPS.
        if (self.mcp_args.mcp_tls_cert.is_some() || self.mcp_args.mcp_tls_key.is_some())
            && !(self.mcp_args.mcp && self.mcp_args.mcp_transport == McpTransport::Http)
        {
            return Err(crate::Error::CliValidation(
                "--mcp-tls-cert/--mcp-tls-key serve MCP over HTTPS and do nothing \
                 without --mcp --mcp-transport http"
                    .to_string(),
            ));
        }
        // The client-certificate flags configure the same listener.
        if (self.mcp_args.mcp_tls_client_ca.is_some()
            || self.mcp_args.mcp_tls_client_auth.is_some())
            && !(self.mcp_args.mcp && self.mcp_args.mcp_transport == McpTransport::Http)
        {
            return Err(crate::Error::CliValidation(
                "--mcp-tls-client-ca/--mcp-tls-client-auth ask MCP over HTTPS clients for a \
                 certificate and do nothing without --mcp --mcp-transport http"
                    .to_string(),
            ));
        }
        if (self.mcp_args.mcp_plain_http == Some(true)
            || self.mcp_args.mcp_insecure_plain_http_on_network == Some(true))
            && !(self.mcp_args.mcp && self.mcp_args.mcp_transport == McpTransport::Http)
        {
            return Err(crate::Error::CliValidation(
                "--mcp-plain-http/--mcp-insecure-plain-http-on-network allow MCP over plain \
                 HTTP and do nothing without --mcp --mcp-transport http"
                    .to_string(),
            ));
        }
        // A TLS flag on a plaintext side configures nothing, and the way it
        // fails matters: an operator who believes --hep-tls-ca encrypted the
        // feed gets a clean exit and packets in the clear. Refuse instead, and
        // name the transport value that would make the flag live.
        if self.hep_args.hep_tls_ca.is_some() && self.hep_send_transport() != HepTransport::Tls {
            return Err(crate::Error::CliValidation(
                "--hep-tls-ca verifies the collector's certificate and does \
                 nothing without --hep-send-transport tls"
                    .to_string(),
            ));
        }
        if self.hep_args.hep_tls_extra_ca.is_some()
            && self.hep_send_transport() != HepTransport::Tls
        {
            return Err(crate::Error::CliValidation(
                "--hep-tls-extra-ca adds to the roots the collector's certificate is \
                 verified against and does nothing without --hep-send-transport tls"
                    .to_string(),
            ));
        }
        if (self.hep_args.hep_tls_cert.is_some() || self.hep_args.hep_tls_key.is_some())
            && self.hep_listen_transport() != HepTransport::Tls
        {
            return Err(crate::Error::CliValidation(
                "--hep-tls-cert/--hep-tls-key are what a TLS listener presents \
                 and do nothing without --hep-listen-transport tls"
                    .to_string(),
            ));
        }
        // The other direction -- a TLS listener with nothing to present -- is
        // checked once the config file is read, by `tls_settings_problem`:
        // the certificate and key may come from `[hep] tls_cert` / `tls_key`.

        // Fail fast on a malformed --kill-target so a typo can't silently leave
        // an attacker unblocked.
        for spec in &self.security_args.kill_target {
            crate::security::scanner_kill::KillTarget::parse(spec)
                .map_err(|e| crate::Error::CliValidation(format!("--kill-target '{spec}': {e}")))?;
        }

        Ok(())
    }

    /// Resolve the metrics Basic-auth credential, preferring
    /// `--metrics-auth-file` over the inline `--metrics-auth` so the secret
    /// can be kept out of the process argument list.
    ///
    /// Returns `Ok(None)` when neither source is set; see
    /// `resolve_file_or_inline_secret` for the error and file-read
    /// semantics.
    pub fn resolve_metrics_auth(&self) -> Result<Option<String>, String> {
        resolve_named_secret(
            self.listener_args.metrics_auth.as_deref(),
            "--metrics-auth",
            self.listener_args.metrics_auth_file.as_deref(),
            "--metrics-auth-file",
        )
    }

    /// The transport `--hep-send` uses, defaulting to UDP.
    ///
    /// The flag is an `Option` rather than a clap `default_value` so that
    /// "the operator named a transport" and "nobody said" stay distinguishable
    /// — which is what lets clap refuse `--hep-send-transport` on a run that
    /// has no `--hep-send` to govern.
    pub fn hep_send_transport(&self) -> HepTransport {
        self.hep_args.hep_send_transport.unwrap_or_default()
    }

    /// Bytes `--hep-send` may queue while its collector is unreachable:
    /// `--hep-send-queue` MiB, else `[hep] send_queue_mib`, else
    /// [`DEFAULT_HEP_SEND_QUEUE_MIB`].
    pub fn hep_send_queue_bytes(&self, config: &crate::config::Config) -> usize {
        let mib = self
            .hep_args
            .hep_send_queue_mib
            .or(config.hep.send_queue_mib)
            .map_or(DEFAULT_HEP_SEND_QUEUE_MIB, |m| {
                usize::try_from(m).unwrap_or(usize::MAX)
            });
        mib.saturating_mul(1 << 20)
    }

    /// Bound on one `--hep-send` TCP dial or stalled write:
    /// `--hep-send-timeout`, else `[hep] send_timeout_secs`, else
    /// [`DEFAULT_HEP_SEND_TIMEOUT`].
    pub fn hep_send_timeout(&self, config: &crate::config::Config) -> std::time::Duration {
        self.hep_args
            .hep_send_timeout_secs
            .or(config.hep.send_timeout_secs)
            .map_or(DEFAULT_HEP_SEND_TIMEOUT, std::time::Duration::from_secs)
    }

    /// The transport `--hep-listen` accepts, defaulting to UDP. See
    /// [`Self::hep_send_transport`] for why it is an `Option`.
    pub fn hep_listen_transport(&self) -> HepTransport {
        self.hep_args.hep_listen_transport.unwrap_or_default()
    }

    /// Resolve the HEP shared secret, preferring `--hep-auth-file` over the
    /// inline `--hep-auth` / `SIPNAB_HEP_AUTH` value. Used both to stamp
    /// outgoing packets (`--hep-send`) and to authenticate incoming ones
    /// (`--hep-listen`).
    ///
    /// Returns `Ok(None)` when neither source is set; see
    /// `resolve_file_or_inline_secret` for the error and file-read
    /// semantics.
    pub fn resolve_hep_auth(&self) -> Result<Option<String>, String> {
        resolve_named_secret(
            self.hep_args.hep_auth.as_deref(),
            "--hep-auth (or SIPNAB_HEP_AUTH)",
            self.hep_args.hep_auth_file.as_deref(),
            "--hep-auth-file",
        )
    }
}

/// Resolve a secret from an optional file (preferred) or an optional inline
/// value. A file's contents are trimmed of surrounding whitespace; an empty
/// or unreadable file is an error naming `flag`, so a mis-set secret fails
/// loudly instead of silently disabling authentication.
///
/// # Arguments
/// * `inline` - secret given directly via a flag or environment variable.
/// * `file` - path whose trimmed contents are the secret; wins over `inline`.
/// * `flag` - file-flag name used in error messages (e.g. `--hep-auth-file`).
///
/// # Returns
/// `Ok(Some(secret))` from the file when `file` is set, else from `inline`;
/// `Ok(None)` when neither source is set.
///
/// # Errors
/// The file cannot be read, or its trimmed contents are empty.
///
/// # Side effects
/// Reads `file` from the filesystem when set.
pub fn resolve_file_or_inline_secret(
    inline: Option<&str>,
    file: Option<&std::path::Path>,
    flag: &str,
) -> Result<Option<String>, String> {
    resolve_named_secret(inline, flag, file, flag)
}

/// [`resolve_file_or_inline_secret`], with the inline source and the file
/// source each named by its own flag, so a refusal names the setting the
/// operator actually gave: an empty `--hep-auth` used to be reported as
/// `--hep-auth-file: the value is empty`.
///
/// # Errors
/// The file cannot be read, or the trimmed secret from either source is
/// empty; the message names `inline_flag` or `file_flag`, whichever supplied
/// it.
///
/// # Side effects
/// Reads `file` from the filesystem when set.
pub fn resolve_named_secret(
    inline: Option<&str>,
    inline_flag: &str,
    file: Option<&std::path::Path>,
    file_flag: &str,
) -> Result<Option<String>, String> {
    let flag = file_flag;
    if let Some(path) = file {
        // Through `secret_files`: a run that drops privileges read the file
        // before the drop, so a root-only secret still resolves after it.
        let contents = crate::secret_files::read_private_to_string(path)
            .map_err(|e| format!("{flag} '{}': {e}", path.display()))?;
        let trimmed = contents.trim();
        if trimmed.is_empty() {
            return Err(format!("{flag} '{}': file is empty", path.display()));
        }
        return Ok(Some(trimmed.to_string()));
    }

    // The inline value gets the same treatment, and for the same reason. An
    // empty one must not pass through, because it would be worse than no
    // secret at all: `Some("")` satisfies the bind policy, so a
    // non-loopback listener is permitted on the strength of "authentication is
    // configured" -- and then the constant-time comparison finds an empty
    // expected value equal to an empty presented one, so any peer sending an
    // empty auth chunk is authenticated. The operator believes the listener is
    // guarded; it admits whoever asks.
    //
    // Trimming matches too, so the same bytes resolve the same way from either
    // source. Somebody moving a secret off the command line and into a file --
    // which is the advice -- would otherwise be authenticating with different
    // bytes afterwards, and the symptom is every agent failing auth at once
    // with nothing to point at.
    match inline {
        None => Ok(None),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "{inline_flag}: the value is empty. An empty secret authenticates \
                     any peer that presents an empty one, and satisfies the \
                     bind policy while doing it -- set a real secret or unset \
                     the flag"
                ));
            }
            Ok(Some(trimmed.to_string()))
        }
    }
}

/// The rule for a text flag whose empty value would name nothing: clap
/// refuses `""` at parse (exit 2), naming the flag. The listener TLS path
/// flags and `--node-name` share it; each paired config key refuses `""` at
/// load (exit 1).
fn non_empty_text() -> clap::builder::NonEmptyStringValueParser {
    clap::builder::NonEmptyStringValueParser::new()
}

/// `--vcon-forward-auth`: any value but an empty or blank one. A malformed
/// header is refused when the forwarder starts, by a message that does not
/// quote it; clap quotes a value it refuses, so this parser refuses only what
/// is safe to quote.
fn parse_forward_auth(s: &str) -> Result<String, String> {
    if s.trim().is_empty() {
        return Err(
            "the value is empty; give `Header-Name: value`, or the bare key with \
                    --vcon-forward-kind"
                .to_string(),
        );
    }
    Ok(s.to_string())
}

/// `--vcon-forward-interval`: [`crate::config::FORWARD_INTERVAL`]'s rule.
fn parse_forward_interval(s: &str) -> Result<u64, String> {
    crate::config::FORWARD_INTERVAL.parse(s)
}

/// `--vcon-forward-timeout`: [`crate::config::FORWARD_TIMEOUT`]'s rule.
fn parse_forward_timeout(s: &str) -> Result<u64, String> {
    crate::config::FORWARD_TIMEOUT.parse(s)
}

/// `--vcon-forward-backoff-first`: [`crate::config::FORWARD_BACKOFF_FIRST`]'s
/// rule.
fn parse_forward_backoff_first(s: &str) -> Result<u64, String> {
    crate::config::FORWARD_BACKOFF_FIRST.parse(s)
}

/// `--vcon-forward-backoff-cap`: [`crate::config::FORWARD_BACKOFF_CAP`]'s rule.
fn parse_forward_backoff_cap(s: &str) -> Result<u64, String> {
    crate::config::FORWARD_BACKOFF_CAP.parse(s)
}

/// `--vcon-forward-max-response-head`:
/// [`crate::config::FORWARD_MAX_RESPONSE_HEAD`]'s rule.
fn parse_forward_max_response_head(s: &str) -> Result<u64, String> {
    crate::config::FORWARD_MAX_RESPONSE_HEAD.parse(s)
}

/// `--vcon-forward-max-error-body`: [`crate::config::FORWARD_MAX_ERROR_BODY`]'s
/// rule.
fn parse_forward_max_error_body(s: &str) -> Result<u64, String> {
    crate::config::FORWARD_MAX_ERROR_BODY.parse(s)
}

/// `--vcon-fetch-timeout`: [`crate::config::FETCH_TIMEOUT`]'s rule.
fn parse_fetch_timeout(s: &str) -> Result<u64, String> {
    crate::config::FETCH_TIMEOUT.parse(s)
}

/// `--vcon-fetch-max-size`: [`crate::config::FETCH_MAX_SIZE`]'s rule.
fn parse_fetch_max_size(s: &str) -> Result<u64, String> {
    crate::config::FETCH_MAX_SIZE.parse(s)
}

/// `--vcon-fetch-signer-sha256`: [`crate::config::parse_sha256_fingerprint`]'s
/// rule, the text kept as given.
/// `--vcon-forward-content-type`: [`crate::config::forward_content_type`]'s
/// rule.
fn parse_forward_content_type(s: &str) -> Result<String, String> {
    crate::config::forward_content_type(s).map(str::to_owned)
}

/// `--lint-fail-on`: a name [`crate::sip::lint::Severity::from_name`]
/// knows. A misspelling would otherwise read as "no threshold" and turn the
/// gate off without a word.
fn parse_lint_severity(s: &str) -> Result<String, String> {
    match crate::sip::lint::Severity::from_name(s) {
        Some(_) => Ok(s.to_owned()),
        None => Err(format!(
            "unknown severity {s:?}: expected info, notice, warning (or warn) or error"
        )),
    }
}

fn parse_signer_sha256(s: &str) -> Result<String, String> {
    crate::config::parse_sha256_fingerprint(s).map(|_| s.to_owned())
}

/// `--vcon-fetch-max-response-head`:
/// [`crate::config::FETCH_MAX_RESPONSE_HEAD`]'s rule.
fn parse_fetch_max_response_head(s: &str) -> Result<u64, String> {
    crate::config::FETCH_MAX_RESPONSE_HEAD.parse(s)
}

/// Parse `--dialog-track`, rejecting anything that is not a known method.
///
/// The flag this replaces accepted every value — `--dialog-track telepathy`
/// exited 0 and changed nothing — so a typo silently selected the default.
fn parse_dialog_track(s: &str) -> Result<crate::sip::dialog_store::DialogTracking, String> {
    s.parse()
}

/// Parse a `[diagnosis]` duration threshold given as a flag: finite and
/// above 0, the rule `crate::config::DiagnosisConfig::validate` applies to
/// the same key, so the file and the flag accept the same numbers.
fn parse_positive_finite(s: &str) -> Result<f64, String> {
    let v: f64 = s
        .trim()
        .parse()
        .map_err(|_| format!("not a number: '{s}'"))?;
    if !crate::config::positive_finite(v) {
        return Err(format!("must be a finite number > 0, got {v}"));
    }
    Ok(v)
}

/// Parse `--duration-asymmetry-pct`: the `[diagnosis] duration_asymmetry_pct`
/// rule, a finite percentage above 0 and at most 100.
fn parse_asymmetry_pct(s: &str) -> Result<f64, String> {
    let v = parse_positive_finite(s)?;
    if v > 100.0 {
        return Err(format!("is a percentage and must be <= 100, got {v}"));
    }
    Ok(v)
}

/// Parse a measurement boundary or a declared delay: finite and 0 or more,
/// the rule `[quality]` and `[media] one_way_delay_ms` apply to the same
/// numbers in the file.
fn parse_non_negative_finite(s: &str) -> Result<f64, String> {
    let v: f64 = s
        .trim()
        .parse()
        .map_err(|_| format!("not a number: '{s}'"))?;
    if !crate::config::non_negative_finite(v) {
        return Err(format!("must be a finite number of 0 or more, got {v}"));
    }
    Ok(v)
}

/// Parse a MOS band boundary: a measurement boundary on the 0-5 MOS scale
/// (`crate::rtp::bands::MOS_SCALE_MAX`). Above it no score could ever reach
/// the band.
fn parse_mos_boundary(s: &str) -> Result<f64, String> {
    let v = parse_non_negative_finite(s)?;
    if v > crate::rtp::bands::MOS_SCALE_MAX {
        return Err(format!(
            "is a MOS and must be at most {}, got {v}",
            crate::rtp::bands::MOS_SCALE_MAX
        ));
    }
    Ok(v)
}

/// Parse a packet-loss band boundary: a percentage, at most 100.
fn parse_loss_boundary(s: &str) -> Result<f64, String> {
    let v = parse_non_negative_finite(s)?;
    if v > 100.0 {
        return Err(format!("is a percentage and must be at most 100, got {v}"));
    }
    Ok(v)
}

/// An `[action_limits]` refusal, naming the keys that hold the refused
/// values: the first of `keys` set to 0 when one is (every check refuses 0
/// first), else every one of `keys` the file sets, which for the two ordering
/// checks are the pair being compared.
fn action_limits_refusal(keys: &[(&str, Option<u64>)], reason: &str) -> String {
    let named: Vec<&str> = match keys.iter().find(|(_, v)| *v == Some(0)) {
        Some((k, _)) => vec![*k],
        None => keys
            .iter()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| *k)
            .collect(),
    };
    let named = if named.is_empty() {
        String::new()
    } else {
        format!(" {}", named.join(", "))
    };
    format!("[action_limits]{named}: {reason}")
}

/// Parse a count where 0 would make the run do nothing: `--limitlen 0`
/// parsed no byte of any packet and `--cores 0` ran as `--cores 1`.
fn parse_nonzero_usize(s: &str) -> Result<usize, String> {
    let v: usize = s
        .trim()
        .parse()
        .map_err(|_| format!("not a whole number: '{s}'"))?;
    if v == 0 {
        return Err("must be at least 1".to_string());
    }
    Ok(v)
}

/// Parse `--kill-ua`: a pattern the scanner detector can compile, by the
/// detector's own rule (`crate::security::scanner_detect::compile_ua_pattern`).
fn parse_kill_ua(s: &str) -> Result<String, String> {
    crate::security::scanner_detect::compile_ua_pattern(s).map(|_| s.to_string())
}

/// Parse `--cn-suppression-ratio`, refusing anything that is not a share of 1.
///
/// clap's `value_parser!(..).range(..)` covers integers only, so the bound an
/// `f64` flag needs has to be written out. It is written to match
/// `crate::config::DiagnosisConfig::validate` exactly — one rule, two
/// enforcement points — because a flag that refuses `0` while the file accepts
/// it makes the file the lenient way in, and this particular `0` silently
/// withdraws the one-way-audio finding from every call carrying a single
/// comfort-noise frame.
fn parse_cn_suppression_ratio(s: &str) -> Result<f64, String> {
    let v: f64 = s
        .trim()
        .parse()
        .map_err(|_| format!("not a number: '{s}'"))?;
    if !(v.is_finite() && v > 0.0 && v <= 1.0) {
        return Err(format!(
            "cn-suppression-ratio is a share of the packets and must be a finite \
             number > 0 and <= 1, got {v}"
        ));
    }
    Ok(v)
}

/// Parse `--quality-threshold`: a MOS on the documented 1.0-5.0 scale. A
/// non-finite (`nan`, `inf`) or out-of-range value is refused rather than
/// silently changing whether `--on-quality-exec` fires -- `nan` made
/// `mos >= threshold` always false (hooks never fire) and a value below 1.0
/// made it always true (fires on every stream).
fn parse_quality_threshold(s: &str) -> Result<f64, String> {
    let v: f64 = s
        .trim()
        .parse()
        .map_err(|_| format!("not a number: '{s}'"))?;
    if !(v.is_finite() && (1.0..=5.0).contains(&v)) {
        return Err(format!(
            "quality-threshold is a MOS on the 1.0-5.0 scale and must be a finite \
             number in that range, got {v}"
        ));
    }
    Ok(v)
}

/// A refused relay engine setting, as the error of where it came from: a flag
/// is a command-line error (exit 2), a `[relay]` key a config error (exit 1).
#[cfg(not(target_arch = "wasm32"))]
fn engine_refusal(from_flag: bool, message: String) -> crate::Error {
    if from_flag {
        crate::Error::CliValidation(message)
    } else {
        crate::Error::ConfigInvalid(message)
    }
}

/// Unit tests for CLI parsing, flag defaults, argument validation, and
/// file-vs-inline secret resolution.
#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    // ── --drop-method / --only-method: the ingest method filter ─────────

    /// The flags add to the keys (`Merge::Union`): config first, then the
    /// flags, a comma list split into its methods.
    #[test]
    fn method_filter_flags_add_to_the_keys() -> Result<(), TestError> {
        let config: crate::config::Config = toml::from_str(
            "[capture]\ndrop_methods = [\"SUBSCRIBE\"]\nonly_methods = [\"INVITE\"]\n",
        )?;
        let cli = Cli::try_parse_from([
            "sipnab",
            "--drop-method",
            "OPTIONS",
            "--only-method",
            "register,message",
        ])?;
        let (drop, only) = cli.method_filter(&config);
        assert_eq!(drop, ["SUBSCRIBE", "OPTIONS"], "the key, then the flag");
        assert_eq!(
            only,
            ["INVITE", "register", "message"],
            "the comma list is split"
        );
        Ok(())
    }

    /// Failure side: with no flag and no key nothing is dropped, so the
    /// filter stays off.
    #[test]
    fn method_filter_without_flags_or_keys_is_empty() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab"])?;
        let (drop, only) = cli.method_filter(&crate::config::Config::default());
        assert!(
            drop.is_empty() && only.is_empty(),
            "no list: the filter is off"
        );
        Ok(())
    }

    /// Edge: a flag given twice and a key alone each keep every entry.
    #[test]
    fn method_filter_repeated_flag_and_key_alone() -> Result<(), TestError> {
        let cli = Cli::try_parse_from([
            "sipnab",
            "--drop-method",
            "OPTIONS",
            "--drop-method",
            "NOTIFY",
        ])?;
        let (drop, only) = cli.method_filter(&crate::config::Config::default());
        assert_eq!(drop, ["OPTIONS", "NOTIFY"], "a repeated flag appends");
        assert!(only.is_empty(), "no only list");
        let keyed: crate::config::Config =
            toml::from_str("[capture]\nonly_methods = [\"INVITE\"]\n")?;
        let (drop, only) = Cli::try_parse_from(["sipnab"])?.method_filter(&keyed);
        assert!(drop.is_empty(), "no drop list");
        assert_eq!(only, ["INVITE"], "the key alone");
        Ok(())
    }

    /// Failure: a misspelled method is refused at startup, naming the value
    /// and the methods sipnab knows. Before, `--only-method INVTE` started
    /// and dropped every dialog.
    #[test]
    fn method_filter_refuses_an_unknown_method_name() -> Result<(), TestError> {
        for flag in ["--only-method", "--drop-method"] {
            let Err(e) = Cli::try_parse_from(["sipnab", flag, "INVTE"]) else {
                return Err(format!("{flag} INVTE was accepted").into());
            };
            let text = e.to_string();
            assert!(text.contains("INVTE"), "{flag}: the value is named: {text}");
            assert!(
                text.contains("INVITE, ACK"),
                "{flag}: the known methods are listed: {text}"
            );
        }
        Ok(())
    }

    /// Success: KDMQ, in mixed case, is accepted by both flags, kept as
    /// typed, and joins the filter beside a key's names.
    #[test]
    fn method_filter_accepts_kdmq_in_either_flag_and_any_case() -> Result<(), TestError> {
        let cli =
            Cli::try_parse_from(["sipnab", "--drop-method", "KdMq", "--only-method", "kdmq"])?;
        assert_eq!(
            cli.capture_args.drop_method,
            ["KdMq"],
            "--drop-method KdMq is kept as typed"
        );
        assert_eq!(
            cli.capture_args.only_method,
            ["kdmq"],
            "--only-method kdmq is kept as typed"
        );
        let keyed: crate::config::Config =
            toml::from_str("[capture]\ndrop_methods = [\"OPTIONS\"]\n")?;
        let (drop, only) =
            Cli::try_parse_from(["sipnab", "--drop-method", "KDMQ"])?.method_filter(&keyed);
        assert_eq!(drop, ["OPTIONS", "KDMQ"], "the flag adds KDMQ to the key");
        assert!(only.is_empty(), "no only list");
        Ok(())
    }

    /// Failure: a typo of KDMQ is refused by both flags, and the refusal
    /// lists KDMQ among the accepted names.
    #[test]
    fn method_filter_refuses_a_kdmq_typo_and_lists_kdmq() -> Result<(), TestError> {
        for flag in ["--only-method", "--drop-method"] {
            for typo in ["KDQM", "kdm", "KDMQS"] {
                let Err(e) = Cli::try_parse_from(["sipnab", flag, typo]) else {
                    return Err(format!("{flag} {typo} was accepted").into());
                };
                let text = e.to_string();
                assert!(text.contains(typo), "{flag}: the value is named: {text}");
                assert!(
                    text.contains("UPDATE, KDMQ"),
                    "{flag}: KDMQ is listed after the standard names: {text}"
                );
            }
        }
        Ok(())
    }

    /// Edge: one bad name in a comma list refuses the whole flag; a known
    /// name in any case is accepted, and the extension method KDMQ is one.
    #[test]
    fn method_filter_checks_every_name_of_a_comma_list() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab", "--drop-method", "OPTIONS,KDMQ"])?;
        assert_eq!(
            cli.capture_args.drop_method,
            ["OPTIONS", "KDMQ"],
            "the extension method KDMQ in a comma list is accepted"
        );
        assert!(
            Cli::try_parse_from(["sipnab", "--drop-method", "OPTIONS,KDQM"]).is_err(),
            "a typo of KDMQ (KDQM) in a comma list is refused"
        );
        let cli = Cli::try_parse_from(["sipnab", "--drop-method", "options,Notify"])?;
        assert_eq!(
            cli.capture_args.drop_method,
            ["options", "Notify"],
            "known names in any case are kept as typed"
        );
        Ok(())
    }

    // ── --g729-tables: where the G.729 codebook tables are ──────────────

    /// The flag wins over `[g729] tables`, the key over the default file, and
    /// the default is passed through untouched.
    #[test]
    fn g729_tables_flag_then_key_then_default() -> Result<(), TestError> {
        let config: crate::config::Config =
            toml::from_str("[g729]\ntables = \"/k/t.bin\"\nauto_install = true\n")?;
        let default = Some(std::path::PathBuf::from("/d/t.bin"));
        let with_flag = Cli::try_parse_from(["sipnab", "--g729-tables", "/f/t.bin"])?;
        let loc = with_flag.g729_table_location(&config, default.clone());
        assert_eq!(loc.path(), Some(std::path::Path::new("/f/t.bin")));
        let without = Cli::try_parse_from(["sipnab"])?;
        let loc = without.g729_table_location(&config, default.clone());
        assert_eq!(loc.path(), Some(std::path::Path::new("/k/t.bin")));
        let loc = without.g729_table_location(&crate::config::Config::default(), default);
        assert_eq!(loc.path(), Some(std::path::Path::new("/d/t.bin")));
        assert_eq!(config.g729.auto_install, Some(true));
        assert_eq!(crate::config::Config::default().g729.auto_install, None);
        Ok(())
    }

    // ── --vcon-forward: a separate process that captures nothing ────────

    /// The forwarder flags every forwarder run needs: the spool, the URL and
    /// the auth file.
    const FORWARD: [&str; 6] = [
        "--vcon-forward",
        "/srv/spool",
        "--vcon-forward-url",
        "https://store.example.com/v1/vcons",
        "--vcon-forward-auth-file",
        "/etc/sipnab/vcon-auth",
    ];

    /// `--vcon-forward` parses with its URL and auth file, and every option
    /// lands where the forwarder reads it.
    #[test]
    fn vcon_forward_parses_with_its_options() -> Result<(), Box<dyn std::error::Error>> {
        let mut argv = vec!["sipnab"];
        argv.extend(FORWARD);
        argv.extend([
            "--vcon-forward-once",
            "--vcon-forward-replace-url",
            "https://store.example.com/v1/vcons/{uuid}",
            "--vcon-forward-done",
            "/srv/done",
            "--vcon-forward-failed",
            "/srv/failed",
            "--vcon-forward-interval",
            "7",
            "--vcon-forward-timeout",
            "9",
            "--vcon-forward-ca",
            "/etc/ssl/store-ca.pem",
            "--vcon-forward-kind",
            "conserver",
            "--vcon-forward-backoff-first",
            "3",
            "--vcon-forward-backoff-cap",
            "90",
            "--vcon-forward-max-response-head",
            "4096",
            "--vcon-forward-max-error-body",
            "512",
        ]);
        let cli = Cli::try_parse_from(argv)?;
        cli.validate()?;
        let f = &cli.vcon_forward_args;
        assert_eq!(f.vcon_forward_kind.as_deref(), Some("conserver"));
        assert_eq!(f.vcon_forward_backoff_first, Some(3));
        assert_eq!(f.vcon_forward_backoff_cap, Some(90));
        assert_eq!(f.vcon_forward_max_response_head, Some(4096));
        assert_eq!(f.vcon_forward_max_error_body, Some(512));
        assert_eq!(
            f.vcon_forward.as_deref(),
            Some(std::path::Path::new("/srv/spool"))
        );
        assert_eq!(
            f.vcon_forward_url.as_deref(),
            Some("https://store.example.com/v1/vcons")
        );
        assert!(f.vcon_forward_once);
        assert_eq!(f.vcon_forward_interval, Some(7));
        assert_eq!(f.vcon_forward_timeout, Some(9));
        Ok(())
    }

    /// `--help` is for the operator: no flag's help carries a rustdoc link to
    /// a `Cli` field or explains how clap fills the field. That reasoning
    /// belongs in a `//` comment beside the field, which `--help` never prints.
    #[test]
    fn no_flag_help_prints_maintainer_notes() {
        use clap::CommandFactory;
        fn walk(cmd: &clap::Command, path: &str, out: &mut Vec<String>) {
            for arg in cmd.get_arguments() {
                for help in [arg.get_help(), arg.get_long_help()].into_iter().flatten() {
                    let text = help.to_string();
                    for marker in ["[`", "`]", "clap", "default_value"] {
                        if text.contains(marker) {
                            out.push(format!("{path} --{}: {marker:?}", arg.get_id()));
                        }
                    }
                }
            }
            for sub in cmd.get_subcommands() {
                walk(sub, &format!("{path} {}", sub.get_name()), out);
            }
        }
        let mut found = Vec::new();
        walk(&Cli::command(), "sipnab", &mut found);
        found.sort();
        found.dedup();
        assert!(
            found.is_empty(),
            "{} help notes:\n{}",
            found.len(),
            found.join("\n")
        );
    }

    /// `--rtpengine-control`'s help names every command sipnab can send the
    /// relay, taken from the command type itself, and no fixed count of them.
    ///
    /// The help said only `list` and `query` could be sent, calling them the
    /// only two commands, after `--relay-stats` had added `statistics` to the
    /// same control client. The match below is exhaustive, so a new command fails
    /// to compile here until its verb is listed, and the help must name it.
    #[test]
    fn rtpengine_control_help_names_every_command_it_can_send() -> Result<(), TestError> {
        use crate::relay::types::ReadOnlyCommand;
        use clap::CommandFactory;
        let every = [
            ReadOnlyCommand::List { limit: 1 },
            ReadOnlyCommand::Query {
                call_id: String::new(),
            },
            ReadOnlyCommand::Statistics,
        ];
        for cmd in &every {
            match cmd {
                ReadOnlyCommand::List { .. }
                | ReadOnlyCommand::Query { .. }
                | ReadOnlyCommand::Statistics => {}
            }
        }
        let cmd = Cli::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_long() == Some("rtpengine-control"))
            .ok_or("no --rtpengine-control argument")?;
        let help = arg
            .get_long_help()
            .ok_or("--rtpengine-control has no long help")?
            .to_string();
        for cmd in &every {
            let verb = format!("`{}`", cmd.verb());
            assert!(
                help.contains(&verb),
                "--rtpengine-control help does not name {verb}:\n{help}"
            );
        }
        assert!(
            !help.contains("only two commands"),
            "--rtpengine-control help states a command count:\n{help}"
        );
        Ok(())
    }

    /// `--slow-setup` and `--short-calls` state the threshold they select on,
    /// taken from the alias thresholds' own default, and name the flag and
    /// config key that change it.
    #[test]
    fn each_threshold_alias_states_its_default_and_where_to_change_it() {
        use clap::CommandFactory;
        let shipped = crate::sip::dsl::AliasThresholds::default();
        let cmd = Cli::command();
        for (long, secs, flag, key) in [
            (
                "slow-setup",
                shipped.pdd_secs,
                "--pdd-threshold",
                "[diagnosis] post_dial_delay_secs",
            ),
            (
                "short-calls",
                shipped.short_call_secs,
                "--fraud-short-call",
                "[security] fraud_short_call_secs",
            ),
        ] {
            let help = cmd
                .get_arguments()
                .find(|a| a.get_long() == Some(long))
                .and_then(|a| a.get_help())
                .map(ToString::to_string)
                .unwrap_or_default();
            assert!(help.contains(&format!("{secs} seconds")), "{long}: {help}");
            assert!(help.contains(flag), "{long}: {help}");
            assert!(help.contains(key), "{long}: {help}");
        }
    }

    /// Each whole-number forwarder flag's help states the range its parser
    /// accepts and the default it falls back to, from the one declaration in
    /// `crate::config`, and its parser refuses 0.
    #[test]
    fn each_forwarder_number_flag_states_its_range_and_default() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        for number in crate::config::FORWARD_NUMBERS {
            let long = number.flag.trim_start_matches("--");
            let arg = cmd.get_arguments().find(|a| a.get_long() == Some(long));
            let help = arg
                .and_then(|a| a.get_help())
                .map(ToString::to_string)
                .unwrap_or_default();
            assert!(
                help.contains(&format!("{} to {}", number.min, number.max)),
                "{long}: {help}"
            );
            assert!(
                help.contains(&format!("Default: {}", number.default)),
                "{long}: {help}"
            );
            let mut argv = vec!["sipnab".to_string()];
            argv.extend(FORWARD.iter().map(ToString::to_string));
            argv.push(format!("{}=0", number.flag));
            assert!(Cli::try_parse_from(&argv).is_err(), "{long} accepted 0");
        }
    }

    /// Every flag that writes its answer to standard output is refused beside
    /// `--mcp`, because on stdio that output lands in the JSON-RPC wire.
    /// Measured on 0.5.224: `--lint`, `--vcon-digest` and `--evidence-out -`
    /// each put non-JSON-RPC lines on the wire of a stdio `--mcp` run, and
    /// `--relay-stats-interval` on a headless run prints each polled reading
    /// to stdout the same way. Each case also checks that the same command
    /// line without `--mcp` validates, so the refusal is about `--mcp`.
    #[test]
    fn every_stdout_writing_flag_is_refused_beside_mcp() -> Result<(), Box<dyn std::error::Error>> {
        let mut cases: Vec<(&[&str], &str)> = vec![
            (&["--lint"], "--lint"),
            (&["--evidence-out", "-"], "--evidence-out -"),
        ];
        // A build without the vCon exporter refuses every vCon flag on its
        // own, `--mcp` or not.
        if cfg!(feature = "vcon") {
            cases.push((
                &[
                    "--export-vcon-when",
                    "duration>0",
                    "--export-vcon-dir",
                    "out",
                    "--vcon-digest",
                ],
                "--vcon-digest",
            ));
        }
        for (extra, flag) in cases {
            let mut argv = vec!["sipnab", "-N", "-I", "capture.pcap"];
            argv.extend_from_slice(extra);
            let plain = Cli::try_parse_from_args(&argv)?;
            plain
                .validate()
                .map_err(|e| format!("{flag} without --mcp must validate: {e}"))?;
            argv.push("--mcp");
            let e = Cli::try_parse_from_args(&argv)?
                .validate()
                .err()
                .map(|e| e.to_string())
                .ok_or_else(|| format!("{flag} beside --mcp writes into the JSON-RPC wire"))?;
            assert!(
                e.contains("JSON-RPC wire") && e.contains(flag),
                "the refusal must name {flag}: {e}"
            );
        }
        Ok(())
    }

    /// Over the HTTP transport the wire is a socket, not stdout, so a flag
    /// that writes its answer to stdout is not refused beside `--mcp`. The
    /// refusal reads `mcp_owns_stdout`, the rule `normalize` uses for `-N`.
    /// Before, it read `--mcp` alone and refused an HTTP server's
    /// `--relay-stats-interval` with "--mcp uses stdout for the JSON-RPC
    /// wire", which is false on HTTP, so no headless run could both poll the
    /// relay and serve MCP.
    #[test]
    fn a_stdout_writing_flag_is_allowed_beside_mcp_over_http()
    -> Result<(), Box<dyn std::error::Error>> {
        let argv = [
            "sipnab",
            "-N",
            "-I",
            "capture.pcap",
            "--rtpengine-control",
            "127.0.0.1:22222",
            "--relay-stats-interval",
            "5",
            "--mcp",
            "--mcp-transport",
            "http",
        ];
        Cli::try_parse_from_args(argv)?
            .validate()
            .map_err(|e| format!("an HTTP MCP server does not own stdout: {e}"))?;
        Ok(())
    }

    /// Every `[action_limits]` refusal names the section and the key that
    /// holds the refused value. On 0.5.224 none did: `per_minute = 0` printed
    /// only "action rate limits cannot be turned off".
    #[test]
    fn each_action_limits_refusal_names_its_key() -> Result<(), Box<dyn std::error::Error>> {
        for (body, key) in [
            ("per_minute = 0", "per_minute:"),
            ("per_caller_per_minute = 0", "per_caller_per_minute:"),
            ("address_cooldown_secs = 0", "address_cooldown_secs:"),
            (
                "per_minute = 5\nper_caller_per_minute = 9",
                "per_minute, per_caller_per_minute:",
            ),
            ("per_minute = 2", "per_minute:"),
            ("default_ban_secs = 0", "default_ban_secs:"),
            ("max_ban_secs = 0", "max_ban_secs:"),
            (
                "default_ban_secs = 90\nmax_ban_secs = 60",
                "default_ban_secs, max_ban_secs:",
            ),
        ] {
            let config: crate::config::Config =
                toml::from_str(&format!("[action_limits]\n{body}\n"))?;
            let e = Cli::parse_from_args(["sipnab"])
                .action_limits(&config)
                .err()
                .ok_or_else(|| format!("{body:?} was accepted"))?;
            assert!(
                e.starts_with(&format!("[action_limits] {key} ")),
                "{body:?}: {e}"
            );
        }
        Ok(())
    }

    /// `--tls-lockon-window 0` would turn the record-number search off, so a
    /// capture that joined an established connection would never decrypt.
    /// `TlsDecryptor::set_lockon_window` ignores 0 and keeps the default, and
    /// on 0.5.224 the flag accepted 0 with no message (exit 0). It is refused
    /// when parsed, naming the flag, with clap's exit status 2.
    #[test]
    fn tls_lockon_window_zero_is_refused_naming_the_flag() -> Result<(), String> {
        let e = Cli::try_parse_from(["sipnab", "--tls-lockon-window", "0"])
            .err()
            .ok_or("--tls-lockon-window 0 must be refused")?;
        let text = e.to_string();
        assert_eq!(e.exit_code(), 2, "{text}");
        assert!(text.contains("--tls-lockon-window"), "{text}");
        assert!(Cli::try_parse_from(["sipnab", "--tls-lockon-window", "1"]).is_ok());
        Ok(())
    }

    /// `--vcon-forward-auth` and `--vcon-forward-auth-file` both name the
    /// credential, so clap refuses the two together; an empty or blank
    /// `--vcon-forward-auth` is refused at parse time.
    #[test]
    fn the_inline_credential_conflicts_with_the_auth_file() {
        let mut argv = vec!["sipnab"];
        argv.extend(FORWARD);
        argv.push("--vcon-forward-auth=Authorization: Bearer x");
        let e = Cli::try_parse_from(&argv)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            e.contains("--vcon-forward-auth <") && e.contains("--vcon-forward-auth-file"),
            "{e}"
        );
        for blank in ["", "  "] {
            let argv = [
                "sipnab".to_string(),
                "--vcon-forward".to_string(),
                "/srv/spool".to_string(),
                format!("--vcon-forward-auth={blank}"),
            ];
            assert!(Cli::try_parse_from(argv).is_err(), "{blank:?} accepted");
        }
    }

    /// The forwarder is a separate process: no capture source, no listener
    /// and no export may share its command line. The capture process keeps
    /// making no outbound connection, and the forwarder reads no packet.
    #[test]
    fn vcon_forward_refuses_every_capture_flag() -> Result<(), TestError> {
        let capture: &[&[&str]] = &[
            &["-d", "eth0"],
            &["-I", "x.pcap"],
            &["--hep-listen", "127.0.0.1:9060"],
            &["--hep-send", "192.0.2.1:9060"],
            &["--api", "127.0.0.1:8080"],
            &["--mcp"],
            &["--metrics", "127.0.0.1:9090"],
            &[
                "--export-vcon-dir",
                "/srv/spool",
                "--export-vcon-when",
                "true",
            ],
            &["--export-vcon", "abc"],
            &["--mint-token"],
            &["port 5060"],
        ];
        for extra in capture {
            let mut argv = vec!["sipnab"];
            argv.extend(FORWARD);
            argv.extend(extra.iter().copied());
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "--vcon-forward accepted {extra:?}"
            );
        }
        Ok(())
    }

    /// Each forwarder option names something only the forwarder does, so on
    /// a capture run it is a mistake to report, and the forwarder itself
    /// cannot start without a URL or an auth file.
    #[test]
    fn vcon_forward_options_need_the_mode_and_the_mode_needs_url_and_auth() -> Result<(), TestError>
    {
        for opt in [
            &["--vcon-forward-url", "http://127.0.0.1:8000/x"][..],
            &["--vcon-forward-auth-file", "/etc/x"],
            &["--vcon-forward-once"],
            &["--vcon-forward-done", "/srv/done"],
            &["--vcon-forward-kind", "conserver"],
            &["--vcon-forward-backoff-first", "3"],
            &["--vcon-forward-backoff-cap", "30"],
            &["--vcon-forward-max-response-head", "4096"],
            &["--vcon-forward-max-error-body", "512"],
        ] {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend(opt.iter().copied());
            let refused = Cli::try_parse_from(&argv)
                .map_err(|e| e.to_string())
                .and_then(|cli| cli.validate().map_err(|e| e.to_string()));
            assert!(refused.is_err(), "{opt:?} accepted without --vcon-forward");
            let e = refused.err().unwrap_or_default();
            assert!(e.contains("--vcon-forward"), "{opt:?}: {e}");
        }
        // The URL and the credential may come from `[vcon_forward]` in the
        // config file, so the command line alone does not need them; the
        // startup check that does is
        // `the_forwarder_needs_a_url_and_a_credential_from_some_source`.
        assert!(Cli::try_parse_from(["sipnab", "--vcon-forward", "/srv/spool"]).is_ok());
        Ok(())
    }

    /// With no URL or no credential from any source, the startup pipeline
    /// refuses a forwarder run with exit 2, naming the flag and the key.
    #[cfg(feature = "vcon")]
    #[test]
    fn the_forwarder_needs_a_url_and_a_credential_from_some_source()
    -> Result<(), Box<dyn std::error::Error>> {
        for (argv, names) in [
            (
                vec!["sipnab", "-F", "--vcon-forward", "/srv/spool"],
                ["--vcon-forward-url", "[vcon_forward] url"],
            ),
            (
                vec![
                    "sipnab",
                    "-F",
                    "--vcon-forward",
                    "/srv/spool",
                    "--vcon-forward-url",
                    "https://127.0.0.1:8000/x",
                ],
                ["--vcon-forward-auth-file", "[vcon_forward] auth_file"],
            ),
        ] {
            let cli = Cli::try_parse_from(&argv)?;
            let Err(refused) = crate::app::bootstrap::load_config(&cli) else {
                return Err("a forwarder without a source was accepted".into());
            };
            assert_eq!(refused.exit_code, 2, "{}", refused.message);
            for name in names {
                assert!(
                    refused.message.contains(name),
                    "{name}: {}",
                    refused.message
                );
            }
        }
        Ok(())
    }

    // ── --version and the libpcap it runs on (CT6b) ─────────────────────

    /// `--version` names the libpcap this process runs, on a line of its own
    /// under the build line, so the build line every parser and every doc
    /// sample reads (such as `sipnab 0.5.225 (e7f9d549) features:
    /// native,tui,audio,tls,hep,api,mcp,mcp-http,metrics,plugins,vcon,opus,archive,g729`)
    /// is unchanged. `-V` stays that one line.
    #[test]
    fn long_version_adds_the_running_libpcap_on_its_own_line() -> Result<(), TestError> {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let build_line = format!("sipnab {}", build_version());

        let long = cmd.render_long_version();
        let lines: Vec<&str> = long.lines().collect();
        assert_eq!(
            lines,
            vec![
                build_line.as_str(),
                crate::capture::libpcap::running().summary_line().as_str(),
            ],
            "--version must print the build line, then the running libpcap"
        );

        assert_eq!(
            cmd.render_version().trim_end(),
            build_line,
            "-V is the short form and stays the single build line"
        );
        Ok(())
    }

    /// A command line for the sampling-budget tests: `--mcp` over a file,
    /// with `extra` appended.
    fn sampling_budget_line(extra: &[&'static str]) -> Vec<&'static str> {
        let mut line = vec!["sipnab", "-N", "-I", "x.pcap", "--mcp"];
        line.extend_from_slice(extra);
        line
    }

    /// `--mcp-sampling-budget` is deprecated, not removed: a 0.5.x upgrade
    /// must not stop a service whose command line still carries it. The
    /// parser accepts it with any budget, `0` included.
    #[test]
    fn the_deprecated_sampling_budget_flag_is_accepted() -> Result<(), TestError> {
        for budget in ["20", "0", "4294967295"] {
            let given =
                Cli::try_parse_from(sampling_budget_line(&["--mcp-sampling-budget", budget]))?;
            assert_eq!(
                given.mcp_args.mcp_sampling_budget.map(|b| b.to_string()),
                Some(budget.to_string()),
                "the parser records the budget it was given"
            );
        }
        Ok(())
    }

    /// The run warns, once, that `--mcp-sampling-budget` has no effect, and
    /// names the release that removes it. A run without the flag is not
    /// warned.
    #[test]
    fn the_deprecated_sampling_budget_flag_warns_of_its_removal() -> Result<(), TestError> {
        for budget in ["20", "0"] {
            let given =
                Cli::try_parse_from(sampling_budget_line(&["--mcp-sampling-budget", budget]))?;
            let warnings = given.deprecated_flag_warnings();
            assert_eq!(
                warnings.len(),
                1,
                "one warning for the one deprecated flag, budget {budget}: {warnings:?}"
            );
            for needle in ["--mcp-sampling-budget", "no effect", "SEP-2577", "0.6.0"] {
                assert!(
                    warnings[0].contains(needle),
                    "the warning names `{needle}`: {}",
                    warnings[0]
                );
            }
        }
        let absent = Cli::try_parse_from(sampling_budget_line(&[]))?;
        assert!(
            absent.deprecated_flag_warnings().is_empty(),
            "a run without the flag has nothing to be warned about"
        );
        Ok(())
    }

    /// `--mcp-sampling-budget` changes nothing but its own field: a parse
    /// with it, once that field is cleared, is the parse without it.
    #[test]
    fn the_deprecated_sampling_budget_flag_changes_nothing() -> Result<(), TestError> {
        let without = Cli::try_parse_from(sampling_budget_line(&[]))?;
        for budget in ["20", "0"] {
            let mut with =
                Cli::try_parse_from(sampling_budget_line(&["--mcp-sampling-budget", budget]))?;
            with.mcp_args.mcp_sampling_budget = None;
            assert_eq!(
                format!("{with:?}"),
                format!("{without:?}"),
                "budget {budget} set something besides its own field"
            );
        }
        Ok(())
    }

    /// `--mcp-sampling-budget`'s help says the flag is deprecated, has no
    /// effect and is removed in 0.6.0, and makes no promise of narration.
    #[test]
    fn the_sampling_budget_help_names_its_removal() -> Result<(), TestError> {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "mcp_sampling_budget")
            .ok_or("no --mcp-sampling-budget argument")?;
        for help in [arg.get_help(), arg.get_long_help()] {
            let help = help.map(ToString::to_string).unwrap_or_default();
            for needle in ["Deprecated", "no effect", "0.6.0"] {
                assert!(help.contains(needle), "the help names `{needle}`:\n{help}");
            }
            assert!(
                !help.contains("may ask"),
                "the help still promises a request to the client's model:\n{help}"
            );
        }
        Ok(())
    }

    /// `--export-vcon`'s help names every value `capture_completeness.media`
    /// can take. It named four of the five, leaving out
    /// `withheld-by-redaction`, which a `--redact` export reports.
    #[cfg(feature = "vcon")]
    #[test]
    fn export_vcon_help_names_every_media_outcome() -> Result<(), TestError> {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "export_vcon")
            .ok_or("no --export-vcon argument")?;
        let help = arg
            .get_long_help()
            .or_else(|| arg.get_help())
            .map(ToString::to_string)
            .unwrap_or_default();
        for outcome in crate::output::vcon::MediaOutcome::ALL {
            assert!(
                help.contains(outcome.as_str()),
                "--export-vcon help does not name `{}`:\n{help}",
                outcome.as_str()
            );
        }
        Ok(())
    }

    // ── Help-heading placement (P2 item 1) ──────────────────────────────

    /// The HEP flags and the syslog / alert-json alert channels used to be
    /// mis-filed under the "MCP (Model Context Protocol)" help heading. HEP
    /// flags now live under a dedicated "HEP" heading; the alert channels under
    /// "Security" (alongside the other alert flags). None may remain under the
    /// MCP heading. Asserted via clap introspection.
    ///
    /// (Flag names are written here without the leading dashes on purpose: the
    /// `flag_coverage` gate treats a `--flag` token in any test text as a
    /// reference, and syslog is a deliberately-waived entry there.)
    #[test]
    fn hep_and_alert_flags_are_not_under_mcp_heading() -> Result<(), TestError> {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let heading_of = |long: &str| -> Option<String> {
            cmd.get_arguments()
                .find(|a| a.get_long() == Some(long))
                .and_then(|a| a.get_help_heading())
                .map(|h| h.to_string())
        };
        for long in [
            "hep-listen",
            "hep-send",
            "hep-id",
            "hep-auth",
            "hep-auth-file",
            "hep-auth-mode",
            "hep-parse",
            "hep-allow",
            "hep-rate-limit",
            "hep-rate-limit-per-peer",
        ] {
            assert_eq!(
                heading_of(long).as_deref(),
                Some("HEP"),
                "{long} must be grouped under the HEP heading, not MCP"
            );
        }
        for long in ["syslog", "alert-json"] {
            assert_eq!(
                heading_of(long).as_deref(),
                Some("Security"),
                "{long} is an alert channel and belongs under Security, not MCP"
            );
        }
        Ok(())
    }

    // ── Parse-time value validation (P2 item 2) ─────────────────────────

    /// `--color` rejects an out-of-set value at PARSE time rather than silently
    /// falling back to `auto` in the downstream match.
    #[test]
    fn fraud_destination_list_is_normalized() -> Result<(), TestError> {
        let cli = Cli::parse_from(["sipnab", "--fraud-destination", "do, GB ,,do,vg"]);
        assert_eq!(cli.fraud_destinations(), ["DO", "GB", "VG"]);
        let none = Cli::parse_from(["sipnab"]);
        assert!(
            none.fraud_destinations().is_empty(),
            "absent flag: an empty watch list"
        );
        Ok(())
    }

    #[test]
    fn max_capture_sources_flag_beats_config_beats_default() -> Result<(), TestError> {
        let mut config = crate::config::Config::default();
        let plain = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(
            plain.max_capture_sources(&config),
            crate::capture::packet::DEFAULT_MAX_CAPTURE_SOURCES,
            "no flag, no key: the default"
        );
        config.limits.max_capture_sources = Some(5_000);
        assert_eq!(
            plain.max_capture_sources(&config),
            5_000,
            "the key when there is no flag"
        );
        let flagged = Cli::try_parse_from(["sipnab", "--max-capture-sources", "7000"])?;
        assert_eq!(
            flagged.max_capture_sources(&config),
            7_000,
            "the flag over the key"
        );
        Ok(())
    }

    // ── engine selection: --rtpengine-engine and [relay] ────────────────

    fn engine_cli(args: &[&str]) -> Result<Cli, TestError> {
        Ok(Cli::try_parse_from(
            std::iter::once("sipnab").chain(args.iter().copied()),
        )?)
    }

    fn relay_config(toml_text: &str) -> Result<crate::config::Config, TestError> {
        Ok(toml::from_str(toml_text)?)
    }

    #[test]
    fn no_engine_rule_is_none_and_relay_control_alone_is_unchanged() -> Result<(), TestError> {
        let cli = engine_cli(&["--rtpengine-control", "192.0.2.1:2223"])?;
        assert!(
            cli.engine_selection(&crate::config::Config::default())?
                .is_none(),
            "no engine rule is none and relay control alone is unchanged"
        );
        Ok(())
    }

    #[test]
    fn engine_rows_from_flags_and_config_make_one_map() -> Result<(), TestError> {
        use crate::relay::engines::EngineRule;
        let cli = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-engine",
            "203.0.113.5 30000-39999 192.0.2.5:2223",
        ])?;
        let config =
            relay_config("[relay]\nengines = [\"203.0.113.5 40000-49999 192.0.2.6:2223\"]\n")?;
        let sel = cli.engine_selection(&config)?.ok_or("a rule")?;
        match &sel.rules.sdp {
            Some(EngineRule::Map(map)) => {
                let controls: Vec<String> =
                    map.rows().iter().map(|r| r.control.to_string()).collect();
                assert_eq!(
                    controls,
                    ["192.0.2.5:2223", "192.0.2.6:2223"],
                    "engine rows from flags and config make one map"
                );
            }
            other => return Err(format!("expected a map, got {other:?}").into()),
        }
        assert!(!sel.previous, "only --relay-previous-engine turns it on");
        Ok(())
    }

    #[test]
    fn trusting_sdp_takes_its_control_port() -> Result<(), TestError> {
        use crate::relay::engines::EngineRule;
        let cli = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-trust-sdp-address",
            "2223",
            "--relay-previous-engine",
        ])?;
        let sel = cli
            .engine_selection(&crate::config::Config::default())?
            .ok_or("a rule")?;
        assert_eq!(
            sel.rules.sdp,
            Some(EngineRule::TrustSdp { control_port: 2223 }),
            "trusting sdp takes its control port"
        );
        assert!(sel.previous, "trusting sdp takes its control port");
        assert!(
            engine_cli(&["--rtpengine-trust-sdp-address", "0"]).is_err(),
            "port 0 names no control port"
        );
        Ok(())
    }

    #[test]
    fn an_engine_rule_without_relay_control_is_refused() -> Result<(), TestError> {
        let cli = engine_cli(&[
            "--rtpengine-engine",
            "203.0.113.5 30000-39999 192.0.2.5:2223",
        ])?;
        match cli.engine_selection(&crate::config::Config::default()) {
            Err(crate::Error::CliValidation(why)) => {
                assert!(why.contains("--rtpengine-control"), "{why}");
            }
            other => return Err(format!("a command-line refusal, got {other:?}").into()),
        }
        let from_file = engine_cli(&[])?;
        let config =
            relay_config("[relay]\nengines = [\"203.0.113.5 30000-39999 192.0.2.5:2223\"]\n")?;
        assert!(
            matches!(
                from_file.engine_selection(&config),
                Err(crate::Error::ConfigInvalid(_))
            ),
            "a [relay] engines rule without --rtpengine-control is the file's"
        );
        Ok(())
    }

    #[test]
    fn a_map_beside_trusted_sdp_is_refused() -> Result<(), TestError> {
        let cli = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-trust-sdp-address",
            "2223",
        ])?;
        let config =
            relay_config("[relay]\nengines = [\"203.0.113.5 30000-39999 192.0.2.5:2223\"]\n")?;
        match cli.engine_selection(&config) {
            Err(crate::Error::CliValidation(why)) => {
                assert!(why.contains("--rtpengine-trust-sdp-address"), "{why}");
            }
            other => return Err(format!("a command-line refusal, got {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn a_bad_or_overlapping_config_row_is_refused_as_the_files() -> Result<(), TestError> {
        let cli = engine_cli(&["--rtpengine-control", "192.0.2.1:2223"])?;
        let bad =
            relay_config("[relay]\nengines = [\"203.0.113.5 39999-30000 192.0.2.5:2223\"]\n")?;
        match cli.engine_selection(&bad) {
            Err(crate::Error::ConfigInvalid(why)) => {
                assert!(why.starts_with("[relay] engines"), "{why}");
            }
            other => return Err(format!("a config refusal, got {other:?}").into()),
        }
        let flag_and_key = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-engine",
            "203.0.113.5 30000-40000 192.0.2.5:2223",
        ])?;
        let overlapping =
            relay_config("[relay]\nengines = [\"203.0.113.5 40000-49999 192.0.2.6:2223\"]\n")?;
        match flag_and_key.engine_selection(&overlapping) {
            Err(crate::Error::CliValidation(why)) => assert!(why.contains("overlap"), "{why}"),
            other => {
                return Err(format!("a command-line refusal (a flag row), got {other:?}").into());
            }
        }
        Ok(())
    }

    #[test]
    fn the_previous_engine_option_without_a_rule_is_refused() -> Result<(), TestError> {
        let cli = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--relay-previous-engine",
        ])?;
        match cli.engine_selection(&crate::config::Config::default()) {
            Err(crate::Error::CliValidation(why)) => {
                assert!(why.contains("--relay-previous-engine"), "{why}");
            }
            other => return Err(format!("a command-line refusal, got {other:?}").into()),
        }
        Ok(())
    }

    /// The exported flag names are flags this program parses, so a message
    /// that names one names a flag the operator can set.
    #[test]
    fn the_exported_relay_flag_names_are_real_flags() {
        use clap::CommandFactory as _;
        let longs: Vec<String> = Cli::command()
            .get_arguments()
            .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
            .collect();
        for flag in [RELAY_CONTROL_FLAG, RELAY_NG_ENGINE_FLAG] {
            assert!(longs.iter().any(|l| l == flag), "{flag} is not a flag");
        }
    }

    /// The port captured `ng` requests are read on is the port of
    /// `--rtpengine-control`, written as every surface parses it: an address
    /// and port. Anything else gives no port, so nothing captured is read.
    #[test]
    fn the_ng_control_port_is_the_port_of_the_control_address() -> Result<(), TestError> {
        let port = |args: &[&str]| -> Result<Option<u16>, TestError> {
            Ok(engine_cli(args)?.rtpengine_control_port())
        };
        assert_eq!(
            port(&["--rtpengine-control", "192.0.2.5:2223"])?,
            Some(2223),
            "an IPv4 address and port"
        );
        assert_eq!(
            port(&["--rtpengine-control", "[2001:db8::5]:2224"])?,
            Some(2224),
            "an IPv6 address and port"
        );
        assert_eq!(
            port(&["--rtpengine-control", "relay-without-a-port"])?,
            None,
            "not an address and port"
        );
        assert_eq!(port(&[])?, None, "no control address");
        Ok(())
    }

    #[test]
    fn ng_engine_rows_from_flags_and_config_make_one_map() -> Result<(), TestError> {
        let cli = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-ng-engine",
            "2001 192.0.2.5:2223",
        ])?;
        let config = relay_config("[relay]\nng_engines = [\"2002 -> 192.0.2.6:2223\"]\n")?;
        let sel = cli.engine_selection(&config)?.ok_or("a rule")?;
        let rows: Vec<String> = sel
            .rules
            .ng
            .rows()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            rows,
            ["2001 192.0.2.5:2223", "2002 192.0.2.6:2223"],
            "ng engine rows from flags and config make one map"
        );
        assert_eq!(sel.rules.sdp, None, "no SDP rule was given");
        Ok(())
    }

    #[test]
    fn ng_engine_rows_sit_beside_an_sdp_map_and_name_a_previous_engine() -> Result<(), TestError> {
        let cli = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-ng-engine",
            "192.0.2.7:2223",
            "--rtpengine-engine",
            "203.0.113.5 30000-39999 192.0.2.5:2223",
        ])?;
        let sel = cli
            .engine_selection(&crate::config::Config::default())?
            .ok_or("a rule")?;
        assert!(sel.rules.sdp.is_some(), "the SDP map is kept");
        assert_eq!(sel.rules.ng.rows().len(), 1, "beside the ng engine row");
        let previous = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-ng-engine",
            "2001 192.0.2.5:2223",
            "--relay-previous-engine",
        ])?;
        assert!(
            previous
                .engine_selection(&crate::config::Config::default())?
                .is_some_and(|s| s.previous),
            "ng engine rows alone can name a previous engine"
        );
        Ok(())
    }

    /// A row that gives a bare address, on the command line or in the config
    /// file, takes the port of `--rtpengine-control`, which every engine
    /// shares because captured requests are read only on that port. A bare
    /// address and the same address with that port are one engine.
    #[test]
    fn a_bare_ng_engine_address_takes_the_control_port() -> Result<(), TestError> {
        let cli = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-ng-engine",
            "192.0.2.6",
            "--rtpengine-ng-engine",
            "2001 2001:db8::5",
        ])?;
        let config = relay_config("[relay]\nng_engines = [\"2002 -> 192.0.2.7\"]\n")?;
        let sel = cli.engine_selection(&config)?.ok_or("a rule")?;
        let rows: Vec<String> = sel
            .rules
            .ng
            .rows()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            rows,
            [
                "192.0.2.6:2223",
                "2001 [2001:db8::5]:2223",
                "2002 192.0.2.7:2223"
            ],
            "each bare address takes the control port"
        );
        let twice = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-ng-engine",
            "192.0.2.6",
            "--rtpengine-ng-engine",
            "192.0.2.6:2223",
        ])?;
        match twice.engine_selection(&crate::config::Config::default()) {
            Err(crate::Error::CliValidation(why)) => {
                assert!(why.contains("both name listen-ng 192.0.2.6:2223"), "{why}");
            }
            other => return Err(format!("a command-line refusal, got {other:?}").into()),
        }
        Ok(())
    }

    #[test]
    fn a_bad_duplicate_or_unanchored_ng_engine_row_is_refused() -> Result<(), TestError> {
        let alone = engine_cli(&["--rtpengine-ng-engine", "2001 192.0.2.5:2223"])?;
        match alone.engine_selection(&crate::config::Config::default()) {
            Err(crate::Error::CliValidation(why)) => {
                assert!(
                    why.starts_with(
                        "--rtpengine-ng-engine (or [relay] ng_engines) needs --rtpengine-control"
                    ),
                    "{why}"
                );
            }
            other => return Err(format!("a command-line refusal, got {other:?}").into()),
        }
        let cli = engine_cli(&["--rtpengine-control", "192.0.2.1:2223"])?;
        let bad = relay_config("[relay]\nng_engines = [\"two 192.0.2.5:2223\"]\n")?;
        match cli.engine_selection(&bad) {
            Err(crate::Error::ConfigInvalid(why)) => {
                assert!(why.starts_with("[relay] ng_engines"), "{why}");
            }
            other => return Err(format!("a config refusal, got {other:?}").into()),
        }
        let flagged = engine_cli(&[
            "--rtpengine-control",
            "192.0.2.1:2223",
            "--rtpengine-ng-engine",
            "2001 192.0.2.5:2223",
        ])?;
        let again = relay_config("[relay]\nng_engines = [\"2001 192.0.2.6:2223\"]\n")?;
        match flagged.engine_selection(&again) {
            Err(crate::Error::CliValidation(why)) => {
                assert!(why.contains("both name homer-id 2001"), "{why}");
            }
            other => return Err(format!("a command-line refusal, got {other:?}").into()),
        }
        assert!(
            engine_cli(&["--rtpengine-ng-engine", "2001 192.0.2.5:0"]).is_err(),
            "an explicit port 0 is refused as the flag is parsed"
        );
        Ok(())
    }

    #[test]
    fn mcp_tools_flag_beats_config_beats_full() -> Result<(), TestError> {
        use crate::mcp_profile::ToolSelection;
        let mut config = crate::config::Config::default();
        let plain = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(plain.mcp_tool_selection(&config), Ok(ToolSelection::Full));
        config.mcp.tools = Some(vec!["relay".into()]);
        let sel = plain.mcp_tool_selection(&config)?;
        assert_eq!(sel.asked(), vec!["relay".to_string()]);
        assert!(sel.keeps("query_relay") && !sel.keeps("get_dialog"));
        let flagged = Cli::try_parse_from(["sipnab", "--mcp-tools", "core,get_sdp_timeline"])?;
        let sel = flagged.mcp_tool_selection(&config)?;
        assert!(sel.keeps("get_dialog") && sel.keeps("get_sdp_timeline"));
        assert!(
            !sel.keeps("query_relay"),
            "the flag replaces the config list"
        );
        Ok(())
    }

    #[test]
    fn mcp_tools_flag_can_name_a_config_bundle() -> Result<(), TestError> {
        let mut config = crate::config::Config::default();
        config
            .mcp
            .bundles
            .insert("voice".into(), vec!["media".into(), "rtp_stats".into()]);
        let cli = Cli::try_parse_from(["sipnab", "--mcp-tools", "voice"])?;
        let sel = cli.mcp_tool_selection(&config)?;
        assert!(sel.keeps("export_audio") && sel.keeps("rtp_stats"));
        Ok(())
    }

    #[test]
    fn mcp_tools_flag_refuses_unknown_and_empty_names_naming_the_flag() -> Result<(), TestError> {
        let config = crate::config::Config::default();
        for bad in ["minimal", "core,,relay", "", "core,Relay"] {
            let cli = Cli::try_parse_from(["sipnab", "--mcp-tools", bad])?;
            let e = cli.mcp_tool_selection(&config).err().ok_or(bad)?;
            assert!(e.contains("--mcp-tools"), "{bad}: {e}");
        }
        let mut config = crate::config::Config::default();
        config.mcp.tools = Some(vec!["nope".into()]);
        let plain = Cli::try_parse_from(["sipnab"])?;
        let e = plain.mcp_tool_selection(&config).err().ok_or("config")?;
        assert!(e.contains("[mcp] tools"), "{e}");
        Ok(())
    }

    /// CONSOLE-FLAG-WITHOUT-API: the flag without `--api` is found; the flag
    /// set to false, the flag beside `--api`, and no flag are not.
    #[test]
    fn the_console_flag_without_the_api_is_found() -> Result<(), TestError> {
        let cases: [(&[&str], bool); 7] = [
            (&[], false),
            (&["--api-console"], true),
            (&["--api-console=true"], true),
            (&["--api-console=false"], false),
            (&["--api", "127.0.0.1:0"], false),
            (&["--api", "127.0.0.1:0", "--api-console"], false),
            (&["--api", "127.0.0.1:0", "--api-console=false"], false),
        ];
        for (args, want) in cases {
            let cli = Cli::try_parse_from(["sipnab"].iter().chain(args))?;
            assert_eq!(cli.console_flag_without_api(), want, "{args:?}");
        }
        Ok(())
    }

    /// The other listeners do not stand in for the REST API: the console is
    /// served by `--api` alone.
    #[test]
    fn no_other_listener_serves_the_console() -> Result<(), TestError> {
        for other in [
            &["--metrics", "127.0.0.1:0"][..],
            &["--mcp"],
            &["--mcp", "--mcp-transport", "http"],
            &["--api-key", "k"],
            &["--api-allowed-host", "console.example.com"],
        ] {
            let cli = Cli::try_parse_from(["sipnab", "--api-console"].iter().chain(other))?;
            assert!(cli.console_flag_without_api(), "{other:?}");
        }
        Ok(())
    }

    /// `--api-console` is off by default, `[api] console` turns it on, and
    /// the flag wins over the key in both directions.
    #[test]
    fn api_console_default_off_config_then_flag() -> Result<(), TestError> {
        let mut config = crate::config::Config::default();
        let plain = Cli::try_parse_from(["sipnab"])?;
        assert!(!plain.api_console(&config), "off by default");
        config.api.console = Some(true);
        assert!(plain.api_console(&config), "the key turns it on");
        let off = Cli::try_parse_from(["sipnab", "--api-console=false"])?;
        assert!(!off.api_console(&config), "the flag turns it off");
        let on = Cli::try_parse_from(["sipnab", "--api-console"])?;
        assert!(
            on.api_console(&crate::config::Config::default()),
            "the bare flag turns it on"
        );
        assert!(
            Cli::try_parse_from(["sipnab", "--api-console=maybe"]).is_err(),
            "a value that is not a boolean is refused"
        );
        Ok(())
    }

    /// `--metrics-allowed-host` replaces `[metrics] allowed_hosts`; with
    /// neither, there are no additions.
    #[test]
    fn metrics_allowed_hosts_none_then_config_then_flag() -> Result<(), TestError> {
        let mut config = crate::config::Config::default();
        let plain = Cli::try_parse_from(["sipnab", "--metrics", "127.0.0.1:0"])?;
        assert!(
            plain.metrics_allowed_hosts(&config).is_empty(),
            "none by default"
        );
        config.metrics.allowed_hosts = Some(vec!["cfg.example".into()]);
        assert_eq!(
            plain.metrics_allowed_hosts(&config),
            vec!["cfg.example".to_string()],
            "the key applies without the flag"
        );
        let flagged = Cli::try_parse_from([
            "sipnab",
            "--metrics",
            "127.0.0.1:0",
            "--metrics-allowed-host",
            "prom.example",
        ])?;
        assert_eq!(
            flagged.metrics_allowed_hosts(&config),
            vec!["prom.example".to_string()],
            "the flag replaces the key's list"
        );
        Ok(())
    }

    /// `--api-allowed-host` is repeatable and replaces `[api] allowed_hosts`;
    /// with neither, there are no additions.
    #[test]
    fn api_allowed_hosts_none_then_config_then_flag() -> Result<(), TestError> {
        let mut config = crate::config::Config::default();
        let plain = Cli::try_parse_from(["sipnab"])?;
        assert!(
            plain.api_allowed_hosts(&config).is_empty(),
            "none by default"
        );
        config.api.allowed_hosts = Some(vec!["cfg.example".into()]);
        assert_eq!(
            plain.api_allowed_hosts(&config),
            vec!["cfg.example".to_string()]
        );
        let flagged = Cli::try_parse_from([
            "sipnab",
            "--api-allowed-host",
            "proxy.example",
            "--api-allowed-host",
            "*",
        ])?;
        assert_eq!(
            flagged.api_allowed_hosts(&config),
            vec!["proxy.example".to_string(), "*".to_string()],
            "the flag replaces the config list"
        );
        Ok(())
    }

    /// Each refusal of [`client_auth_problem`], with the exact text the
    /// how-to quotes, and the settings it accepts.
    #[test]
    fn client_auth_problem_refuses_each_contradiction() {
        use crate::config::{ClientAuthMode, ClientCertAuth};
        let with = |ca: Option<&str>, mode: Option<ClientAuthMode>| ClientCertAuth {
            ca: ca.map(String::from),
            mode,
        };
        let labels = API_CLIENT_AUTH_LABELS;
        for mode in [ClientAuthMode::Optional, ClientAuthMode::Required] {
            assert_eq!(
                client_auth_problem(labels, &with(None, Some(mode)), true)
                    .err()
                    .as_deref(),
                Some(
                    format!(
                        "--api-tls-client-auth {} needs --api-tls-client-ca: name the CA \
                         that issues the client certificates",
                        mode.name()
                    )
                    .as_str()
                ),
                "a mode that asks for certificates needs a CA to check them against"
            );
        }
        for mode in [
            None,
            Some(ClientAuthMode::Optional),
            Some(ClientAuthMode::Required),
        ] {
            assert_eq!(
                client_auth_problem(labels, &with(Some("ca.pem"), mode), false)
                    .err()
                    .as_deref(),
                Some(
                    "--api-tls-client-ca ca.pem needs --api-tls-cert and --api-tls-key: \
                     a client certificate is asked for only in a TLS handshake"
                ),
                "{mode:?}"
            );
        }
        for (ca, mode, tls) in [
            (None, None, false),
            (None, None, true),
            (None, Some(ClientAuthMode::Off), false),
            (Some("ca.pem"), None, true),
            // `off` wins over a client CA, so a command line can turn off
            // what the config file asks for.
            (Some("ca.pem"), Some(ClientAuthMode::Off), true),
            (Some("ca.pem"), Some(ClientAuthMode::Off), false),
            (Some("ca.pem"), Some(ClientAuthMode::Optional), true),
            (Some("ca.pem"), Some(ClientAuthMode::Required), true),
        ] {
            assert_eq!(
                client_auth_problem(labels, &with(ca, mode), tls),
                Ok(()),
                "{ca:?} {mode:?} tls={tls}"
            );
        }
    }

    /// A CA alone means `required`; no CA and no mode means `off`; a mode
    /// that was set is the mode.
    #[test]
    fn the_client_auth_mode_defaults_from_the_ca() {
        use crate::config::ClientAuthMode::{self, Off, Optional, Required};
        assert_eq!(
            ClientAuthMode::effective(None, true),
            Required,
            "a CA alone means required"
        );
        assert_eq!(
            ClientAuthMode::effective(None, false),
            Off,
            "no CA and no mode means off, the behavior before this setting existed"
        );
        for mode in [Off, Optional, Required] {
            assert_eq!(
                ClientAuthMode::effective(Some(mode), true),
                mode,
                "a mode that was set is the mode, CA or not"
            );
        }
    }

    /// The client-certificate settings resolve flag over key, each on its
    /// own, for both listeners; and the startup check names the config key
    /// when the problem came from the file.
    #[test]
    fn client_auth_settings_resolve_flag_then_config() -> Result<(), TestError> {
        use crate::config::ClientAuthMode;
        let mut config = crate::config::Config::default();
        config.api.tls_client_ca = Some("file-ca.pem".into());
        config.api.tls_client_auth = Some(ClientAuthMode::Optional);
        config.mcp.tls_client_ca = Some("mcp-ca.pem".into());
        let plain = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(
            plain.api_client_auth(&config).ca.as_deref(),
            Some("file-ca.pem"),
            "with no flag, [api] tls_client_ca is the CA"
        );
        assert_eq!(
            plain.api_client_auth(&config).mode,
            Some(ClientAuthMode::Optional),
            "with no flag, [api] tls_client_auth is the mode"
        );
        assert_eq!(
            plain.mcp_client_auth(&config).ca.as_deref(),
            Some("mcp-ca.pem"),
            "with no flag, [mcp] tls_client_ca is the CA"
        );
        assert_eq!(
            plain.mcp_client_auth(&config).mode,
            None,
            "an unset [mcp] tls_client_auth stays unset, so the CA decides it"
        );
        let flagged = Cli::try_parse_from([
            "sipnab",
            "--api-tls-client-auth",
            "required",
            "--mcp-tls-client-ca",
            "flag-ca.pem",
            "--mcp-tls-client-auth",
            "optional",
        ])?;
        assert_eq!(
            flagged.api_client_auth(&config).ca.as_deref(),
            Some("file-ca.pem"),
            "the key still supplies the CA when only the mode flag is given"
        );
        assert_eq!(
            flagged.api_client_auth(&config).mode,
            Some(ClientAuthMode::Required),
            "the mode flag replaces the key"
        );
        assert_eq!(
            flagged.mcp_client_auth(&config).ca.as_deref(),
            Some("flag-ca.pem"),
            "the CA flag replaces the key"
        );
        assert_eq!(
            flagged.mcp_client_auth(&config).mode,
            Some(ClientAuthMode::Optional),
            "the mode flag sets the MCP mode"
        );

        // No server certificate: the file's client CA is refused by its key.
        let (origin, problem) = plain
            .tls_settings_refusal(&config)
            .ok_or("a client CA without a server certificate is refused")?;
        assert_eq!(
            origin,
            crate::settings::Origin::ConfigFile,
            "the problem came from the config file, so its exit code is 1"
        );
        assert!(
            problem.starts_with(
                "--api-tls-client-ca (or [api] tls_client_ca) file-ca.pem needs \
                 --api-tls-cert (or [api] tls_cert) and --api-tls-key (or [api] tls_key)"
            ),
            "{problem}"
        );
        Ok(())
    }

    /// Each listener's certificate and key: none by default, then the
    /// `[section]` keys, then the flags, each flag replacing its own key.
    #[test]
    fn listener_tls_files_none_then_config_then_flag() -> Result<(), TestError> {
        type Resolve = fn(&Cli, &crate::config::Config) -> (Option<String>, Option<String>);
        type SetKeys = fn(&mut crate::config::Config, &str, &str);
        let cases: [(&str, Resolve, SetKeys); 3] = [
            ("api", Cli::api_tls_files, |c, a, b| {
                c.api.tls_cert = Some(a.into());
                c.api.tls_key = Some(b.into());
            }),
            ("mcp", Cli::mcp_tls_files, |c, a, b| {
                c.mcp.tls_cert = Some(a.into());
                c.mcp.tls_key = Some(b.into());
            }),
            ("metrics", Cli::metrics_tls_files, |c, a, b| {
                c.metrics.tls_cert = Some(a.into());
                c.metrics.tls_key = Some(b.into());
            }),
        ];
        for (surface, resolve, set) in cases {
            let mut config = crate::config::Config::default();
            let plain = Cli::try_parse_from(["sipnab"])?;
            assert_eq!(
                resolve(&plain, &config),
                (None, None),
                "{surface}: none by default"
            );
            set(&mut config, "file.pem", "file.key");
            assert_eq!(
                resolve(&plain, &config),
                (Some("file.pem".into()), Some("file.key".into())),
                "{surface}: the keys apply with no flag"
            );
            let first_flag = format!("--{surface}-tls-cert");
            let mut argv = vec!["sipnab", first_flag.as_str(), "flag.pem"];
            match surface {
                "metrics" => argv.extend(["--metrics", "127.0.0.1:0"]),
                "mcp" => argv.extend(["--mcp", "--mcp-transport", "http"]),
                _ => {}
            }
            let flagged = Cli::try_parse_from(&argv)?;
            assert_eq!(
                resolve(&flagged, &config),
                (Some("flag.pem".into()), Some("file.key".into())),
                "{surface}: the flag replaces its own key and leaves the other"
            );
        }
        Ok(())
    }

    /// The HEP sender's trust is ONE setting: a command line naming either
    /// `--hep-tls-ca` or `--hep-tls-extra-ca` replaces whatever the file says
    /// about trust, so a file's `tls_ca` cannot combine with a flag's extra
    /// CA into a contradiction.
    #[test]
    fn hep_tls_trust_resolves_as_one_setting() -> Result<(), TestError> {
        use std::path::PathBuf;
        let mut config = crate::config::Config::default();
        let plain = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(plain.hep_tls_trust(&config), (None, None));
        config.hep.tls_ca = Some(PathBuf::from("file-ca.pem"));
        assert_eq!(
            plain.hep_tls_trust(&config),
            (Some(PathBuf::from("file-ca.pem")), None),
            "the file's choice applies with no flag"
        );
        let extra = Cli::try_parse_from([
            "sipnab",
            "-H",
            "127.0.0.1:9060",
            "--hep-send-transport",
            "tls",
            "--hep-tls-extra-ca",
            "flag-extra.pem",
        ])?;
        assert_eq!(
            extra.hep_tls_trust(&config),
            (None, Some(PathBuf::from("flag-extra.pem"))),
            "the flag's choice replaces the file's, both halves"
        );
        Ok(())
    }

    /// The HEP listener's pair resolves key by key, like the other listeners.
    #[test]
    fn hep_tls_listener_files_none_then_config_then_flag() -> Result<(), TestError> {
        use std::path::PathBuf;
        let mut config = crate::config::Config::default();
        let plain = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(plain.hep_tls_files(&config), (None, None));
        config.hep.tls_cert = Some(PathBuf::from("file.pem"));
        config.hep.tls_key = Some(PathBuf::from("file.key"));
        let flagged = Cli::try_parse_from([
            "sipnab",
            "--hep-listen",
            "127.0.0.1:9060",
            "--hep-listen-transport",
            "tls",
            "--hep-tls-cert",
            "flag.pem",
        ])?;
        assert_eq!(
            flagged.hep_tls_files(&config),
            (
                Some(PathBuf::from("flag.pem")),
                Some(PathBuf::from("file.key"))
            )
        );
        Ok(())
    }

    /// The pairing rules run on the RESOLVED values, so a half from the
    /// command line and a half from the file make a pair, and a half alone
    /// from either is refused naming both its flag and its key.
    #[test]
    fn the_tls_pairing_rules_see_both_sources() -> Result<(), TestError> {
        use std::path::PathBuf;
        let mcp_http = ["sipnab", "--mcp", "--mcp-transport", "http"];

        let mut config = crate::config::Config::default();
        config.mcp.tls_key = Some("file.key".into());
        let mut argv = mcp_http.to_vec();
        argv.extend(["--mcp-tls-cert", "flag.pem"]);
        let cli = Cli::try_parse_from(&argv)?;
        assert_eq!(
            cli.tls_settings_problem(&config),
            None,
            "flag + key make a pair"
        );

        let mut config = crate::config::Config::default();
        config.metrics.tls_cert = Some("file.pem".into());
        let cli = Cli::try_parse_from(["sipnab", "--metrics", "127.0.0.1:0"])?;
        let problem = cli
            .tls_settings_problem(&config)
            .ok_or("a certificate with no key from either source")?;
        assert!(
            problem.contains("[metrics] tls_cert")
                && problem.contains("--metrics-tls-key")
                && problem.contains("[metrics] tls_key"),
            "names the half given and both ways to give the other: {problem}"
        );

        let mut config = crate::config::Config::default();
        config.api.tls_key = Some("file.key".into());
        let cli = Cli::try_parse_from(["sipnab"])?;
        let problem = cli
            .tls_settings_problem(&config)
            .ok_or("an API key alone")?;
        assert!(problem.contains("--api-tls-cert"), "{problem}");

        let mut config = crate::config::Config::default();
        config.hep.tls_ca = Some(PathBuf::from("a.pem"));
        config.hep.tls_extra_ca = Some(PathBuf::from("b.pem"));
        let problem = cli
            .tls_settings_problem(&config)
            .ok_or("replace and add at once")?;
        assert!(
            problem.contains("[hep] tls_ca") && problem.contains("[hep] tls_extra_ca"),
            "{problem}"
        );

        let listener = [
            "sipnab",
            "--hep-listen",
            "127.0.0.1:9060",
            "--hep-listen-transport",
            "tls",
        ];
        let cli = Cli::try_parse_from(listener)?;
        let problem = cli
            .tls_settings_problem(&crate::config::Config::default())
            .ok_or("a TLS listener with nothing to present")?;
        assert!(
            problem.contains("--hep-tls-cert") && problem.contains("[hep] tls_cert"),
            "{problem}"
        );
        let mut config = crate::config::Config::default();
        config.hep.tls_cert = Some(PathBuf::from("c.pem"));
        config.hep.tls_key = Some(PathBuf::from("k.pem"));
        assert_eq!(
            cli.tls_settings_problem(&config),
            None,
            "the file's pair is enough for a TLS listener"
        );
        Ok(())
    }

    #[test]
    fn mcp_output_schemas_default_off_config_then_flag() -> Result<(), TestError> {
        let mut config = crate::config::Config::default();
        let plain = Cli::try_parse_from(["sipnab"])?;
        assert!(!plain.mcp_output_schemas(&config), "off by default");
        config.mcp.output_schemas = Some(true);
        assert!(plain.mcp_output_schemas(&config), "the key turns them on");
        let off = Cli::try_parse_from(["sipnab", "--mcp-output-schemas=false"])?;
        assert!(
            !off.mcp_output_schemas(&config),
            "the flag turns them off again"
        );
        let on = Cli::try_parse_from(["sipnab", "--mcp-output-schemas"])?;
        assert!(on.mcp_output_schemas(&crate::config::Config::default()));
        assert!(Cli::try_parse_from(["sipnab", "--mcp-output-schemas=maybe"]).is_err());
        Ok(())
    }

    #[test]
    fn max_capture_sources_flag_accepts_positive_integers_only() -> Result<(), TestError> {
        for bad in ["0", "-1", "many", "1.5", "", "99999999999999999999999"] {
            assert!(
                Cli::try_parse_from(["sipnab", "--max-capture-sources", bad]).is_err(),
                "--max-capture-sources {bad:?} must be refused"
            );
        }
        for good in ["1", "65536", "18446744073709551615"] {
            assert!(
                Cli::try_parse_from(["sipnab", "--max-capture-sources", good]).is_ok(),
                "--max-capture-sources {good} must be accepted"
            );
        }
        assert!(
            Cli::try_parse_from(["sipnab", "--max-capture-sources"]).is_err(),
            "the flag needs a value"
        );
        Ok(())
    }

    #[test]
    fn color_rejects_unknown_value_at_parse_time() -> Result<(), TestError> {
        let err = Cli::try_parse_from(["sipnab", "--color", "bogus"])
            .err()
            .ok_or("an unknown --color value must be rejected at parse time")?;
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
        Ok(())
    }

    /// Every documented `--color` value still parses and round-trips.
    #[test]
    fn color_accepts_documented_values() -> Result<(), TestError> {
        for v in ["auto", "always", "never"] {
            let cli = Cli::try_parse_from(["sipnab", "--color", v])
                .map_err(|e| format!("--color {v} must parse: {e}"))?;
            let cfg = crate::config::Config::default();
            assert_eq!(cli.color_mode(&cfg), v, "an explicit --color must win");
        }
        Ok(())
    }

    /// With no flag and no config key, the resolved color mode is `auto`.
    ///
    /// Asserts the RESOLVER, not the field. `cli.output_args.color == "auto"` was the old
    /// assertion and it passed for the wrong reason: clap filled the field
    /// from a `default_value`, which is precisely what made `[display] color`
    /// unreachable. A test that reads the field cannot tell a working key from
    /// a dead one.
    #[test]
    fn color_default_is_auto() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab"])?;
        let cfg = crate::config::Config::default();
        assert_eq!(
            cli.output_args.color, None,
            "no flag given, so the field stays empty"
        );
        assert_eq!(cli.color_mode(&cfg), "auto");
        Ok(())
    }

    /// `[display] color` is honored when the flag is absent, and loses to it
    /// when present. This is the wiring the old field-assertion could not see.
    #[test]
    fn config_color_is_reachable_and_the_flag_still_wins() -> Result<(), TestError> {
        let mut cfg = crate::config::Config::default();
        cfg.display.color = Some("always".to_string());

        let cli = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(
            cli.color_mode(&cfg),
            "always",
            "[display] color must reach the run when no --color is given"
        );

        let cli = Cli::try_parse_from(["sipnab", "--color", "never"])?;
        assert_eq!(
            cli.color_mode(&cfg),
            "never",
            "--color must beat the config key"
        );
        Ok(())
    }

    /// `[security] kill_rate_limit` reaches the resolver, and
    /// `--kill-rate-limit` beats it.
    ///
    /// That the resolved number actually bounds what goes on the wire is
    /// asserted separately, against the worker's own ledger, in
    /// `app::batch::tests::the_configured_kill_rate_limit_bounds_what_the_worker_sends`
    /// — a resolver test alone would pass against a caller that never asked.
    #[test]
    fn config_kill_rate_limit_is_reachable_and_the_flag_still_wins() -> Result<(), TestError> {
        let mut cfg = crate::config::Config::default();
        cfg.security.kill_rate_limit = Some(7);
        let cli = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(
            cli.kill_rate_limit(&cfg),
            7,
            "[security] kill_rate_limit must reach the run when no flag is given"
        );
        let cli = Cli::try_parse_from(["sipnab", "--kill-rate-limit", "3"])?;
        assert_eq!(
            cli.kill_rate_limit(&cfg),
            3,
            "--kill-rate-limit must beat [security] kill_rate_limit"
        );
        assert_eq!(
            Cli::try_parse_from(["sipnab"])?.kill_rate_limit(&crate::config::Config::default()),
            Cli::DEFAULT_KILL_RATE_LIMIT
        );
        Ok(())
    }

    /// The same, for `[security] findings_history`.
    ///
    /// The effect — that the resolved depth bounds what the findings buffer
    /// retains — is asserted in
    /// `app::batch::tests::the_configured_findings_history_bounds_what_is_retained`.
    #[test]
    fn config_findings_history_is_reachable_and_the_flag_still_wins() -> Result<(), TestError> {
        let mut cfg = crate::config::Config::default();
        cfg.security.findings_history = Some(25);
        let cli = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(cli.findings_history(&cfg), 25);
        let cli = Cli::try_parse_from(["sipnab", "--findings-history", "5"])?;
        assert_eq!(
            cli.findings_history(&cfg),
            5,
            "--findings-history must beat [security] findings_history"
        );
        // Zero is a real setting — keep nothing — not "unset".
        let cli = Cli::try_parse_from(["sipnab", "--findings-history", "0"])?;
        assert_eq!(cli.findings_history(&cfg), 0);
        Ok(())
    }

    /// The same, for `[security] kill_response`.
    #[test]
    fn config_kill_response_is_reachable_and_the_flag_still_wins() -> Result<(), TestError> {
        let mut cfg = crate::config::Config::default();
        cfg.security.kill_response = Some(486);

        let cli = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(
            cli.kill_response_code(&cfg),
            486,
            "[security] kill_response must reach the run when no flag is given"
        );

        let cli = Cli::try_parse_from(["sipnab", "--kill-response", "603"])?;
        assert_eq!(
            cli.kill_response_code(&cfg),
            603,
            "the flag must beat the key"
        );

        let cli = Cli::try_parse_from(["sipnab"])?;
        assert_eq!(
            cli.kill_response_code(&crate::config::Config::default()),
            Cli::DEFAULT_KILL_RESPONSE,
            "neither given: the named default, not a clap-filled field"
        );
        Ok(())
    }

    /// `--mcp-transport` rejects an unknown transport at parse time — the old
    /// free-text String let a typo pass parse and only fail (or be silently
    /// ignored) later, and only when `--mcp` was also set.
    #[test]
    fn mcp_transport_rejects_unknown_value_at_parse_time() -> Result<(), TestError> {
        let err = Cli::try_parse_from(["sipnab", "--mcp-transport", "carrier-pigeon"])
            .err()
            .ok_or("an unknown --mcp-transport must be rejected at parse time")?;
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
        Ok(())
    }

    /// Both documented transports still parse, each into its own variant,
    /// and no flag at all is stdio.
    ///
    /// The transport used to be a `String` that clap restricted to the two
    /// values, with a second check in `validate` and a third arm in
    /// `start_servers` for any other value. clap refused every other value
    /// first, so neither later message could print. As an enum there is one
    /// rule, and no other value can be built.
    #[test]
    fn mcp_transport_accepts_documented_values() -> Result<(), TestError> {
        for (v, want) in [("stdio", McpTransport::Stdio), ("http", McpTransport::Http)] {
            let cli = Cli::try_parse_from(["sipnab", "--mcp-transport", v])
                .map_err(|e| format!("--mcp-transport {v} must parse: {e}"))?;
            assert_eq!(cli.mcp_args.mcp_transport, want);
        }
        let bare = Cli::try_parse_from(["sipnab"]).map_err(|e| format!("bare: {e}"))?;
        assert_eq!(bare.mcp_args.mcp_transport, McpTransport::Stdio);
        Ok(())
    }

    /// The pcap-export-mode flag constrains its accepted values at parse time.
    /// Asserted via clap introspection of the arg's possible values (by the
    /// arg's long name, not by passing the flag on a parse line) so the flag
    /// stays where the `flag_coverage` gate's waiver list has it.
    #[test]
    fn pcap_export_mode_possible_values_are_constrained() -> Result<(), TestError> {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_long() == Some("pcap-export-mode"))
            .ok_or("pcap-export-mode arg exists")?;
        let vals: Vec<String> = arg
            .get_possible_values()
            .iter()
            .map(|pv| pv.get_name().to_string())
            .collect();
        let modes: Vec<&str> = crate::capture::PcapExportMode::ALL
            .iter()
            .map(|m| m.name())
            .collect();
        assert_eq!(
            vals, modes,
            "the flag accepts exactly the modes the writer knows"
        );
        Ok(())
    }

    /// A set secret file wins over the inline value and is whitespace-trimmed.
    #[test]
    fn resolve_secret_prefers_file_over_inline() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("secret");
        crate::test_utils::write_private(&path, "  file-secret\n")?;
        let got = resolve_file_or_inline_secret(Some("inline"), Some(&path), "--x")?;
        assert_eq!(
            got.as_deref(),
            Some("file-secret"),
            "file wins and is trimmed"
        );
        Ok(())
    }

    /// With no file set, the inline secret is returned as-is.
    #[test]
    fn resolve_secret_falls_back_to_inline() -> Result<(), TestError> {
        let got = resolve_file_or_inline_secret(Some("inline"), None, "--x")?;
        assert_eq!(got.as_deref(), Some("inline"));
        Ok(())
    }

    /// Neither source set resolves to `Ok(None)` (no secret configured).
    #[test]
    fn resolve_secret_none_when_neither_set() -> Result<(), TestError> {
        let got = resolve_file_or_inline_secret(None, None, "--x")?;
        assert_eq!(got, None);
        Ok(())
    }

    /// A whitespace-only secret file errors loudly, naming the flag.
    #[test]
    fn resolve_secret_empty_file_is_error() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("empty");
        std::fs::write(&path, "   \n")?;
        let err = resolve_file_or_inline_secret(None, Some(&path), "--x")
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(err.contains("--x"), "error names the flag, got: {err}");
        assert!(
            err.contains("empty"),
            "error explains emptiness, got: {err}"
        );
        Ok(())
    }

    /// An empty inline secret is refused, exactly as an empty file is.
    ///
    /// `--hep-auth ""` must not resolve to `Some("")`: that is worse than
    /// no secret at all. It satisfies the bind policy, so a non-loopback
    /// listener is permitted on the strength of "authentication is
    /// configured" — and then `hep_auth_ok` compares the empty expected value
    /// against an empty presented one and returns true, so any peer that sends
    /// an empty auth chunk is authenticated. The operator believes the
    /// listener is guarded. It admits anyone who asks.
    ///
    /// The file path has always refused this. The two sources are one rule.
    #[test]
    fn an_empty_inline_secret_is_refused_like_an_empty_file() -> Result<(), TestError> {
        let err = resolve_file_or_inline_secret(Some(""), None, "--hep-auth")
            .err()
            .ok_or("an empty inline secret must be refused")?;
        assert!(
            err.contains("--hep-auth"),
            "the refusal names the flag the operator set: {err}"
        );
        assert!(
            err.contains("empty"),
            "and says what was wrong with it: {err}"
        );
        Ok(())
    }

    /// A whitespace-only inline secret is refused too.
    ///
    /// The file path trims before testing for empty, so `"   "` in a file is
    /// an empty secret and refused. Accepting it inline would mean the same
    /// bytes are a fatal error from one source and a valid secret from the
    /// other.
    #[test]
    fn a_whitespace_only_inline_secret_is_refused() -> Result<(), TestError> {
        for candidate in ["   ", "\t", "\n", " \r\n "] {
            assert!(
                resolve_file_or_inline_secret(Some(candidate), None, "--hep-auth").is_err(),
                "a secret of only whitespace ({candidate:?}) is empty once \
                 trimmed, and a file holding it is refused"
            );
        }
        Ok(())
    }

    /// An inline secret is trimmed, so moving it into a file does not change
    /// it.
    ///
    /// A file's contents are trimmed. Somebody following the documented advice
    /// to move a secret out of the command line and into a file would
    /// otherwise be authenticating with different bytes afterwards, and the
    /// symptom is every agent failing auth with nothing to point at.
    #[test]
    fn an_inline_secret_is_trimmed_like_a_file_one() -> Result<(), TestError> {
        let resolved = resolve_file_or_inline_secret(Some("  s3cret  "), None, "--hep-auth")?;
        assert_eq!(
            resolved.as_deref(),
            Some("s3cret"),
            "the same bytes must resolve the same way from either source"
        );
        Ok(())
    }

    /// A nonexistent secret file errors, naming the flag.
    #[test]
    fn resolve_secret_missing_file_is_error() -> Result<(), TestError> {
        let path = std::path::Path::new("/nonexistent/sipnab/secret");
        let err = resolve_file_or_inline_secret(None, Some(path), "--x")
            .err()
            .ok_or("expected an error, got Ok")?;
        assert!(err.contains("--x"), "error names the flag, got: {err}");
        Ok(())
    }

    /// `--capture-profile signaling` picks a snaplen that keeps every SIP
    /// header and drops the media payload; `full` keeps the whole frame.
    ///
    /// A named profile rather than a moved default (backlog CT3): truncation
    /// breaks `--retain-audio`, WAV export, Opus decode and a faithful `-O`
    /// re-emit, so lowering the bare default would quietly damage those for
    /// everyone. A profile makes the trade explicit and reversible.
    #[test]
    fn capture_profile_resolves_to_a_snaplen() -> Result<(), TestError> {
        use crate::cli::CaptureProfile;
        assert_eq!(CaptureProfile::Full.snaplen(), 65535);
        let signaling = CaptureProfile::Signaling.snaplen();
        assert!(
            (200..=1500).contains(&signaling),
            "a signaling profile must keep whole SIP headers and still be a \
             real saving; got {signaling}"
        );
        assert!(
            signaling < CaptureProfile::Full.snaplen(),
            "the point of the profile is that it truncates"
        );
        Ok(())
    }

    /// An explicit `--snaplen` beats the profile. The profile is a convenience
    /// for people who do not want to pick a number; someone who picked one has
    /// already answered the question it asks.
    #[test]
    fn an_explicit_snaplen_overrides_the_profile() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "--capture-profile",
            "signaling",
            "--snaplen",
            "9000",
        ]);
        assert_eq!(cli.capture_args.snaplen, Some(9000));
        assert_eq!(
            cli.capture_args.capture_profile,
            Some(crate::cli::CaptureProfile::Signaling)
        );
        Ok(())
    }

    /// `--cores N` parses into the offline reconstruction core count.
    #[test]
    fn cores_flag_parses() -> Result<(), TestError> {
        // `--cores N` selects the multi-core offline reconstruction core count.
        let cli = Cli::parse_from_args(["sipnab", "--cores", "4", "-I", "x.pcap"]);
        assert_eq!(cli.limits_args.cores, 4);
        Ok(())
    }

    /// HEP auth-file, per-peer rate limit, HEP-kill opt-in, and metrics
    /// auth-file flags all parse together.
    #[test]
    fn security_secret_and_kill_flags_parse() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "-L",
            "127.0.0.1:9060",
            "--hep-auth-file",
            "/etc/sipnab/hep.key",
            "--hep-rate-limit-per-peer",
            "5000",
            "--hep-allow-kill",
            "--metrics",
            "127.0.0.1:9090",
            "--metrics-auth-file",
            "/etc/sipnab/metrics.cred",
        ]);
        assert_eq!(
            cli.hep_args.hep_auth_file.as_deref(),
            Some(std::path::Path::new("/etc/sipnab/hep.key"))
        );
        assert_eq!(
            cli.hep_args.hep_rate_limit_per_peer,
            PerPeerLimit::Fixed(5000)
        );
        assert!(
            cli.security_args.hep_allow_kill,
            "--hep-allow-kill opts into HEP scanner-kill"
        );
        assert_eq!(
            cli.listener_args.metrics_auth_file.as_deref(),
            Some(std::path::Path::new("/etc/sipnab/metrics.cred"))
        );
        Ok(())
    }

    /// HEP-origin scanner-kill and the per-peer cap both default off.
    #[test]
    fn hep_allow_kill_defaults_off() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-L", "127.0.0.1:9060"]);
        assert!(
            !cli.security_args.hep_allow_kill,
            "HEP-origin scanner-kill must be opt-in"
        );
        assert_eq!(
            cli.hep_args.hep_rate_limit_per_peer,
            PerPeerLimit::Off,
            "per-peer cap off by default"
        );
        Ok(())
    }

    /// `--hep-rate-limit-per-peer auto` parses to `PerPeerLimit::Auto`.
    #[test]
    fn hep_rate_limit_per_peer_accepts_auto() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "-L",
            "127.0.0.1:9060",
            "--hep-rate-limit-per-peer",
            "auto",
        ]);
        assert_eq!(cli.hep_args.hep_rate_limit_per_peer, PerPeerLimit::Auto);
        Ok(())
    }

    /// A non-numeric, non-keyword per-peer value is rejected at parse time.
    #[test]
    fn hep_rate_limit_per_peer_rejects_invalid_value() -> Result<(), TestError> {
        let err = Cli::try_parse_from([
            "sipnab",
            "-L",
            "127.0.0.1:9060",
            "--hep-rate-limit-per-peer",
            "sometimes",
        ]);
        assert!(
            err.is_err(),
            "non-numeric, non-keyword value must be rejected"
        );
        Ok(())
    }

    /// `PerPeerLimit::from_str` accepts auto/off/numbers (0 = off),
    /// case-insensitively, and rejects everything else.
    #[test]
    fn per_peer_limit_from_str() -> Result<(), TestError> {
        use std::str::FromStr;
        assert_eq!(PerPeerLimit::from_str("auto"), Ok(PerPeerLimit::Auto));
        assert_eq!(PerPeerLimit::from_str("AUTO"), Ok(PerPeerLimit::Auto));
        assert_eq!(PerPeerLimit::from_str("off"), Ok(PerPeerLimit::Off));
        assert_eq!(PerPeerLimit::from_str("0"), Ok(PerPeerLimit::Off));
        assert_eq!(
            PerPeerLimit::from_str("5000"),
            Ok(PerPeerLimit::Fixed(5000))
        );
        assert!(PerPeerLimit::from_str("fast").is_err());
        assert!(PerPeerLimit::from_str("-1").is_err());
        Ok(())
    }

    /// `resolve` maps Off to 0, passes Fixed through, and divides the
    /// global ceiling for Auto (staying off with an empty allowlist).
    #[test]
    fn per_peer_limit_resolve() -> Result<(), TestError> {
        assert_eq!(PerPeerLimit::Off.resolve(50000, 4), 0);
        assert_eq!(PerPeerLimit::Fixed(2000).resolve(50000, 4), 2000);
        // Fixed ignores the allowlist entirely.
        assert_eq!(PerPeerLimit::Fixed(2000).resolve(50000, 0), 2000);
        // Auto divides the ceiling across the allowlist.
        assert_eq!(PerPeerLimit::Auto.resolve(40000, 4), 10000);
        // Auto with no allowlist stays disabled (nothing to divide by).
        assert_eq!(PerPeerLimit::Auto.resolve(50000, 0), 0);
        Ok(())
    }

    /// Auto with more allowlist entries than the global ceiling must floor
    /// at 1 pps, not truncate to 0 — a 0 here means DISABLED, silently
    /// removing the per-peer cap the operator asked for.
    #[test]
    fn per_peer_limit_auto_floors_at_one() -> Result<(), TestError> {
        assert_eq!(PerPeerLimit::Auto.resolve(5, 10), 1);
        // Exact division and the normal case are unchanged.
        assert_eq!(PerPeerLimit::Auto.resolve(10, 10), 1);
        assert_eq!(PerPeerLimit::Auto.resolve(40000, 4), 10000);
        Ok(())
    }

    /// `HepAuthMode::from_str` accepts plain/hmac case-insensitively,
    /// rejects other strings, and defaults to `Plain`.
    #[test]
    fn hep_auth_mode_from_str() -> Result<(), TestError> {
        use std::str::FromStr;
        assert_eq!(HepAuthMode::from_str("plain"), Ok(HepAuthMode::Plain));
        assert_eq!(HepAuthMode::from_str("HMAC"), Ok(HepAuthMode::Hmac));
        assert!(HepAuthMode::from_str("sigv4").is_err());
        assert_eq!(HepAuthMode::default(), HepAuthMode::Plain);
        Ok(())
    }

    /// `HepTransport::from_str` names the three transports and nothing else,
    /// and the error lists every choice so a typo says what was expected.
    ///
    /// UDP is the default because it is what both HEP sides of sipnab have
    /// always spoken: a run that names no transport must behave exactly as it
    /// did before the flag existed.
    #[test]
    fn hep_transport_is_named_by_the_operator_and_defaults_to_udp() -> Result<(), TestError> {
        use std::str::FromStr;
        assert_eq!(HepTransport::from_str("udp"), Ok(HepTransport::Udp));
        assert_eq!(HepTransport::from_str("tcp"), Ok(HepTransport::Tcp));
        assert_eq!(HepTransport::from_str("tls"), Ok(HepTransport::Tls));
        assert_eq!(HepTransport::from_str("  TCP "), Ok(HepTransport::Tcp));
        assert_eq!(HepTransport::default(), HepTransport::Udp);
        let err = HepTransport::from_str("sctp")
            .err()
            .ok_or("sctp is not offered")?;
        for choice in ["udp", "tcp", "tls"] {
            assert!(
                err.contains(choice),
                "the refusal must list {choice}, or the operator has to read \
                 the source to learn what is on offer: {err}"
            );
        }
        assert_eq!(HepTransport::Tls.to_string(), "tls");
        Ok(())
    }

    /// Each transport flag names the side it governs, and the side it does
    /// not govern is unaffected.
    ///
    /// One `--hep-transport` cannot serve a program that both receives and
    /// sends: a relay taking TCP in and forwarding UDP out has no way to say
    /// so, and neither does a reader of the command line have a way to tell
    /// which half a bare `--hep-transport` meant.
    #[test]
    fn the_hep_send_queue_and_timeout_parse_default_and_refuse_to_be_inert() {
        let bare = Cli::parse_from_args(["sipnab", "-H", "127.0.0.1:9060"]);
        assert_eq!(
            bare.hep_send_queue_bytes(&crate::config::Config::default()),
            64 << 20,
            "64 MiB by default"
        );
        assert_eq!(
            bare.hep_send_timeout(&crate::config::Config::default()),
            std::time::Duration::from_secs(3),
            "3 s by default: the connect bound the sender had before the flag"
        );

        let set = Cli::parse_from_args([
            "sipnab",
            "-H",
            "127.0.0.1:9060",
            "--hep-send-queue",
            "3",
            "--hep-send-timeout",
            "7",
        ]);
        assert_eq!(
            set.hep_send_queue_bytes(&crate::config::Config::default()),
            3 << 20,
            "counted in MiB"
        );
        assert_eq!(
            set.hep_send_timeout(&crate::config::Config::default()),
            std::time::Duration::from_secs(7)
        );

        for refused in [
            vec!["--hep-send-queue", "0"],
            vec!["--hep-send-queue", "4097"],
            vec!["--hep-send-timeout", "0"],
            vec!["--hep-send-timeout", "301"],
        ] {
            let mut argv = vec!["sipnab", "-H", "127.0.0.1:9060"];
            argv.extend(&refused);
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "{refused:?} is outside the range and must be refused"
            );
        }
        for lonely in [
            vec!["--hep-send-queue", "8"],
            vec!["--hep-send-timeout", "2"],
        ] {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend(&lonely);
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "{lonely:?} without --hep-send governs nothing and must be refused"
            );
        }
    }

    /// `--hep-send-queue` beats `[hep] send_queue_mib`, which beats the
    /// default, and `--hep-send-timeout` beats `[hep] send_timeout_secs` the
    /// same way.
    #[test]
    fn the_hep_send_queue_and_timeout_are_flag_then_key_then_default() -> Result<(), TestError> {
        let bare = Cli::parse_from_args(["sipnab", "-H", "127.0.0.1:9060"]);
        let mut tuned = crate::config::Config::default();
        tuned.hep.send_queue_mib = Some(5);
        tuned.hep.send_timeout_secs = Some(11);
        assert_eq!(
            bare.hep_send_queue_bytes(&tuned),
            5 << 20,
            "[hep] send_queue_mib must reach the resolver"
        );
        assert_eq!(
            bare.hep_send_timeout(&tuned),
            std::time::Duration::from_secs(11),
            "[hep] send_timeout_secs must reach the resolver"
        );
        let flagged = Cli::parse_from_args([
            "sipnab",
            "-H",
            "127.0.0.1:9060",
            "--hep-send-queue",
            "3",
            "--hep-send-timeout",
            "7",
        ]);
        assert_eq!(
            flagged.hep_send_queue_bytes(&tuned),
            3 << 20,
            "--hep-send-queue must outrank the key it shadows"
        );
        assert_eq!(
            flagged.hep_send_timeout(&tuned),
            std::time::Duration::from_secs(7),
            "--hep-send-timeout must outrank the key it shadows"
        );
        Ok(())
    }

    #[test]
    fn each_hep_transport_flag_governs_one_side() -> Result<(), TestError> {
        let listening = Cli::parse_from_args([
            "sipnab",
            "-L",
            "127.0.0.1:9060",
            "--hep-listen-transport",
            "tcp",
        ]);
        assert_eq!(listening.hep_listen_transport(), HepTransport::Tcp);
        assert_eq!(
            listening.hep_send_transport(),
            HepTransport::Udp,
            "naming the listener transport must not move the sender"
        );

        let sending = Cli::parse_from_args([
            "sipnab",
            "-H",
            "127.0.0.1:9060",
            "--hep-send-transport",
            "tcp",
        ]);
        assert_eq!(sending.hep_send_transport(), HepTransport::Tcp);
        assert_eq!(
            sending.hep_listen_transport(),
            HepTransport::Udp,
            "naming the sender transport must not move the listener"
        );

        let bare = Cli::parse_from_args(["sipnab", "-L", "127.0.0.1:9060"]);
        assert_eq!(bare.hep_listen_transport(), HepTransport::Udp);
        assert_eq!(bare.hep_send_transport(), HepTransport::Udp);
        Ok(())
    }

    /// A transport or TLS flag whose side is not in the run configures
    /// nothing, and is refused rather than ignored.
    ///
    /// Silently ignoring `--hep-tls-ca` on a `udp` sender is the worst of the
    /// three outcomes: the operator believes the feed is encrypted, the exit
    /// status agrees with them, and the packets are in the clear.
    #[test]
    fn the_hep_transport_flags_refuse_to_be_inert() -> Result<(), TestError> {
        // The listener's side can start from `[hep] listen`, so its flag is
        // refused once the config file is known, not by the parser.
        let lonely_listener =
            Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--hep-listen-transport", "tcp"])?;
        let refusal = lonely_listener
            .hep_side_flags_problem(&crate::config::Config::default())
            .ok_or("--hep-listen-transport without a listener must be refused")?;
        assert!(
            refusal.contains("--hep-listen-transport"),
            "the refusal names the flag: {refusal}"
        );
        for lonely in [
            vec!["--hep-send-transport", "tcp"],
            vec!["--hep-tls-ca", "ca.pem"],
            vec!["--hep-tls-cert", "c.pem"],
            vec!["--hep-tls-key", "k.pem"],
        ] {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend(lonely.iter().copied());
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "{lonely:?} without the side it governs configures nothing"
            );
        }
        Ok(())
    }

    /// `--hep-tls-extra-ca` on a plaintext sender verifies nothing and is
    /// refused naming the transport that would make it live; with no sender
    /// at all clap refuses it; beside `--hep-tls-ca` it contradicts it; and on
    /// a TLS sender it is accepted (the negative control).
    #[test]
    fn the_extra_ca_flag_is_refused_where_it_would_do_nothing() -> Result<(), TestError> {
        let base = ["sipnab", "-N", "-d", "eth0", "-H", "127.0.0.1:9060"];
        let mut plaintext = base.to_vec();
        plaintext.extend([
            "--hep-send-transport",
            "tcp",
            "--hep-tls-extra-ca",
            "ca.pem",
        ]);
        let refusal = Cli::try_parse_from(&plaintext)?
            .validate()
            .err()
            .ok_or("an extra CA verifies nothing on a plaintext sender")?;
        assert!(
            refusal.to_string().contains("--hep-tls-extra-ca")
                && refusal.to_string().contains("--hep-send-transport tls"),
            "the refusal names the flag and the transport it needs: {refusal}"
        );

        assert!(
            Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--hep-tls-extra-ca", "ca.pem"])
                .is_err(),
            "with no sender transport the flag configures nothing"
        );

        let mut both = base.to_vec();
        both.extend([
            "--hep-send-transport",
            "tls",
            "--hep-tls-ca",
            "a.pem",
            "--hep-tls-extra-ca",
            "b.pem",
        ]);
        let err = Cli::try_parse_from(&both)
            .err()
            .ok_or("replace and add at once")?;
        assert!(
            err.to_string().contains("--hep-tls-extra-ca")
                && err.to_string().contains("--hep-tls-ca"),
            "the conflict names both flags: {err}"
        );

        let mut tls = base.to_vec();
        tls.extend([
            "--hep-send-transport",
            "tls",
            "--hep-tls-extra-ca",
            "ca.pem",
        ]);
        Cli::try_parse_from(&tls)?.validate()?;
        Ok(())
    }

    /// `--hep-tls-ca` belongs to the sender and the certificate pair to the
    /// listener; each is refused on the other side's transport.
    #[test]
    fn each_hep_tls_flag_is_refused_on_the_side_it_cannot_reach() -> Result<(), TestError> {
        let ca_on_a_plaintext_sender = Cli::try_parse_from([
            "sipnab",
            "-N",
            "-d",
            "eth0",
            "-H",
            "127.0.0.1:9060",
            "--hep-send-transport",
            "tcp",
            "--hep-tls-ca",
            "ca.pem",
        ])?;
        let refusal = ca_on_a_plaintext_sender
            .validate()
            .err()
            .ok_or("a CA verifies nothing on a plaintext sender")?;
        assert!(
            refusal.to_string().contains("--hep-send-transport tls"),
            "the refusal has to name what would make the flag live: {refusal}"
        );

        let cert_on_a_plaintext_listener = Cli::try_parse_from([
            "sipnab",
            "-N",
            "-L",
            "127.0.0.1:9060",
            "--hep-listen-transport",
            "tcp",
            "--hep-tls-cert",
            "c.pem",
            "--hep-tls-key",
            "k.pem",
        ])?;
        let refusal = cert_on_a_plaintext_listener
            .validate()
            .err()
            .ok_or("a certificate serves nothing on a plaintext listener")?;
        assert!(
            refusal.to_string().contains("--hep-listen-transport tls"),
            "the refusal has to name what would make the flags live: {refusal}"
        );
        Ok(())
    }

    /// A TLS listener with no certificate cannot serve one, and says so at
    /// startup rather than at the first connection. Checked once the config
    /// file is read (`tls_settings_problem`), because `[hep] tls_cert` and
    /// `tls_key` can supply the pair; `validate` alone must accept it.
    #[test]
    fn a_tls_hep_listener_without_a_certificate_is_refused() -> Result<(), TestError> {
        let naked = Cli::try_parse_from([
            "sipnab",
            "-N",
            "-L",
            "127.0.0.1:9060",
            "--hep-listen-transport",
            "tls",
        ])?;
        naked.validate()?;
        let text = naked
            .tls_settings_problem(&crate::config::Config::default())
            .ok_or("a TLS server with no certificate cannot complete a handshake")?;
        assert!(
            text.contains("--hep-tls-cert") && text.contains("--hep-tls-key"),
            "the refusal names both halves the listener is missing: {text}"
        );
        Ok(())
    }

    /// Each HEP key set for a side the run does not start is named once; a
    /// run that starts that side names none of them.
    #[test]
    fn inert_hep_keys_are_named_only_when_their_side_is_off() -> Result<(), TestError> {
        use std::path::PathBuf;
        let mut config = crate::config::Config::default();
        config.limits.hep_rate_limit = Some(10);
        config.security.hep_hmac_window_secs = Some(60);
        config.hep.tls_cert = Some(PathBuf::from("c.pem"));
        config.hep.tls_key = Some(PathBuf::from("k.pem"));
        config.hep.tls_ca = Some(PathBuf::from("ca.pem"));
        config.hep.tls_extra_ca = Some(PathBuf::from("extra.pem"));
        config.hep.send_queue_mib = Some(8);
        config.hep.send_timeout_secs = Some(9);
        let listener_keys = [
            "[limits] hep_rate_limit",
            "[security] hep_hmac_window_secs",
            "[hep] tls_cert",
            "[hep] tls_key",
        ];
        let sender_keys = [
            "[hep] tls_ca",
            "[hep] tls_extra_ca",
            "[hep] send_queue_mib",
            "[hep] send_timeout_secs",
        ];
        let names = |args: &[&str]| -> Result<Vec<String>, TestError> {
            Ok(Cli::try_parse_from_args(args)?.inert_key_warnings(&config))
        };
        let bare = names(&["sipnab", "-N"])?;
        assert_eq!(bare.len(), 8, "{bare:?}");
        for key in listener_keys.iter().chain(&sender_keys) {
            assert_eq!(
                bare.iter()
                    .filter(|w| w.starts_with(&format!("{key} ")))
                    .count(),
                1,
                "{key}: {bare:?}"
            );
        }
        let listening = names(&["sipnab", "-N", "-L", "127.0.0.1:0"])?;
        assert!(
            listening
                .iter()
                .all(|w| sender_keys.iter().any(|k| w.starts_with(k))),
            "{listening:?}"
        );
        assert_eq!(listening.len(), 4);
        let sending = names(&["sipnab", "-N", "--hep-send", "127.0.0.1:9"])?;
        assert!(
            sending
                .iter()
                .all(|w| listener_keys.iter().any(|k| w.starts_with(k))),
            "{sending:?}"
        );
        assert_eq!(sending.len(), 4);
        let both = names(&[
            "sipnab",
            "-N",
            "-L",
            "127.0.0.1:0",
            "--hep-send",
            "127.0.0.1:9",
        ])?;
        assert!(both.is_empty(), "{both:?}");
        Ok(())
    }

    /// `--hep-auth-mode hmac` parses; the flag defaults to `plain`.
    #[test]
    fn hep_auth_mode_flag_parses() -> Result<(), TestError> {
        let cli =
            Cli::parse_from_args(["sipnab", "-L", "127.0.0.1:9060", "--hep-auth-mode", "hmac"]);
        assert_eq!(cli.hep_args.hep_auth_mode, HepAuthMode::Hmac);
        let default = Cli::parse_from_args(["sipnab", "-L", "127.0.0.1:9060"]);
        assert_eq!(
            default.hep_args.hep_auth_mode,
            HepAuthMode::Plain,
            "plain is the default mode"
        );
        Ok(())
    }

    /// A bare `sipnab` invocation yields the documented default values
    /// for every defaulted flag, including rotate-on (SNB-0004).
    #[test]
    fn defaults_are_sane() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab"]);
        assert_eq!(
            cli.capture_args.portrange, None,
            "portrange is an Option so an explicit default beats config"
        );
        // The three caps are Options for the same reason portrange is: with a
        // clap `default_value` the field is filled whether or not the operator
        // passed anything, so `[limits]` had nothing to override and was dead.
        // Unset on the CLI; the default now comes from the resolver.
        assert_eq!(cli.dialog_args.limit, None);
        assert_eq!(cli.rtp_args.max_streams, None);
        let cfg = crate::config::Config::default();
        assert_eq!(cli.dialog_limit(&cfg), 100_000);
        assert_eq!(cli.max_streams_limit(&cfg), 50_000);
        assert!((cli.rtp_args.quality_threshold - 3.0).abs() < f64::EPSILON);
        assert_eq!(cli.kill_response_code(&cfg), 200);
        assert_eq!(cli.exec_args.exec_rate_limit, 10);
        assert_eq!(cli.listener_args.api_max_conn, 100);
        assert_eq!(cli.mcp_args.mcp_max_concurrent, 100);
        assert_eq!(cli.mcp_args.mcp_rate_limit_per_peer, 100);
        assert_eq!(cli.hep_args.hep_rate_limit, None);
        assert_eq!(cli.hep_rate_limit_resolved(&cfg), 50_000);
        assert_eq!(
            cli.tls_args.pcap_export_mode,
            crate::capture::PcapExportMode::Raw
        );
        assert_eq!(cli.limits_args.max_reassembly, None);
        assert_eq!(cli.max_reassembly_limit(&cfg), 10_000);
        assert_eq!(cli.limits_args.cores, 1, "single-threaded by default");
        assert_eq!(cli.color_mode(&cfg), "auto");
        assert_eq!(
            cli.mode_args.no_tui,
            cfg!(not(feature = "tui")),
            "the TUI is the default in a build that has one"
        );
        assert!(!cli.privilege_args.setup_caps);
        // Dialog rotation is ON by default (SNB-0004): at --limit capacity the
        // store evicts the oldest dialog rather than dropping new legitimate
        // calls — a privileged sniffer must bound dialog state safely by default.
        assert!(cli.rotate_enabled(), "rotate must default ON");
        Ok(())
    }

    /// `--mcp-audit-file` parses as a path, and is `None` when absent.
    ///
    /// The `None` half is the load-bearing one: the flag changes what a failed
    /// audit write means (the call is refused), so a run that never asked for
    /// a file must not acquire that behavior by default.
    #[test]
    fn mcp_audit_file_parses_and_defaults_to_off() -> Result<(), TestError> {
        let on = Cli::parse_from_args(["sipnab", "--mcp-audit-file", "/var/log/sipnab-mcp.jsonl"]);
        assert_eq!(
            on.mcp_args.mcp_audit_file.as_deref(),
            Some("/var/log/sipnab-mcp.jsonl")
        );
        let off = Cli::parse_from_args(["sipnab"]);
        assert_eq!(
            off.mcp_args.mcp_audit_file, None,
            "an unflagged run must not gain the fail-closed audit behavior"
        );
        Ok(())
    }

    /// The `--mcp-max-concurrent` cap parses as a number, and `0` is accepted
    /// as the "unlimited" spelling — the value the MCP server turns into no cap
    /// at all rather than a zero-permit semaphore that refuses every call.
    #[test]
    fn mcp_max_concurrent_parses_including_the_unlimited_zero() -> Result<(), TestError> {
        let capped = Cli::parse_from_args(["sipnab", "--mcp-max-concurrent", "5"]);
        assert_eq!(capped.mcp_args.mcp_max_concurrent, 5);
        let unlimited = Cli::parse_from_args(["sipnab", "--mcp-max-concurrent", "0"]);
        assert_eq!(
            unlimited.mcp_args.mcp_max_concurrent, 0,
            "0 must parse as the unlimited spelling, not be rejected"
        );
        Ok(())
    }

    /// The `--mcp-rate-limit-per-peer` cap parses as a number, and `0` is
    /// accepted as the "unlimited" spelling — the same convention
    /// `--mcp-max-concurrent` uses, so the two MCP caps read alike rather than
    /// one meaning "off" by 0 and the other refusing every call.
    #[test]
    fn mcp_rate_limit_per_peer_parses_including_the_unlimited_zero() -> Result<(), TestError> {
        let capped = Cli::parse_from_args(["sipnab", "--mcp-rate-limit-per-peer", "5"]);
        assert_eq!(capped.mcp_args.mcp_rate_limit_per_peer, 5);
        let unlimited = Cli::parse_from_args(["sipnab", "--mcp-rate-limit-per-peer", "0"]);
        assert_eq!(
            unlimited.mcp_args.mcp_rate_limit_per_peer, 0,
            "0 must parse as the unlimited spelling, not be rejected"
        );
        Ok(())
    }

    /// `--call-report` sets `no_tui` at the parse boundary, and only then.
    ///
    /// Every interactivity decision in the process reads `no_tui`: the run
    /// mode, the three output gates in `app::batch`, and log suppression. If
    /// the implication is not applied here they disagree, which is how
    /// `--call-report <id> --markdown` came to emit terminal escape codes
    /// instead of a report.
    #[test]
    fn call_report_normalizes_to_non_interactive() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--call-report", "a@b"]);
        assert!(
            cli.mode_args.no_tui,
            "--call-report must imply -N, or the run-mode selector and the \
             app::batch output gates disagree about whether a TUI is running"
        );
        assert!(cli.validate().is_ok());

        // Output flags are legal alongside it precisely because it is now
        // non-interactive -- this is the combination validate() waives.
        let cli =
            Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--call-report", "a@b", "--json"]);
        assert!(cli.mode_args.no_tui);
        assert!(cli.validate().is_ok());

        // Without it, nothing is implied and the TUI remains the default.
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        assert_eq!(
            cli.mode_args.no_tui,
            cfg!(not(feature = "tui")),
            "no --call-report must leave the TUI default in a build that has one"
        );

        // An explicit -N is unchanged, not doubly applied.
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "-N"]);
        assert!(cli.mode_args.no_tui);
        Ok(())
    }

    /// `--export-vcon` implies `-N`, and OWNS stdout when the container goes
    /// there.
    ///
    /// Both implications, and the case where the second one must NOT fire. A
    /// vCon is a single JSON document: a per-message line printed beside it
    /// makes the file unparseable, and `sipnab -I capture.pcap --export-vcon
    /// <call-id> > call.vcon` is the invocation an operator reaches for first. With
    /// `--vcon-out` the container is elsewhere, so suppressing `--json` there
    /// would silently discard output the operator asked for.
    /// The two flags need each other, and clap refuses either alone.
    ///
    /// Owed for the `-N` miss: that defect existed because the flag was wired
    /// by hand from the shape of `--export-vcon` rather than checked, and the
    /// `requires` relationships were written the same way. Asserting them is
    /// what turns "I typed the attribute" into "the parser enforces it".
    #[cfg(feature = "vcon")]
    #[test]
    fn export_vcon_when_and_its_directory_require_each_other() -> Result<(), TestError> {
        let alone = Cli::try_parse_from([
            "sipnab",
            "-I",
            "x.pcap",
            "--export-vcon-when",
            "state == 'Failed'",
        ]);
        assert!(
            alone.is_err(),
            "--export-vcon-when without --export-vcon-dir would write N \
             containers to a path nobody named"
        );

        let dir_alone =
            Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--export-vcon-dir", "/tmp/out"]);
        assert!(
            dir_alone.is_err(),
            "--export-vcon-dir alone names a destination for containers no \
             predicate selects"
        );
        Ok(())
    }

    /// `--vcon-max-inline-media` parses in MiB and stands alone.
    ///
    /// It began life gated on `--export-vcon-when`, copying the pair above,
    /// and that was wrong the moment the REST and MCP doors started reading
    /// it: a flag that is inert on two of the three surfaces that honor it is
    /// worse than no flag. Asserting it parses without the batch predicate is
    /// what stops that being re-added by symmetry with its neighbors.
    #[cfg(feature = "vcon")]
    #[test]
    fn the_evidence_ring_is_off_unless_asked_and_counts_in_mib() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--mcp-evidence-ring", "256"])?;
        assert_eq!(
            cli.mcp_args.mcp_evidence_ring,
            Some(256),
            "the flag carries MiB, matching --vcon-max-inline-media; the \
             conversion to bytes happens once, where the ring is built"
        );

        let unset = Cli::try_parse_from(["sipnab", "-I", "x.pcap"])?;
        assert_eq!(
            unset.mcp_args.mcp_evidence_ring, None,
            "off unless asked. This is memory spent on a running capture, and \
             a default that spends it is a default nobody chose"
        );

        let zero = Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--mcp-evidence-ring", "0"])?;
        assert_eq!(
            zero.mcp_args.mcp_evidence_ring,
            Some(0),
            "0 retains nothing while leaving the ring wired, which is how an \
             operator turns retention off without changing anything else"
        );
        Ok(())
    }

    #[test]
    fn the_inline_media_budget_flag_stands_alone_and_counts_in_mib() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--vcon-max-inline-media", "64"])?;
        assert_eq!(
            cli.output_args.vcon_max_inline_media,
            Some(64),
            "the flag carries MiB; the conversion to bytes happens once, at \
             the point the exporter is handed a budget"
        );

        let zero = Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--vcon-max-inline-media", "0"])?;
        assert_eq!(
            zero.output_args.vcon_max_inline_media,
            Some(0),
            "0 means `never inline media`, and rejecting it would leave an \
             operator no way to say that"
        );

        let unset = Cli::try_parse_from(["sipnab", "-I", "x.pcap"])?;
        assert_eq!(
            unset.output_args.vcon_max_inline_media, None,
            "unset must stay None so the MEASURED default applies rather than \
             a number this layer invented"
        );

        assert!(
            Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--vcon-max-inline-media", "-1"])
                .is_err(),
            "a negative budget is not a smaller budget"
        );
        Ok(())
    }

    /// `--content-deny-tombstone` needs the header it acts on.
    ///
    /// The flag decides what happens to a dialog the deny rule matched, so
    /// without `--content-deny-header` there is no rule and nothing to
    /// tombstone. Asserting the `requires` is what turns "I typed the
    /// attribute" into "the parser enforces it".
    #[cfg(feature = "vcon")]
    #[test]
    fn the_tombstone_flag_requires_the_deny_header_it_acts_on() -> Result<(), TestError> {
        assert!(
            Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--content-deny-tombstone"]).is_err(),
            "a tombstone setting with no deny rule configures nothing"
        );

        let paired = Cli::try_parse_from([
            "sipnab",
            "-I",
            "x.pcap",
            "--content-deny-header",
            "X-No-Record",
            "--content-deny-tombstone",
        ])?;
        assert!(paired.output_args.content_deny_tombstone);

        let header_alone = Cli::try_parse_from([
            "sipnab",
            "-I",
            "x.pcap",
            "--content-deny-header",
            "X-No-Record",
        ])?;
        assert!(
            !header_alone.output_args.content_deny_tombstone,
            "OFF by default: a tombstone reveals that the call EXISTED, and \
             that disclosure is the operator's to choose"
        );
        Ok(())
    }

    /// Every redaction flag needs `--redact`, and `--redact` needs an export.
    ///
    /// The second half is the one that matters. A run that accepted `--redact`
    /// and exported nothing would hand the operator a clean exit and the
    /// belief that the output they have is redacted — and every other output
    /// of the run is not. Refusing costs a re-run; accepting costs a
    /// disclosure.
    #[test]
    fn the_redaction_flags_refuse_to_be_inert() -> Result<(), TestError> {
        for lonely in [
            vec!["--redact-key-file", "k"],
            vec!["--redact-keep-prefix", "3"],
            vec!["--redact-map", "m.tsv"],
        ] {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend(lonely.iter().copied());
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "{lonely:?} without --redact configures nothing"
            );
        }

        let inert = Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", "--redact"])?;
        let refusal = inert
            .inert_redaction_refusal(&crate::config::Config::default())
            .ok_or("--redact with no export is a promise over nothing")?;
        assert!(
            refusal.to_string().contains("exports none"),
            "the refusal has to say WHY: {refusal}"
        );
        // In a build without the exporter a rule writes nothing, and
        // `validate` has already refused --redact there.
        assert_eq!(
            inert
                .inert_redaction_refusal(&config_with_a_rule()?)
                .is_none(),
            cfg!(feature = "vcon"),
            "a [[vcon.rule]] is an export --redact applies to"
        );
        Ok(())
    }

    /// `--redact` parses beside an export, carrying its two settings.
    #[cfg(feature = "vcon")]
    #[test]
    fn redaction_parses_beside_an_export() -> Result<(), TestError> {
        let cli = Cli::try_parse_from([
            "sipnab",
            "-N",
            "-I",
            "x.pcap",
            "--export-vcon",
            "call-1",
            "--vcon-out",
            "out.vcon",
            "--redact",
            "--redact-keep-prefix",
            "4",
            "--redact-map",
            "map.tsv",
        ])?;
        assert!(cli.redacting());
        assert_eq!(cli.output_args.redact_keep_prefix, Some(4));
        assert_eq!(
            cli.output_args.redact_map.as_deref(),
            Some(std::path::Path::new("map.tsv"))
        );
        cli.validate()?;
        Ok(())
    }

    /// Nothing is retained by default, and that default is the privacy one.
    #[test]
    fn no_digits_are_retained_until_asked_for() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab", "-I", "x.pcap"])?;
        assert_eq!(
            cli.output_args.redact_keep_prefix, None,
            "every retained digit is a real subscriber digit published in the \
             clear, so sipnab keeps none until an operator decides otherwise"
        );
        assert!(!cli.redacting());
        Ok(())
    }

    /// The lint suppression flags need the linter they configure.
    #[test]
    fn the_lint_suppression_flags_need_the_linter() -> Result<(), TestError> {
        for lonely in [
            vec!["--lint-suppress-file", ".sipnablint"],
            vec!["--lint-no-suppress"],
        ] {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend(lonely.iter().copied());
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "{lonely:?} without --lint configures nothing"
            );
        }

        let both = Cli::try_parse_from([
            "sipnab",
            "-N",
            "-I",
            "x.pcap",
            "--lint",
            "--lint-suppress-file",
            "ci.sipnablint",
            "--lint-no-suppress",
        ])?;
        assert_eq!(
            both.output_args.lint_suppress_file.as_deref(),
            Some("ci.sipnablint")
        );
        assert!(both.output_args.lint_no_suppress);
        Ok(())
    }

    /// `--vcon-digest` is a plain switch and defaults off.
    #[cfg(feature = "vcon")]
    #[test]
    fn the_digest_flag_is_off_until_asked_for() -> Result<(), TestError> {
        let on = Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--vcon-digest"])?;
        assert!(on.output_args.vcon_digest);

        let off = Cli::try_parse_from(["sipnab", "-I", "x.pcap"])?;
        assert!(
            !off.output_args.vcon_digest,
            "digests go to stdout, so emitting them unasked would put lines \
             into a pipeline that did not expect any"
        );

        // It consumes no value. A following token must fall through to the
        // parser as an ordinary argument rather than being swallowed as an
        // algorithm choice, because no such choice exists -- the format is
        // fixed at SHA-256 so `sha256sum -c` can read it.
        let followed = Cli::try_parse_from(["sipnab", "--vcon-digest", "-I", "x.pcap"])?;
        assert!(followed.output_args.vcon_digest);
        assert_eq!(
            followed.capture_args.input,
            vec!["x.pcap".to_string()],
            "`-I` after the switch must still be read as the input"
        );
        Ok(())
    }

    /// Naming one call and a predicate at once is refused.
    ///
    /// Also owed for the `-N` miss. The two flags answer the same question
    /// differently -- one container to stdout against N to a directory -- and
    /// a run that accepted both would have to pick one silently.
    #[cfg(feature = "vcon")]
    #[test]
    fn export_vcon_and_export_vcon_when_cannot_both_be_given() -> Result<(), TestError> {
        let both = Cli::try_parse_from([
            "sipnab",
            "-I",
            "x.pcap",
            "--export-vcon",
            "a@b",
            "--export-vcon-when",
            "state == 'Failed'",
            "--export-vcon-dir",
            "/tmp/out",
        ]);
        assert!(
            both.is_err(),
            "one Call-ID to stdout and a predicate to a directory are two \
             different runs, and picking one silently is the failure"
        );
        Ok(())
    }

    /// A config whose one `[[vcon.rule]]` writes every call into `/srv/out`.
    fn config_with_a_rule() -> Result<crate::config::Config, TestError> {
        Ok(toml::from_str(
            "[[vcon.rule]]\nname = \"all\"\nwhen = \"call_id =~ '.'\"\ndir = \"/srv/out\"\n",
        )?)
    }

    /// `persists_content` is true for exactly the flags AND the config keys
    /// that write content.
    ///
    /// The REST gate's ceiling is read off this, and the exporter writes
    /// nothing through a gate whose ceiling is false. So a writer added later
    /// and not named here ships a run that writes nothing the moment `--api`
    /// or `--mcp` is added, with no message -- which is what a
    /// `[[vcon.rule]]` did while this test named only the flags.
    ///
    /// Why the list below is written out rather than derived from the flags
    /// and keys: whether a flag or key writes call content is a property of
    /// the code that reads it, not of its declaration. clap can enumerate
    /// every flag and `config::known_keys` every config key, but neither
    /// says which of them lead to a file being written, so a derived check
    /// would need a hand-kept classification of every one of several hundred
    /// flags and keys -- the same hand-kept list, much longer. What is
    /// structural instead: this is the ONE function that answers "does this
    /// run write content", it takes the config as well as the flags, and the
    /// gate and the `--redact` refusal both call it.
    #[test]
    fn persists_content_names_every_flag_that_writes_content() -> Result<(), TestError> {
        let none = crate::config::Config::default();
        let bare = Cli::try_parse_from(["sipnab", "-I", "x.pcap"])?;
        assert!(
            !bare.persists_content(&none),
            "a run with no persistence flags and no rule writes no content"
        );

        let single = Cli::try_parse_from(["sipnab", "-I", "x.pcap", "--export-vcon", "abc@1"])?;
        assert!(
            single.persists_content(&none),
            "--export-vcon writes a container"
        );

        let predicate = Cli::try_parse_from([
            "sipnab",
            "-I",
            "x.pcap",
            "--export-vcon-when",
            "state == 'Failed'",
            "--export-vcon-dir",
            "/tmp/out",
        ])?;
        assert!(
            predicate.persists_content(&none),
            "--export-vcon-when writes containers"
        );
        assert!(
            !predicate.writes_content_outside_vcon(),
            "--export-vcon-when is a vCon writer, which the TUI does not run"
        );

        // A build without the vCon exporter writes nothing for a rule; one
        // with it writes the rule's containers.
        assert_eq!(
            bare.persists_content(&config_with_a_rule()?),
            cfg!(feature = "vcon"),
            "a [[vcon.rule]] writes containers, with no flag on the command line"
        );

        // The writers outside the vCon exporter, which the persistence gate
        // also stops: `-O`, `--export-audio`, and the MCP tools that write
        // into `--mcp-file-root`.
        for (argv, what) in [
            (
                vec!["sipnab", "-N", "-d", "eth0", "-O", "out.pcap"],
                "-O writes every captured packet",
            ),
            (
                vec!["sipnab", "-I", "x.pcap", "--export-audio", "a@x"],
                "--export-audio writes a WAV",
            ),
            (
                vec![
                    "sipnab",
                    "-I",
                    "x.pcap",
                    "--export-mermaid",
                    "all",
                    "--export-mermaid-dir",
                    "out",
                ],
                "--export-mermaid-dir writes the calls' signaling",
            ),
            (
                vec![
                    "sipnab",
                    "-I",
                    "x.pcap",
                    "--mcp",
                    "--mcp-file-root",
                    "/srv/root",
                ],
                "--mcp-file-root is where the MCP tools write call content",
            ),
        ] {
            let cli = Cli::try_parse_from(&argv)?;
            assert!(cli.persists_content(&none), "{what}");
            assert!(
                cli.writes_content_outside_vcon(),
                "{what}, and the TUI's gate counts it: the TUI writes it"
            );
            assert!(
                !cli.exports_vcon(&none),
                "{what}, and is not a vCon writer: the TUI and --redact refusals ask exports_vcon"
            );
        }
        Ok(())
    }

    /// Flags that read, filter, or report do not authorize persistence.
    ///
    /// The ceiling has to be tight in both directions. Too loose and the gate
    /// reports authority over a run that never writes, so an operator closing
    /// it is told it worked when there was nothing to close.
    #[test]
    fn reading_and_reporting_flags_do_not_authorize_persistence() -> Result<(), TestError> {
        for extra in [
            vec!["--report"],
            vec!["--json"],
            vec!["--content-deny-header", "X-No-Record"],
            vec!["--filter", "state == 'Failed'"],
        ] {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend(extra.iter().copied());
            let cli = Cli::try_parse_from(&argv)?;
            assert!(
                !cli.persists_content(&crate::config::Config::default()),
                "{extra:?} does not write content and must not authorize it"
            );
        }
        Ok(())
    }

    /// `--content-deny-header` parses, and stands alone.
    ///
    /// Every other test of this feature sets the field directly, which proves
    /// the filter works and nothing about the flag reaching it. A rename, a
    /// typo in `long =`, or a stray `requires` would leave all of them green
    /// while the documented command failed on paste.
    ///
    /// It deliberately does NOT require `--export-vcon-when`: the deny header
    /// is about content generally, and phase 1's audio export will consult the
    /// same flag.
    #[cfg(feature = "vcon")]
    #[test]
    fn content_deny_header_parses_and_needs_no_companion_flag() -> Result<(), TestError> {
        let cli = Cli::try_parse_from([
            "sipnab",
            "-I",
            "x.pcap",
            "--content-deny-header",
            "X-No-Record",
        ])?;
        assert_eq!(
            cli.output_args.content_deny_header.as_deref(),
            Some("X-No-Record"),
            "the value reaches the field the filter reads"
        );

        let with_export = Cli::try_parse_from([
            "sipnab",
            "-I",
            "x.pcap",
            "--export-vcon-when",
            "state == 'Failed'",
            "--export-vcon-dir",
            "/tmp/out",
            "--content-deny-header",
            "Privacy",
        ])?;
        assert_eq!(
            with_export.output_args.content_deny_header.as_deref(),
            Some("Privacy")
        );
        Ok(())
    }

    /// `--export-vcon-when` implies `-N` too.
    ///
    /// Found by running the flag rather than by unit test: the first
    /// end-to-end invocation launched the TUI, wrote its containers into an
    /// alternate screen's lifetime and exited 0. `--export-vcon` had carried
    /// this implication since it was added, and the new flag inherited the
    /// documentation without the behavior.
    ///
    /// It does NOT take stdout the way `--export-vcon` does: these containers
    /// go to a directory, so a per-message stream on stdout spoils nothing.
    #[test]
    fn export_vcon_when_normalizes_to_non_interactive_without_taking_stdout()
    -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "-I",
            "x.pcap",
            "--export-vcon-when",
            "response_code >= 400",
            "--export-vcon-dir",
            "/tmp/out",
        ]);
        assert!(
            cli.mode_args.no_tui,
            "--export-vcon-when must imply -N, or the containers are written \
              during a TUI session and the run still exits 0"
        );
        assert!(
            !cli.output_args.no_cli_print,
            "the containers go to a directory, so stdout is still the \
              operator's -- suppressing it would discard output they asked for"
        );
        Ok(())
    }

    /// `--mcp` implies `-N`, as its own help has always said.
    ///
    /// The help reads "Implies --no-tui" and the binary used to exit 2
    /// demanding it anyway. `--export-vcon` and `--export-vcon-when` make the
    /// same promise and keep it, so `--mcp` was the outlier, and an agent host
    /// reading the help wrote an invocation that failed on first run.
    #[test]
    fn mcp_normalizes_to_non_interactive_as_its_help_promises() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--mcp"]);
        assert!(
            cli.mode_args.no_tui,
            "--mcp says `Implies --no-tui` in its own help; it must set it \
             rather than refuse the operator for not typing it"
        );
        Ok(())
    }

    /// Every flag whose help claims to imply non-interactive actually does.
    ///
    /// The class rather than the instance. A help string is a promise, and a
    /// promise nothing checks is the one that drifts -- this is how `--mcp`
    /// came to say "implies" while refusing.
    #[test]
    fn every_flag_that_claims_to_imply_no_tui_actually_implies_it() -> Result<(), TestError> {
        let cases: &[(&str, &[&str])] = &[
            ("--mcp", &["sipnab", "-I", "x.pcap", "--mcp"]),
            (
                "--export-vcon",
                &["sipnab", "-I", "x.pcap", "--export-vcon", "a@b"],
            ),
            (
                "--export-vcon-when",
                &[
                    "sipnab",
                    "-I",
                    "x.pcap",
                    "--export-vcon-when",
                    "response_code >= 400",
                    "--export-vcon-dir",
                    "/tmp/out",
                ],
            ),
            (
                "--call-report",
                &["sipnab", "-I", "x.pcap", "--call-report", "a@b"],
            ),
        ];
        for (flag, argv) in cases {
            let cli = Cli::parse_from_args(argv.iter().copied());
            assert!(
                cli.mode_args.no_tui,
                "{flag} does not set no_tui, so its \"implies non-interactive\" \
                 claim is false and an operator who believed the help gets a \
                 refusal"
            );
        }
        Ok(())
    }

    /// Removing the refusal did not remove the guard beside it.
    ///
    /// The `!no_tui` refusal and the stdout-conflict refusal sat in one block.
    /// Deleting the first must not weaken the second: MCP owns stdout for the
    /// JSON-RPC wire, and a flag that also writes there corrupts the protocol
    /// rather than merely printing twice.
    #[test]
    fn mcp_still_refuses_a_flag_that_would_write_to_its_wire() -> Result<(), TestError> {
        for flag in ["--json", "--json-pretty", "--report", "--stun"] {
            let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--mcp", flag]);
            assert!(
                cli.validate().is_err(),
                "`--mcp {flag}` must be refused: both write to stdout, and MCP \
                 needs it for the JSON-RPC wire"
            );
        }
        Ok(())
    }

    /// MCP over HTTP leaves the TUI up.
    ///
    /// Only the stdio transport needs the terminal's stdout, because stdout is
    /// its JSON-RPC wire. Over HTTP the wire is a socket, so an operator can
    /// watch the capture in the TUI while an agent queries the same stores.
    #[test]
    fn mcp_over_http_leaves_the_tui_up() -> Result<(), TestError> {
        let cli =
            Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--mcp", "--mcp-transport", "http"]);
        assert_eq!(
            cli.mode_args.no_tui,
            cfg!(not(feature = "tui")),
            "--mcp --mcp-transport http must not imply -N: stdout is not its wire"
        );
        assert!(
            cli.validate().is_ok(),
            "--mcp --mcp-transport http without -N must be accepted: {:?}",
            cli.validate().err()
        );
        Ok(())
    }

    /// MCP over stdio still runs headless, whether the transport is spelled
    /// out or left at its default.
    #[test]
    fn mcp_over_stdio_still_implies_no_tui() -> Result<(), TestError> {
        for argv in [
            &["sipnab", "-I", "x.pcap", "--mcp"][..],
            &[
                "sipnab",
                "-I",
                "x.pcap",
                "--mcp",
                "--mcp-transport",
                "stdio",
            ][..],
        ] {
            let cli = Cli::parse_from_args(argv.iter().copied());
            assert!(
                cli.mode_args.no_tui,
                "{argv:?}: stdio MCP owns stdout, so it must run without the TUI"
            );
            assert!(
                cli.validate().is_ok(),
                "{argv:?}: {:?}",
                cli.validate().err()
            );
        }
        Ok(())
    }

    /// The MCP tools that act on the process itself are refused beside the TUI.
    ///
    /// The operator at the terminal owns the run. `shutdown_server` would stop
    /// the capture and the servers while the TUI stayed on screen;
    /// `open_capture` and `start_tls_capture` would replace or add to the
    /// stores the TUI is showing; `save_findings` writes to a log the TUI run
    /// does not print; `query_relay` transmits on the run's one relay permit,
    /// which the TUI's relay-statistics view holds. Each is refused at startup
    /// naming the flag and `-N`, and accepted with `-N`.
    ///
    /// In a build with the `tui` feature. A build without it raises no TUI
    /// beside MCP, so there is no operator at the terminal to refuse for.
    #[cfg(feature = "tui")]
    #[test]
    fn process_level_mcp_tools_are_refused_beside_the_tui() -> Result<(), TestError> {
        for flag in [
            "--mcp-allow-shutdown",
            "--mcp-allow-open-capture",
            "--mcp-allow-tls-capture",
            "--mcp-allow-save-findings",
            "--mcp-allow-relay-query",
        ] {
            let base = ["sipnab", "-I", "x.pcap", "--mcp", "--mcp-transport", "http"];
            let beside_tui = Cli::parse_from_args(base.iter().copied().chain([flag]));
            let err = beside_tui
                .validate()
                .err()
                .ok_or_else(|| format!("{flag} beside the TUI must be refused"))?
                .to_string();
            assert!(
                err.contains(flag) && err.contains("-N"),
                "the refusal must name {flag} and -N: {err}"
            );

            let headless = Cli::parse_from_args(base.iter().copied().chain([flag, "-N"]));
            assert!(
                headless.validate().is_ok(),
                "{flag} with -N must still be accepted: {:?}",
                headless.validate().err()
            );
        }
        Ok(())
    }

    /// The test module's description documents the test module, and every
    /// function's doc comment is its own. On 2026-10-07 the two lines that
    /// describe this module sat above `parse_forward_auth`, and rustdoc
    /// joined them into that function's documentation.
    #[test]
    fn the_test_module_description_documents_the_test_module() {
        let whole = include_str!("cli.rs");
        let marker = "/// Unit tests for CLI parsing, flag defaults, argument validation, and";
        let module = "\n/// file-vs-inline secret resolution.\n#[cfg(test)]\nmod tests {";
        assert_eq!(
            whole.matches(marker).count(),
            2,
            "the description and this test's copy of it"
        );
        assert!(
            whole.contains(&format!("{marker}{module}")),
            "the test module's description is not directly above `mod tests`"
        );
        let at = whole.find("\nfn parse_forward_auth(").unwrap_or(0);
        let doc: Vec<&str> = whole[..at]
            .lines()
            .rev()
            .take_while(|l| l.starts_with("///"))
            .collect();
        assert!(at > 0, "cli.rs no longer has parse_forward_auth");
        assert_eq!(
            doc.last().copied(),
            Some("/// `--vcon-forward-auth`: any value but an empty or blank one. A malformed"),
            "parse_forward_auth's doc comment starts with another item's text: {doc:?}"
        );
    }

    /// No help text claims an implication the binary does not perform.
    ///
    /// The class gate. `--mcp` said "Implies --no-tui" and refused anyway,
    /// because a help string is a promise and nothing was checking it. This
    /// reads the doc comments and requires every flag that claims to imply
    /// non-interactive mode to be one `normalize` actually sets.
    #[test]
    fn no_help_text_claims_an_implication_the_binary_does_not_perform() -> Result<(), TestError> {
        // Production source only. This test's own doc comment quotes the
        // string it searches for, and scanning the whole file made the gate
        // match its own documentation and report `<unknown>`. A scanner that
        // counts its own prose is measuring itself -- the fourth instance of
        // that shape in this repository, after the vendor scan, the overlay
        // count and the disclosure tag.
        let whole = include_str!("cli.rs");
        let src = whole.split("\nmod tests {").next().unwrap_or(whole);
        let normalize_at = src
            .find("fn normalize(&mut self)")
            .ok_or("cli.rs no longer has a normalize function")?;
        let normalize_end = src[normalize_at..]
            .find("\n    }")
            .map_or(src.len(), |e| normalize_at + e);
        // CODE lines only. The comment inside `normalize` names the flags it
        // sets and why, so matching the raw body made this gate pass on a
        // mutation that deleted the very line it checks for -- it was reading
        // the explanation instead of the assignment.
        //
        // `normalize` sets -N from `implying_no_tui`, the table it shares
        // with `.config/implies-no-tui.txt`, so the fields are read from that
        // function's code as well.
        let table_at = src
            .find("pub fn implying_no_tui(&self)")
            .ok_or("cli.rs no longer has the implying_no_tui table")?;
        let table_end = src[table_at..]
            .find("\n    }")
            .map_or(src.len(), |e| table_at + e);
        let normalize: String = src[normalize_at..normalize_end]
            .lines()
            .chain(src[table_at..table_end].lines())
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");

        // Doc lines promising the implication, and the field they sit above.
        let lines: Vec<&str> = src.lines().collect();
        let mut promises = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let l = line.trim();
            if !l.starts_with("///") {
                continue;
            }
            if !l.contains("Implies --no-tui") && !l.contains("Implies -N") {
                continue;
            }
            // The next `pub <field>:` below the doc block.
            let field = lines[i..]
                .iter()
                .take(30)
                .find_map(|c| c.trim().strip_prefix("pub "))
                .and_then(|c| c.split(':').next())
                .unwrap_or("<unknown>");
            promises.push(field.to_string());
        }

        assert!(
            !promises.is_empty(),
            "no flag claims to imply --no-tui; the scan is wrong and this gate \
             proves nothing"
        );
        for field in &promises {
            assert!(
                normalize.contains(field.as_str()),
                "`{field}` says it implies --no-tui and `normalize` does not \
                 set it, so the help makes a promise the binary breaks"
            );
        }
        Ok(())
    }

    /// The implication scan reads assignments, not the comments beside them.
    ///
    /// Written because the gate above passed a mutation that deleted the line
    /// it checks for: `normalize` carries a comment naming the flags it sets,
    /// and matching the raw body found the explanation instead of the code.
    /// That is the fourth gate in this repository to read prose as if it were
    /// source, so it gets a test of its own rather than a resolution to be
    /// careful.
    #[test]
    fn the_implication_scan_reads_code_and_not_comments() -> Result<(), TestError> {
        // A body whose ONLY mention of the field is in a comment must not
        // count as setting it.
        let commented = "// sets self.mcp_args.mcp\nlet x = 1;";
        let code_only: String = commented
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code_only.contains("mcp"),
            "stripping comments left the field name behind, so the gate can \
             still be satisfied by a comment: {code_only:?}"
        );

        let real = "self.mcp_args.mcp = true;";
        let kept: String = real
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            kept.contains("mcp"),
            "stripping comments removed real code; the gate would then report \
             every flag as unfulfilled"
        );
        Ok(())
    }

    /// Implicit and explicit `-N` reach the same state.
    ///
    /// `--mcp` now sets `no_tui` itself. If the implicit path differed from
    /// the explicit one in any other field, an operator who stopped typing
    /// `-N` would get a quietly different run -- which is worse than the
    /// refusal it replaced.
    #[test]
    fn mcp_with_and_without_an_explicit_no_tui_agree() -> Result<(), TestError> {
        let implicit = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--mcp"]);
        let explicit = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--mcp", "-N"]);

        assert_eq!(
            implicit.mode_args.no_tui, explicit.mode_args.no_tui,
            "the implied -N differs from the typed one"
        );
        assert_eq!(
            implicit.output_args.no_cli_print, explicit.output_args.no_cli_print,
            "`--mcp` alone suppresses CLI printing differently from `--mcp -N`, \
             so dropping the flag changes what the run writes"
        );
        assert_eq!(
            implicit.validate().is_ok(),
            explicit.validate().is_ok(),
            "one form validates and the other does not"
        );
        Ok(())
    }

    #[test]
    fn export_vcon_normalizes_to_non_interactive_and_owns_stdout() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--export-vcon", "a@b"]);
        assert!(
            cli.mode_args.no_tui,
            "--export-vcon must imply -N, or the container is written into a \
             TUI alternate screen and the run still exits 0"
        );
        assert!(
            cli.output_args.no_cli_print,
            "the container is on stdout, so the per-message stream must be off \
             -- one stray line and no vCon consumer can read the file"
        );

        // With a file to write to, stdout is nobody's document: the
        // per-message stream is left exactly as the operator set it.
        let cli = Cli::parse_from_args([
            "sipnab",
            "-I",
            "x.pcap",
            "--export-vcon",
            "a@b",
            "--vcon-out",
            "out.vcon",
        ]);
        assert!(cli.mode_args.no_tui);
        assert!(
            !cli.output_args.no_cli_print,
            "--vcon-out moves the container off stdout, so suppressing the \
             per-message stream would discard output nobody asked to lose"
        );

        // Neither implication fires without the flag.
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        assert_eq!(
            cli.mode_args.no_tui,
            cfg!(not(feature = "tui")),
            "nothing but the build decides the mode without the flag"
        );
        assert!(!cli.output_args.no_cli_print);
        Ok(())
    }

    /// The post-capture JSON outputs own stdout unless a per-message format
    /// was chosen (#823).
    ///
    /// Each of them used to arrive behind the default per-message text line,
    /// so `sipnab -N -I x.pcap --json-dialogs | jq` failed on the first line.
    #[test]
    fn post_capture_json_suppresses_only_the_default_message_line() -> Result<(), TestError> {
        for flag in [
            "--json-dialogs",
            "--json-stun",
            "--json-analyze",
            "--yang-analyze",
        ] {
            let cli = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", flag]);
            assert!(
                cli.output_args.no_cli_print,
                "{flag} alone left the text line on stdout ahead of its JSON"
            );

            for format in ["--json", "--json-pretty", "-T", "--fail2ban"] {
                let cli = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", flag, format]);
                assert!(
                    !cli.output_args.no_cli_print,
                    "{flag} with {format} discarded the per-message output the \
                     operator asked for"
                );
            }
        }
        Ok(())
    }

    /// A build carrying the exporter accepts `--export-vcon`.
    ///
    /// Paired with the refusal below. Both arms compile in every build and
    /// each runs in the one it describes, so neither can rot into an assertion
    /// nothing exercises.
    #[cfg(feature = "vcon")]
    #[test]
    fn export_vcon_validates_on_a_build_that_carries_the_exporter() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--export-vcon", "a@b"]);
        assert!(
            cli.validate().is_ok(),
            "this build carries the vcon feature and validate() still refused"
        );
        Ok(())
    }

    /// Every flag that only the `vcon` exporter reads, with a value where it
    /// takes one. `--vcon-out` is absent because clap already refuses it
    /// without `--export-vcon`, which is on this list.
    const VCON_ONLY_FLAGS: &[&[&str]] = &[
        &["--export-vcon", "a@b"],
        &[
            "--export-vcon-when",
            "duration >= 0",
            "--export-vcon-dir",
            "out",
        ],
        &["--vcon-digest"],
        &["--vcon-max-inline-media", "4"],
        &["--api", "127.0.0.1:0", "--api-allow-vcon-fetch"],
        &["--mcp", "--mcp-allow-vcon-fetch"],
    ];

    /// VCON-NOFEAT-1: a build without the exporter used to refuse only
    /// `--export-vcon`. `--export-vcon-when` and `--export-vcon-dir` ran, exited
    /// 0 and wrote nothing -- the musl tarballs and -noaudio packages ship
    /// without `vcon`. Driven with `has_exporter = false` so it runs in every
    /// build, including the ones CI tests, which all carry the feature.
    #[test]
    fn every_vcon_flag_is_refused_by_a_build_without_the_exporter() -> Result<(), TestError> {
        for flags in VCON_ONLY_FLAGS {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend_from_slice(flags);
            let cli = Cli::parse_from_args(argv);
            let message = cli
                .vcon_refusal(false)
                .ok_or_else(|| format!("{flags:?} was not refused by a build without vcon"))?;
            for flag in flags.iter().filter(|f| f.starts_with("--")) {
                assert!(
                    message.contains(flag),
                    "the refusal must name {flag}: {message}"
                );
            }
            assert!(
                message.contains("--features"),
                "the refusal must say what builds a binary that can: {message}"
            );
        }
        Ok(())
    }

    /// The same flags are fine in a build that carries the exporter, and a run
    /// that names no vCon flag is never refused in either.
    #[test]
    fn only_a_vcon_flag_in_a_build_without_vcon_is_refused() -> Result<(), TestError> {
        for flags in VCON_ONLY_FLAGS {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend_from_slice(flags);
            assert_eq!(
                Cli::parse_from_args(argv).vcon_refusal(true),
                None,
                "{flags:?}"
            );
        }
        let plain = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        assert_eq!(plain.vcon_refusal(false), None);
        assert_eq!(plain.vcon_refusal(true), None);
        Ok(())
    }

    /// LIVE-VCON-1: a live `--export-vcon-when` writes each container on a
    /// sweep while the capture runs, and a signal-stopped live run writes
    /// nothing at its end. `--redact-map` and `--content-deny-tombstone` only
    /// write at the end of a run, so on a live run the reverse map or the
    /// tombstones would never be written. Refused, with the reason and the
    /// `-I` alternative in the message.
    #[test]
    fn a_live_vcon_export_refuses_the_flags_that_only_write_at_the_end() -> Result<(), TestError> {
        let live = ["sipnab", "-N", "-d", "any"];
        let hep = ["sipnab", "-N", "--hep-listen", "127.0.0.1:9060"];
        let export = [
            "--export-vcon-when",
            "state == 'Completed'",
            "--export-vcon-dir",
            "/tmp/spool",
        ];
        let end_only: [&[&str]; 3] = [
            &["--redact"],
            &["--redact", "--redact-map", "/tmp/map.json"],
            &[
                "--content-deny-header",
                "X-No-Record",
                "--content-deny-tombstone",
            ],
        ];
        for source in [&live[..], &hep[..]] {
            for extra in end_only {
                let mut argv: Vec<&str> = source.to_vec();
                argv.extend_from_slice(&export);
                argv.extend_from_slice(extra);
                let cli = Cli::parse_from_args(argv.clone());
                let refusal = cli
                    .live_vcon_refusal()
                    .ok_or_else(|| format!("{argv:?} was not refused"))?;
                let named = extra
                    .iter()
                    .rev()
                    .find(|f| f.starts_with("--"))
                    .ok_or("every case names a flag")?;
                assert!(
                    refusal.contains(named),
                    "the refusal must name {named}: {refusal}"
                );
                assert!(
                    refusal.contains("-I"),
                    "the refusal must say the flag works with -I: {refusal}"
                );
                assert!(
                    matches!(cli.validate(), Err(crate::Error::CliValidation(_))),
                    "validate() must refuse {argv:?}"
                );
            }
        }
        Ok(())
    }

    /// The same flags on a `-I` run, and a live export without them, are not
    /// refused: the rule is about live runs and end-of-run-only flags together.
    #[test]
    fn a_file_run_or_a_live_run_without_end_only_flags_is_not_refused() -> Result<(), TestError> {
        let file = Cli::parse_from_args([
            "sipnab",
            "-N",
            "-I",
            "x.pcap",
            "--export-vcon-when",
            "state == 'Completed'",
            "--export-vcon-dir",
            "/tmp/spool",
            "--redact",
            "--redact-map",
            "/tmp/map.json",
            "--content-deny-header",
            "X-No-Record",
            "--content-deny-tombstone",
        ]);
        assert_eq!(file.live_vcon_refusal(), None);
        let live = Cli::parse_from_args([
            "sipnab",
            "-N",
            "-d",
            "any",
            "--export-vcon-when",
            "state == 'Completed'",
            "--export-vcon-dir",
            "/tmp/spool",
            "--content-deny-header",
            "X-No-Record",
        ]);
        assert_eq!(live.live_vcon_refusal(), None);
        Ok(())
    }

    /// STOP-AUDIT-1: a live `--export-vcon <CALL-ID>` is a live export, so the
    /// call's container is written when the call ends and a stop writes
    /// nothing. The same flag on a `-I` run is not.
    #[test]
    fn a_live_single_call_export_is_a_live_export() -> Result<(), TestError> {
        for source in [
            &["sipnab", "-N", "-d", "any"][..],
            &["sipnab", "-N", "--hep-listen", "127.0.0.1:9060"][..],
        ] {
            let mut argv = source.to_vec();
            argv.extend_from_slice(&["--export-vcon", "c@x", "--vcon-out", "/tmp/one.json"]);
            assert!(
                Cli::parse_from_args(argv.clone()).exports_vcon_live(),
                "{argv:?} is a live export"
            );
        }
        let file = Cli::parse_from_args([
            "sipnab",
            "-N",
            "-I",
            "x.pcap",
            "--export-vcon",
            "c@x",
            "--vcon-out",
            "/tmp/one.json",
        ]);
        assert!(!file.exports_vcon_live(), "a -I run writes at its end");
        Ok(())
    }

    /// STOP-AUDIT-1: `--redact` (and `--redact-map`) on a live `--export-vcon`
    /// is refused like on a live `--export-vcon-when`: the map is written at
    /// the end of a run, which a stopped live run never reaches. The message
    /// names the export flag the operator actually gave.
    #[test]
    fn a_live_single_call_export_refuses_redaction() -> Result<(), TestError> {
        for extra in [
            &["--redact"][..],
            &["--redact", "--redact-map", "/tmp/map.json"][..],
        ] {
            let mut argv = vec![
                "sipnab",
                "-N",
                "--hep-listen",
                "127.0.0.1:9060",
                "--export-vcon",
                "c@x",
                "--vcon-out",
                "/tmp/one.json",
            ];
            argv.extend_from_slice(extra);
            let cli = Cli::parse_from_args(argv.clone());
            let refusal = cli
                .live_vcon_refusal()
                .ok_or_else(|| format!("{argv:?} was not refused"))?;
            let named = extra
                .iter()
                .rev()
                .find(|f| f.starts_with("--"))
                .ok_or("every case names a flag")?;
            assert!(refusal.contains(named), "must name {named}: {refusal}");
            assert!(
                refusal.contains("--export-vcon ") && !refusal.contains("--export-vcon-when"),
                "must name the export flag given: {refusal}"
            );
            assert!(
                matches!(cli.validate(), Err(crate::Error::CliValidation(_))),
                "validate() must refuse {argv:?}"
            );
        }
        Ok(())
    }

    /// `validate()` asks the rule with this build's own answer, so the wiring
    /// is exercised in every build: refused exactly when `vcon` is absent.
    #[test]
    fn validate_refuses_vcon_flags_exactly_when_the_build_lacks_vcon() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "-I",
            "x.pcap",
            "--export-vcon-when",
            "duration >= 0",
            "--export-vcon-dir",
            "out",
        ]);
        let refused = cli
            .validate()
            .err()
            .is_some_and(|e| e.to_string().contains("--export-vcon-when"));
        assert_eq!(refused, !cfg!(feature = "vcon"));
        Ok(())
    }

    /// A build without the exporter refuses `--export-vcon` before capture.
    ///
    /// Refused in `validate()` rather than at the point of use, because the
    /// point of use is after the whole capture has been read: an operator
    /// would pay for the read and only then learn the binary could never have
    /// written the file.
    #[cfg(not(feature = "vcon"))]
    #[test]
    fn export_vcon_is_refused_when_the_build_carries_no_exporter() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap", "--export-vcon", "a@b"]);
        let err = cli
            .validate()
            .err()
            .ok_or("a build with no exporter must refuse the flag")?;
        let message = err.to_string();
        assert!(
            message.contains("vcon"),
            "the refusal must name the missing feature: {message}"
        );
        assert!(
            message.contains("--features"),
            "the refusal must name what produces a binary that can: {message}"
        );
        Ok(())
    }

    /// Rotation defaults on; `--no-rotate` opts out; when both flags are
    /// given the last one wins.
    #[test]
    fn rotate_defaults_on_and_negation_works() -> Result<(), TestError> {
        // default: rotate on
        assert!(Cli::parse_from_args(["sipnab"]).rotate_enabled());
        // explicit --rotate / -R: still on (affirms the default, back-compat)
        assert!(Cli::parse_from_args(["sipnab", "--rotate"]).rotate_enabled());
        assert!(Cli::parse_from_args(["sipnab", "-R"]).rotate_enabled());
        // --no-rotate opts out → drop-new-at-capacity
        assert!(!Cli::parse_from_args(["sipnab", "--no-rotate"]).rotate_enabled());
        // last flag wins when both are given
        assert!(!Cli::parse_from_args(["sipnab", "--rotate", "--no-rotate"]).rotate_enabled());
        assert!(Cli::parse_from_args(["sipnab", "--no-rotate", "--rotate"]).rotate_enabled());
        Ok(())
    }

    /// `--setup-caps` parses into the capability-setup boolean.
    #[test]
    fn setup_caps_flag_parses() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "--setup-caps"]);
        assert!(cli.privilege_args.setup_caps);
        Ok(())
    }

    /// `--resolve`, `--reverse-dns`, and repeatable `--names` files parse.
    #[test]
    fn name_resolution_flags_parse() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "--resolve",
            "--reverse-dns",
            "--names",
            "/etc/hosts",
            "--names",
            "/tmp/names",
        ]);
        assert!(cli.name_args.resolve);
        assert!(cli.name_args.reverse_dns);
        assert_eq!(
            cli.name_args.names,
            vec!["/etc/hosts".to_string(), "/tmp/names".to_string()]
        );
        Ok(())
    }

    /// `-B`/`--buffer` and `--buffer-budget` parse numbers and reject
    /// non-numeric values.
    #[test]
    fn buffer_flags_parse_and_reject_invalid() -> Result<(), TestError> {
        // Kernel capture buffer (--buffer / -B).
        assert_eq!(
            Cli::parse_from_args(["sipnab", "--buffer", "32"])
                .capture_args
                .buffer,
            Some(32)
        );
        assert_eq!(
            Cli::parse_from_args(["sipnab", "-B", "16"])
                .capture_args
                .buffer,
            Some(16)
        );
        // In-flight queue memory budget (--buffer-budget).
        let cli = Cli::parse_from_args(["sipnab", "--buffer-budget", "128"]);
        assert_eq!(cli.capture_args.buffer_budget, Some(128));
        assert_eq!(
            Cli::parse_from_args(["sipnab"]).capture_args.buffer_budget,
            None
        );
        // Non-numeric values are rejected by clap.
        assert!(Cli::try_parse_from(["sipnab", "--buffer-budget", "huge"]).is_err());
        assert!(Cli::try_parse_from(["sipnab", "--buffer", "huge"]).is_err());
        Ok(())
    }

    /// `--from-to-mode` parses the kebab-case modes, is `None` when
    /// absent, and rejects unknown values.
    #[test]
    fn from_to_mode_flag_parses_and_rejects_invalid() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "--from-to-mode", "host-port"]);
        assert_eq!(cli.name_args.from_to_mode, Some(FromToModeArg::HostPort));
        let cli = Cli::parse_from_args(["sipnab", "--from-to-mode", "user-host-port"]);
        assert_eq!(
            cli.name_args.from_to_mode,
            Some(FromToModeArg::UserHostPort)
        );
        // Absent → None (falls back to config/default).
        assert_eq!(
            Cli::parse_from_args(["sipnab"]).name_args.from_to_mode,
            None
        );
        // Invalid value is rejected by clap (I4).
        assert!(Cli::try_parse_from(["sipnab", "--from-to-mode", "bogus"]).is_err());
        Ok(())
    }

    /// `--strip-secrets OUTPUT` parses alongside `-I`.
    #[test]
    fn strip_secrets_flag_parses() -> Result<(), TestError> {
        let cli =
            Cli::parse_from_args(["sipnab", "-I", "in.pcapng", "--strip-secrets", "out.pcapng"]);
        assert_eq!(cli.name_args.strip_secrets.as_deref(), Some("out.pcapng"));
        Ok(())
    }

    /// Device, input/output pcap, `--no-rtp`, and `--multi-device` parse.
    #[test]
    fn capture_flags_parse() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "-d",
            "eth0",
            "-I",
            "in.pcap",
            "-O",
            "out.pcap",
            "--no-rtp",
            "--multi-device",
        ]);
        assert_eq!(cli.capture_args.device.as_deref(), Some("eth0"));
        assert_eq!(cli.primary_input(), Some("in.pcap"));
        assert_eq!(cli.capture_args.output.as_deref(), Some("out.pcap"));
        assert!(cli.capture_args.no_rtp);
        assert!(cli.capture_args.multi_device);
        Ok(())
    }

    /// Header filters (`--from`/`--to`/`--ua`) and the `-i`/`-v`/`-w`
    /// match modifiers parse.
    #[test]
    fn matching_flags_parse() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab", "--from", "alice", "--to", "bob", "--ua", "friendly", "-i", "-v", "-w",
        ]);
        assert_eq!(cli.matching_args.from.as_deref(), Some("alice"));
        assert_eq!(cli.matching_args.to.as_deref(), Some("bob"));
        assert_eq!(cli.matching_args.ua.as_deref(), Some("friendly"));
        assert!(cli.matching_args.ignore_case);
        assert!(cli.matching_args.invert);
        assert!(cli.matching_args.word);
        Ok(())
    }

    /// `-N` is required for an output flag exactly when the build has a TUI
    /// that would own the terminal. Holds in every feature set.
    #[test]
    fn an_output_flag_needs_no_tui_only_in_a_build_with_a_tui() -> Result<(), TestError> {
        for flag in ["--json", "--report", "--json-dialogs"] {
            let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap", flag]);
            assert_eq!(
                cli.validate().is_err(),
                cfg!(feature = "tui"),
                "{flag} without -N is refused exactly when the build has the `tui` feature"
            );
            let headless = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", flag]);
            assert!(
                headless.validate().is_ok(),
                "{flag} with -N is accepted in every build"
            );
        }
        Ok(())
    }

    /// `--tui-audit-file` is refused for the reason that holds in the build.
    /// With a TUI it is refused beside `-N`, and the remedy is to drop `-N`.
    /// Without one, no flag can be dropped to get a TUI: the refusal names
    /// the missing feature, with or without `-N`. Holds in every feature set.
    #[test]
    fn a_tui_audit_file_is_refused_for_the_reason_that_holds_in_the_build() -> Result<(), TestError>
    {
        for headless in [false, true] {
            let mut args = vec!["sipnab", "-I", "x.pcap", "--tui-audit-file", "trail.log"];
            if headless {
                args.push("-N");
            }
            let refusal = Cli::parse_from_args(args)
                .validate()
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            if cfg!(feature = "tui") {
                assert_eq!(
                    refusal.contains("or drop -N"),
                    headless,
                    "with a TUI the flag is refused exactly beside -N: {refusal:?}"
                );
                assert!(
                    !refusal.contains("not compiled in"),
                    "a build with the TUI does not say it lacks it: {refusal:?}"
                );
            } else {
                assert_eq!(
                    refusal,
                    "--tui-audit-file requires the 'tui' feature (not compiled in): this \
                     build runs no TUI. Use --run-provenance-file to record how a run was \
                     invoked",
                    "without a TUI the refusal names the feature (-N given: {headless})"
                );
            }
        }
        Ok(())
    }

    /// A run that prints as `-N` does only because the build has no TUI says
    /// so, once, when stderr is a terminal. Holds in every feature set: with
    /// the `tui` feature no parsed run is in that state.
    #[test]
    fn a_run_that_is_headless_only_by_its_build_says_so_on_a_terminal() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        assert_eq!(
            cli.mode_args.no_tui_by_build,
            cfg!(not(feature = "tui")),
            "no -N and no flag that implies it: headless by the build exactly without `tui`"
        );
        assert_eq!(
            cli.no_tui_build_notice(true),
            cfg!(not(feature = "tui")).then_some(NO_TUI_BUILD_NOTICE),
            "on a terminal the notice is printed exactly in a build without `tui`"
        );
        assert_eq!(
            cli.no_tui_build_notice(false),
            None,
            "stderr that is not a terminal gets no notice in any build"
        );
        Ok(())
    }

    /// The user who asked for the headless run, with `-N` or a flag that
    /// implies it, or who asked for an output, is told nothing.
    #[test]
    fn a_run_that_asked_for_no_tui_or_for_an_output_gets_no_notice() -> Result<(), TestError> {
        for args in [
            vec!["sipnab", "-N", "-I", "x.pcap"],
            vec!["sipnab", "--no-tui", "-I", "x.pcap"],
            vec!["sipnab", "-I", "x.pcap", "--call-report", "all"],
        ] {
            let cli = Cli::parse_from_args(args.clone());
            assert!(
                !cli.mode_args.no_tui_by_build,
                "{args:?} asks for the headless run itself"
            );
            assert_eq!(
                cli.no_tui_build_notice(true),
                None,
                "{args:?} gets no notice"
            );
        }
        // An output flag without -N parses only in a build without `tui`.
        // The state is set by hand so the rule is held in every build.
        let mut asked_output = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", "--json"]);
        asked_output.mode_args.no_tui_by_build = true;
        assert_eq!(
            asked_output.no_tui_build_notice(true),
            None,
            "--json asks for output, so the output is no surprise"
        );
        Ok(())
    }

    /// The rule itself, with the state set by hand so it runs in every
    /// build: headless by the build, no output asked, stderr a terminal.
    #[test]
    fn the_notice_needs_the_build_state_a_terminal_and_no_output_flag() -> Result<(), TestError> {
        let mut cli = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        assert_eq!(
            cli.no_tui_build_notice(true),
            None,
            "-N was given: not headless by the build"
        );
        cli.mode_args.no_tui_by_build = true;
        assert_eq!(
            cli.no_tui_build_notice(true),
            Some(NO_TUI_BUILD_NOTICE),
            "headless by the build, on a terminal, no output flag"
        );
        assert_eq!(
            cli.no_tui_build_notice(false),
            None,
            "the same run with stderr redirected"
        );
        assert!(
            !NO_TUI_BUILD_NOTICE.contains('\n'),
            "the notice is one line: {NO_TUI_BUILD_NOTICE:?}"
        );
        assert!(
            NO_TUI_BUILD_NOTICE.contains("no terminal UI") && NO_TUI_BUILD_NOTICE.contains("-N"),
            "it names what the build lacks and the flag whose output this is: \
             {NO_TUI_BUILD_NOTICE:?}"
        );
        Ok(())
    }

    /// An MCP opt-in that acts on the process is refused beside the TUI, so
    /// it is refused without `-N` exactly when the build has a TUI to raise.
    /// Holds in every feature set.
    #[test]
    fn a_process_level_mcp_opt_in_needs_no_tui_only_in_a_build_with_a_tui() -> Result<(), TestError>
    {
        let cli = Cli::parse_from_args([
            "sipnab",
            "-I",
            "x.pcap",
            "--mcp",
            "--mcp-transport",
            "http",
            "--mcp-allow-shutdown",
        ]);
        assert_eq!(
            cli.mcp_beside_tui_refusal().is_some(),
            cfg!(feature = "tui"),
            "--mcp-allow-shutdown without -N is refused exactly when the build has a TUI"
        );
        Ok(())
    }

    /// `validate` rejects `--json` without `-N` and accepts it with `-N`, in
    /// a build with the `tui` feature. A build without it has no TUI, and
    /// `normalize` makes every run of it the run `-N` asks for.
    #[cfg(feature = "tui")]
    #[test]
    fn output_flags_require_no_tui() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "--json"]);
        assert!(cli.validate().is_err());

        let cli = Cli::parse_from_args(["sipnab", "-N", "--json"]);
        assert!(cli.validate().is_ok());
        Ok(())
    }

    /// `--call-report` implies non-interactive output, so output flags
    /// validate without an explicit `-N`.
    #[test]
    fn call_report_bypasses_no_tui_requirement() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "--json", "--call-report", "abc123"]);
        assert!(cli.validate().is_ok());
        Ok(())
    }

    /// `--kill-scanner`, `--fraud-detect`, and repeatable `--alert` parse.
    #[test]
    fn security_flags_parse() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "--kill-scanner",
            "--fraud-detect",
            "--alert",
            "syslog",
            "--alert",
            "json",
        ]);
        assert!(cli.security_args.kill_scanner);
        assert!(cli.security_args.fraud_detect);
        assert_eq!(cli.security_args.alert, vec!["syslog", "json"]);
        Ok(())
    }

    /// Trailing positional words are collected verbatim as the BPF filter.
    #[test]
    fn bpf_filter_positional() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "host", "10.0.0.1", "and", "port", "5060"]);
        assert_eq!(
            cli.bpf_filter,
            vec!["host", "10.0.0.1", "and", "port", "5060"]
        );
        Ok(())
    }

    /// `-S`/`--limitlen` and `--no-reassembly` parse; both default off.
    #[test]
    fn limitlen_and_no_reassembly_flags_parse() -> Result<(), TestError> {
        // Short form.
        let cli = Cli::parse_from_args(["sipnab", "-S", "512", "--no-reassembly"]);
        assert_eq!(cli.capture_args.limitlen, Some(512));
        assert!(cli.capture_args.no_reassembly);
        // Long form (`--limitlen`).
        let long = Cli::parse_from_args(["sipnab", "--limitlen", "256"]);
        assert_eq!(long.capture_args.limitlen, Some(256));
        let d = Cli::parse_from_args(["sipnab"]);
        assert_eq!(d.capture_args.limitlen, None);
        assert!(!d.capture_args.no_reassembly);
        Ok(())
    }

    /// `--hep-id` and `--hep-auth` parse; both are `None` when absent.
    #[test]
    fn hep_id_and_auth_flags_parse() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "--hep-send",
            "127.0.0.1:9",
            "--hep-id",
            "7",
            "--hep-auth",
            "secret",
        ]);
        assert_eq!(cli.hep_args.hep_id, Some(7));
        assert_eq!(cli.hep_args.hep_auth.as_deref(), Some("secret"));
        let none = Cli::parse_from_args(["sipnab"]);
        assert_eq!(none.hep_args.hep_id, None);
        assert_eq!(none.hep_args.hep_auth, None);
        Ok(())
    }

    /// `-p` and `--no-promisc` both set the flag; it defaults off.
    #[test]
    fn no_promisc_short_and_long_flags() -> Result<(), TestError> {
        assert!(
            Cli::parse_from_args(["sipnab", "-p"])
                .capture_args
                .no_promisc
        );
        assert!(
            Cli::parse_from_args(["sipnab", "--no-promisc"])
                .capture_args
                .no_promisc
        );
        assert!(!Cli::parse_from_args(["sipnab"]).capture_args.no_promisc);
        Ok(())
    }

    /// `--capture-tunnels` takes an optional value: bare it means the three
    /// IANA tunnel ports, with `=` it means exactly what was typed, and absent
    /// it stays `None` so the auto-filter keeps its narrow default.
    ///
    /// The bare form's default is the `TUNNEL_PORTS_DEFAULT_LIST` constant the
    /// filter builder resolves, so the flag's advertised default and the ports
    /// actually captured cannot drift apart.
    #[test]
    fn capture_tunnels_optional_value() -> Result<(), TestError> {
        assert_eq!(
            Cli::parse_from_args(["sipnab", "--capture-tunnels"])
                .capture_args
                .capture_tunnels
                .as_deref(),
            Some(crate::app::bootstrap::TUNNEL_PORTS_DEFAULT_LIST)
        );
        assert_eq!(
            Cli::parse_from_args(["sipnab", "--capture-tunnels=8472"])
                .capture_args
                .capture_tunnels
                .as_deref(),
            Some("8472")
        );
        assert_eq!(
            Cli::parse_from_args(["sipnab"])
                .capture_args
                .capture_tunnels
                .as_deref(),
            None
        );
        Ok(())
    }

    /// `--kill-spoof` defaults to auto, parses raw/ephemeral, and rejects
    /// unknown modes.
    #[test]
    fn kill_spoof_flag_parses_with_auto_default() -> Result<(), TestError> {
        assert_eq!(
            Cli::parse_from_args(["sipnab"]).security_args.kill_spoof,
            KillSpoof::Auto
        );
        assert_eq!(
            Cli::parse_from_args(["sipnab", "--kill-spoof", "raw"])
                .security_args
                .kill_spoof,
            KillSpoof::Raw
        );
        assert_eq!(
            Cli::parse_from_args(["sipnab", "--kill-spoof", "ephemeral"])
                .security_args
                .kill_spoof,
            KillSpoof::Ephemeral
        );
        // Unknown mode is rejected by clap's value-enum parsing.
        assert!(Cli::try_parse_from(["sipnab", "--kill-spoof", "bogus"]).is_err());
        Ok(())
    }

    /// `-K`/`--kill-target` is repeatable and does not steal the trailing
    /// BPF positional.
    #[test]
    fn kill_target_repeatable_and_coexists() -> Result<(), TestError> {
        let cli = Cli::parse_from_args([
            "sipnab",
            "-K",
            "10.0.0.1:5060-5090",
            "--kill-target",
            "192.168.1.5",
            "host 10.0.0.1",
        ]);
        assert_eq!(
            cli.security_args.kill_target,
            vec!["10.0.0.1:5060-5090", "192.168.1.5"]
        );
        assert_eq!(cli.bpf_filter, vec!["host 10.0.0.1"]);
        Ok(())
    }

    /// `validate` fails fast on a malformed `--kill-target` spec.
    #[test]
    fn validate_rejects_bad_kill_target() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-K", "not-an-ip"]);
        let err = cli.validate().err().ok_or("expected an error, got Ok")?;
        assert!(err.to_string().contains("--kill-target"));
        Ok(())
    }

    /// Two keylog sources are ambiguous, so `validate` refuses rather than
    /// silently picking one and decrypting nothing the operator expected.
    #[test]
    fn validate_rejects_two_keylog_sources() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "--keylog", "/run/k", "--keylog-fd", "3"]);
        let err = cli
            .validate()
            .err()
            .ok_or("--keylog and --keylog-fd name different sources")?;
        let msg = err.to_string();
        assert!(msg.contains("--keylog-fd"), "names the flag: {msg}");
        assert!(msg.contains("--keylog"), "names both flags: {msg}");
        Ok(())
    }

    /// A descriptor must be one sipnab could actually have inherited.
    ///
    /// Written `--keylog-fd=-1`, because clap reads a bare `-1` as a flag and
    /// rejects it at parse time — which never reaches the check under test.
    #[test]
    fn validate_rejects_a_negative_keylog_fd() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "--keylog-fd=-1"]);
        let err = cli
            .validate()
            .err()
            .ok_or("a negative descriptor is not one")?;
        assert!(err.to_string().contains("--keylog-fd"));
        Ok(())
    }

    /// `--keylog-fd` on its own is a complete, valid keylog configuration.
    #[test]
    fn validate_accepts_keylog_fd_alone() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "--keylog-fd", "3"]);
        assert!(cli.validate().is_ok());
        assert_eq!(cli.tls_args.keylog_fd, Some(3));
        Ok(())
    }

    /// `validate` accepts well-formed v4 port-range and bracketed v6 targets.
    #[test]
    fn validate_accepts_good_kill_targets() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "-K", "10.0.0.1:5060-5090", "-K", "[::1]:5060"]);
        assert!(cli.validate().is_ok());
        Ok(())
    }

    /// `-e` and `--match` both set the payload match expression.
    #[test]
    fn match_expr_short_and_long_flags() -> Result<(), TestError> {
        let short = Cli::parse_from_args(["sipnab", "-e", "INVITE sip:"]);
        assert_eq!(
            short.matching_args.match_expr.as_deref(),
            Some("INVITE sip:")
        );

        let long = Cli::parse_from_args(["sipnab", "--match", "sipsak"]);
        assert_eq!(long.matching_args.match_expr.as_deref(), Some("sipsak"));

        let none = Cli::parse_from_args(["sipnab"]);
        assert_eq!(none.matching_args.match_expr, None);
        Ok(())
    }

    /// `--proto-number` (long-only) parses; defaults off.
    #[test]
    fn proto_number_flag_parses() -> Result<(), TestError> {
        // Long-only: `-N` is already taken by `--no-tui`.
        assert!(
            Cli::parse_from_args(["sipnab", "--proto-number"])
                .output_args
                .proto_number
        );
        assert!(!Cli::parse_from_args(["sipnab"]).output_args.proto_number);
        Ok(())
    }

    /// `--show-empty` and its `--full` alias both set the flag.
    #[test]
    fn show_empty_flag_and_full_alias_parse() -> Result<(), TestError> {
        assert!(
            Cli::parse_from_args(["sipnab", "--show-empty"])
                .output_args
                .show_empty
        );
        // `--full` is a visible alias of --show-empty.
        assert!(
            Cli::parse_from_args(["sipnab", "--full"])
                .output_args
                .show_empty
        );
        assert!(!Cli::parse_from_args(["sipnab"]).output_args.show_empty);
        Ok(())
    }

    /// `-x` and `--quiet-bad-parse` both set the flag; defaults off.
    #[test]
    fn quiet_bad_parse_short_and_long_flags() -> Result<(), TestError> {
        assert!(
            Cli::parse_from_args(["sipnab", "-x"])
                .capture_args
                .quiet_bad_parse
        );
        assert!(
            Cli::parse_from_args(["sipnab", "--quiet-bad-parse"])
                .capture_args
                .quiet_bad_parse
        );
        assert!(
            !Cli::parse_from_args(["sipnab"])
                .capture_args
                .quiet_bad_parse
        );
        Ok(())
    }

    /// `-x` help says how to see the notice it silences: `SIPNAB_LOG=debug`.
    ///
    /// It said "visible under -v", and `-v` is `--invert`, which inverts the
    /// match and changes no log level. The notice is a `debug` event, so
    /// only the log filter shows it (`pipeline` tests pin that level).
    #[test]
    fn quiet_bad_parse_help_names_the_log_level_that_shows_the_notice() -> Result<(), TestError> {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "quiet_bad_parse")
            .ok_or("no --quiet-bad-parse argument")?;
        let help = arg
            .get_long_help()
            .or_else(|| arg.get_help())
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(help.contains("SIPNAB_LOG=debug"), "{help}");
        assert!(!help.contains("-v"), "-v is --invert: {help}");
        Ok(())
    }

    /// The `-e` payload expression and the trailing BPF positional stay
    /// independent — neither steals the other's tokens.
    #[test]
    fn match_expr_coexists_with_bpf_positional() -> Result<(), TestError> {
        // The payload match-expression (-e) and the trailing BPF positional
        // are independent: neither steals the other's tokens.
        let cli = Cli::parse_from_args(["sipnab", "-e", "friendly-scanner", "host", "10.0.0.1"]);
        assert_eq!(
            cli.matching_args.match_expr.as_deref(),
            Some("friendly-scanner")
        );
        assert_eq!(cli.bpf_filter, vec!["host", "10.0.0.1"]);
        Ok(())
    }

    /// The validation error names every offending output flag at once, in a
    /// build with the `tui` feature, the only one where `-N` is required.
    #[cfg(feature = "tui")]
    #[test]
    fn validate_multiple_output_flags() -> Result<(), TestError> {
        let cli = Cli::parse_from_args(["sipnab", "--json", "--report", "--fail2ban"]);
        let err = cli.validate().err().ok_or("expected an error, got Ok")?;
        assert!(err.to_string().contains("--json"));
        assert!(err.to_string().contains("--report"));
        assert!(err.to_string().contains("--fail2ban"));
        Ok(())
    }

    /// Every `[quality]` key moves the band a measurement lands in, and every
    /// flag outranks the key it shadows.
    ///
    /// The assertion is on the BAND, not on the field holding the number. Eight
    /// keys that deserialize and are then never consulted is exactly the defect
    /// this wiring exists to prevent, and a field-equality test passes just as
    /// happily when nothing downstream reads the value. Banding a measurement
    /// is the effect an operator sees, so that is what is checked.
    ///
    /// All eight are covered rather than one representative, because the
    /// precedence chain is written out per field: a copy-paste slip in the
    /// seventh is invisible to a test that exercises the first.
    #[test]
    fn every_quality_key_moves_its_band_and_every_flag_outranks_its_key() -> Result<(), TestError> {
        use crate::rtp::bands::{Band, QualityBands};

        /// One boundary: how to set it from a file, how to set it from the
        /// command line, and a measurement whose band moves when it does.
        struct Case {
            key: &'static str,
            flag: &'static str,
            set_key: fn(&mut crate::config::QualityConfig),
            band_of: fn(&QualityBands, f64) -> Band,
            measurement: f64,
            /// The band the measurement falls in with nothing overridden.
            shipped: Band,
            /// The band it moves to once the file sets this boundary.
            with_key: Band,
            /// A flag value chosen to put the measurement back in `shipped`,
            /// so "the flag won" and "the key was ignored" cannot look alike.
            flag_value: &'static str,
        }

        let cases = [
            Case {
                key: "jitter_warn_ms",
                flag: "--jitter-warn-ms",
                set_key: |q| q.jitter_warn_ms = Some(10.0),
                band_of: |b, v| b.jitter(v),
                measurement: 12.0,
                shipped: Band::Good,
                with_key: Band::Warning,
                flag_value: "20",
            },
            Case {
                key: "jitter_bad_ms",
                flag: "--jitter-bad-ms",
                set_key: |q| q.jitter_bad_ms = Some(35.0),
                band_of: |b, v| b.jitter(v),
                measurement: 40.0,
                shipped: Band::Warning,
                with_key: Band::Bad,
                flag_value: "45",
            },
            Case {
                key: "loss_warn_pct",
                flag: "--loss-warn-pct",
                set_key: |q| q.loss_warn_pct = Some(0.25),
                band_of: |b, v| b.loss(v),
                measurement: 0.5,
                shipped: Band::Good,
                with_key: Band::Warning,
                flag_value: "0.75",
            },
            Case {
                key: "loss_bad_pct",
                flag: "--loss-bad-pct",
                set_key: |q| q.loss_bad_pct = Some(2.0),
                band_of: |b, v| b.loss(v),
                measurement: 3.0,
                shipped: Band::Warning,
                with_key: Band::Bad,
                flag_value: "4",
            },
            Case {
                key: "mos_warn",
                flag: "--mos-warn",
                set_key: |q| q.mos_warn = Some(4.3),
                band_of: |b, v| b.mos(v),
                measurement: 4.2,
                shipped: Band::Good,
                with_key: Band::Warning,
                flag_value: "4.1",
            },
            Case {
                key: "mos_bad",
                flag: "--mos-bad",
                set_key: |q| q.mos_bad = Some(3.6),
                band_of: |b, v| b.mos(v),
                measurement: 3.5,
                shipped: Band::Warning,
                with_key: Band::Bad,
                flag_value: "3.4",
            },
            Case {
                key: "rtt_warn_ms",
                flag: "--rtt-warn-ms",
                set_key: |q| q.rtt_warn_ms = Some(150.0),
                band_of: |b, v| b.rtt(v),
                measurement: 200.0,
                shipped: Band::Good,
                with_key: Band::Warning,
                flag_value: "250",
            },
            Case {
                key: "rtt_bad_ms",
                flag: "--rtt-bad-ms",
                set_key: |q| q.rtt_bad_ms = Some(500.0),
                band_of: |b, v| b.rtt(v),
                measurement: 600.0,
                shipped: Band::Warning,
                with_key: Band::Bad,
                flag_value: "700",
            },
        ];

        let bare = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);

        for c in &cases {
            // Anti-vacuity: the measurement must start where the case claims,
            // or a "moved" band below would be the fixture and not the wiring.
            let shipped = bare.quality_bands(&crate::config::Config::default());
            assert_eq!(
                (c.band_of)(&shipped, c.measurement),
                c.shipped,
                "{}: {} must start in {:?}, or this case proves nothing",
                c.key,
                c.measurement,
                c.shipped
            );

            let mut tuned = crate::config::Config::default();
            (c.set_key)(&mut tuned.quality);
            assert_eq!(
                (c.band_of)(&bare.quality_bands(&tuned), c.measurement),
                c.with_key,
                "[quality] {} must reach the bands the views paint from",
                c.key
            );

            let flagged = Cli::parse_from_args(["sipnab", "-I", "x.pcap", c.flag, c.flag_value]);
            assert_eq!(
                (c.band_of)(&flagged.quality_bands(&tuned), c.measurement),
                c.shipped,
                "{} must outrank the [quality] {} it shadows",
                c.flag,
                c.key
            );

            // A file that moves one boundary must not disturb the other seven.
            let moved_one = bare.quality_bands(&tuned);
            let shipped_set = QualityBands::default();
            let differences = [
                moved_one.jitter_warn_ms != shipped_set.jitter_warn_ms,
                moved_one.jitter_bad_ms != shipped_set.jitter_bad_ms,
                moved_one.loss_warn_pct != shipped_set.loss_warn_pct,
                moved_one.loss_bad_pct != shipped_set.loss_bad_pct,
                moved_one.mos_warn != shipped_set.mos_warn,
                moved_one.mos_bad != shipped_set.mos_bad,
                moved_one.rtt_warn_ms != shipped_set.rtt_warn_ms,
                moved_one.rtt_bad_ms != shipped_set.rtt_bad_ms,
            ]
            .iter()
            .filter(|d| **d)
            .count();
            assert_eq!(
                differences, 1,
                "setting {} alone must leave the other seven at their defaults",
                c.key
            );
        }
        Ok(())
    }

    /// The detector-state sweep age outlasts every window it ages state for,
    /// at every width those windows can be set to.
    ///
    /// The sweep is what discards a detector's memory, so an age that does not
    /// clear a detector's window truncates that window to the age: an operator
    /// who declares a fifteen-minute wangiri window gets a two-minute one, and
    /// nothing says so. Asserted as the RELATION rather than as a number, so a
    /// future window that is wider still cannot pass by arithmetic accident.
    #[test]
    fn the_sweep_age_outlasts_every_window_it_ages_state_for() -> Result<(), TestError> {
        let cases: [(&str, u64); 4] = [
            ("fraud_wangiri_window_secs", 900),
            ("fraud_volume_window_secs", 600),
            ("scanner_window_secs", 1800),
            ("fraud_wangiri_window_secs", 1),
        ];
        let bare = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        for (key, secs) in cases {
            let mut config = crate::config::Config::default();
            match key {
                "fraud_wangiri_window_secs" => {
                    config.security.fraud_wangiri_window_secs = Some(secs)
                }
                "fraud_volume_window_secs" => config.security.fraud_volume_window_secs = Some(secs),
                _ => config.security.scanner_window_secs = Some(secs),
            }
            let age = bare.security_sweep_max_age(&config).as_secs();
            let fraud = bare.fraud_thresholds(&config);
            let widest = fraud
                .widest_window_secs()
                .max(bare.scanner_thresholds(&config).window_secs);
            assert!(
                age > widest,
                "{key} = {secs} leaves a {widest}s window swept at {age}s, so the \
                 window an operator declared is not the window they get"
            );
            assert!(
                age >= Cli::SHIPPED_SWEEP_MAX_AGE,
                "{key} = {secs} must not shorten the sweep below the shipped \
                 {}s: narrowing one window must not move detector memory below \
                 where every existing deployment has it, got {age}s",
                Cli::SHIPPED_SWEEP_MAX_AGE
            );
        }
        Ok(())
    }

    /// The detector-state sweep outlasts the registration-flood window and
    /// transaction timeout too.
    ///
    /// The sweep drops a source together with the REGISTERs it has pending, so
    /// a sweep younger than the declared Timer F throws away the very
    /// transactions a late challenge would settle: an operator who sets a
    /// ten-minute timeout would get two minutes, and nothing would say so.
    #[test]
    fn the_sweep_age_outlasts_the_reg_flood_window_and_timeout() -> Result<(), TestError> {
        let bare = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        for (window, timeout_ms) in [(3_600, 32_000), (1, 600_000), (1, 64_000)] {
            let mut config = crate::config::Config::default();
            config.security.reg_flood_window_secs = Some(window);
            config.security.reg_flood_transaction_timeout_ms = Some(timeout_ms);
            let age = bare.security_sweep_max_age(&config).as_secs();
            let widest = window.max(timeout_ms.div_ceil(1000));
            assert!(
                age > widest,
                "reg_flood window {window}s / timeout {timeout_ms}ms swept at {age}s: \
                 the sweep discards pending REGISTERs before their transaction ends"
            );
        }
        Ok(())
    }

    /// A run that declares nothing sweeps at exactly the age it always did.
    ///
    /// The derivation replaced a constant, so this is the anti-regression half:
    /// deriving the age must not move it for the deployments that never set a
    /// window.
    #[test]
    fn the_shipped_sweep_age_is_unchanged_by_the_derivation() -> Result<(), TestError> {
        let bare = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        assert_eq!(
            bare.security_sweep_max_age(&crate::config::Config::default())
                .as_secs(),
            Cli::SHIPPED_SWEEP_MAX_AGE
        );
        Ok(())
    }

    /// Every truncation/refusal cap resolves flag over key over the SHIPPED
    /// CONSTANT, and the shipped figure is read from the constant the
    /// enforcement site uses rather than restated here.
    ///
    /// Sourcing the default from the constant is the half worth stating: a
    /// resolver carrying its own copy of the number agrees with the code today
    /// and silently disagrees the day one of them moves, which is a limit
    /// documented at one value and enforced at another.
    ///
    /// Each case sets the key and the flag to DIFFERENT values, so "the flag
    /// won" and "the key was never read" cannot look alike.
    #[test]
    fn every_truncation_cap_resolves_flag_over_key_over_the_shipped_constant()
    -> Result<(), TestError> {
        /// One cap: how to set it from a file, how to set it from the command
        /// line, and how to ask the resolver what it decided.
        struct Case {
            key: &'static str,
            flag: &'static str,
            set_key: fn(&mut crate::config::LimitsConfig),
            key_value: u64,
            flag_value: &'static str,
            flag_number: u64,
            shipped: u64,
            resolve: fn(&Cli, &crate::config::Config) -> u64,
            /// Arguments the flag cannot be given without.
            requires: &'static [&'static str],
        }

        let cases = [
            Case {
                key: "max_lost_sequences",
                flag: "--max-lost-sequences",
                set_key: |l| l.max_lost_sequences = Some(5_000),
                key_value: 5_000,
                flag_value: "250",
                flag_number: 250,
                shipped: crate::rtp::stream::DEFAULT_LOST_SEQ_LOG_CAP as u64,
                resolve: |c, cfg| c.lost_sequence_log_cap(cfg) as u64,
                requires: &[],
            },
            Case {
                key: "quality_interval_secs",
                flag: "--quality-interval",
                set_key: |l| l.quality_interval_secs = Some(30),
                key_value: 30,
                flag_value: "2",
                flag_number: 2,
                shipped: crate::rtp::stream::DEFAULT_QUALITY_INTERVAL_SECS as u64,
                resolve: |c, cfg| c.quality_interval_secs(cfg) as u64,
                requires: &[],
            },
            Case {
                key: "max_groups",
                flag: "--max-groups",
                set_key: |l| l.max_groups = Some(42),
                key_value: 42,
                flag_value: "7",
                flag_number: 7,
                shipped: crate::output::group::DEFAULT_MAX_GROUPS as u64,
                resolve: |c, cfg| c.group_caps(cfg).groups as u64,
                requires: &["--group-by", "call-id"],
            },
            Case {
                key: "max_grouped_messages",
                flag: "--max-grouped-messages",
                set_key: |l| l.max_grouped_messages = Some(900),
                key_value: 900,
                flag_value: "80",
                flag_number: 80,
                shipped: crate::output::group::DEFAULT_MAX_BUFFERED as u64,
                resolve: |c, cfg| c.group_caps(cfg).buffered as u64,
                requires: &["--group-by", "call-id"],
            },
            Case {
                key: "max_metadata_file_bytes",
                flag: "--max-metadata-file-bytes",
                set_key: |l| l.max_metadata_file_bytes = Some(4_294_967_296),
                key_value: 4_294_967_296,
                flag_value: "8589934592",
                flag_number: 8_589_934_592,
                shipped: crate::capture::pcapng_meta::DEFAULT_MAX_METADATA_FILE_BYTES,
                resolve: Cli::metadata_file_byte_cap,
                requires: &[],
            },
            Case {
                key: "max_gunzip_bytes",
                flag: "--max-gunzip-bytes",
                set_key: |l| l.max_gunzip_bytes = Some(2_147_483_648),
                key_value: 2_147_483_648,
                flag_value: "4294967296",
                flag_number: 4_294_967_296,
                shipped: crate::capture::pcap_reader::DEFAULT_MAX_GUNZIP_BYTES,
                resolve: Cli::gunzip_byte_cap,
                requires: &[],
            },
            Case {
                key: "mcp_max_body_bytes",
                flag: "--mcp-max-body-bytes",
                set_key: |l| l.mcp_max_body_bytes = Some(65_536),
                key_value: 65_536,
                flag_value: "1024",
                flag_number: 1024,
                shipped: Cli::DEFAULT_MCP_MAX_BODY_BYTES,
                resolve: |c, cfg| c.mcp_body_cap(cfg) as u64,
                requires: &[],
            },
            Case {
                key: "mcp_max_response_bytes",
                flag: "--mcp-max-response-bytes",
                set_key: |l| l.mcp_max_response_bytes = Some(65_536),
                key_value: 65_536,
                flag_value: "2048",
                flag_number: 2048,
                shipped: Cli::DEFAULT_MCP_MAX_RESPONSE_BYTES,
                resolve: |c, cfg| c.mcp_response_cap(cfg) as u64,
                requires: &[],
            },
            Case {
                key: "mcp_max_wait_seconds",
                flag: "--mcp-max-wait-seconds",
                set_key: |l| l.mcp_max_wait_seconds = Some(600),
                key_value: 600,
                flag_value: "5",
                flag_number: 5,
                shipped: Cli::DEFAULT_MCP_MAX_WAIT_SECONDS,
                resolve: |c, cfg| c.mcp_wait_cap(cfg),
                requires: &[],
            },
            Case {
                key: "max_tcp_buffer",
                flag: "--max-tcp-buffer",
                set_key: |l| l.max_tcp_buffer = Some(262_144),
                key_value: 262_144,
                flag_value: "524288",
                flag_number: 524_288,
                shipped: crate::capture::reassembly::DEFAULT_MAX_TCP_BUFFER as u64,
                resolve: |c, cfg| c.tcp_buffer_cap(cfg) as u64,
                requires: &[],
            },
            Case {
                key: "api_max_rows",
                flag: "--api-max-rows",
                set_key: |l| l.api_max_rows = Some(250),
                key_value: 250,
                flag_value: "5000",
                flag_number: 5_000,
                shipped: Cli::DEFAULT_API_MAX_ROWS,
                resolve: |c, cfg| c.api_row_cap(cfg) as u64,
                requires: &[],
            },
            Case {
                key: "api_rate_limit_per_peer",
                flag: "--api-rate-limit-per-peer",
                set_key: |l| l.api_rate_limit_per_peer = Some(7),
                key_value: 7,
                flag_value: "31",
                flag_number: 31,
                shipped: u64::from(Cli::DEFAULT_API_RATE_LIMIT_PER_PEER),
                resolve: |c, cfg| u64::from(c.api_peer_rate_limit(cfg)),
                requires: &[],
            },
            Case {
                key: "metrics_max_conn",
                flag: "--metrics-max-conn",
                set_key: |l| l.metrics_max_conn = Some(64),
                key_value: 64,
                flag_value: "3",
                flag_number: 3,
                shipped: Cli::DEFAULT_METRICS_MAX_CONN as u64,
                resolve: |c, cfg| c.metrics_conn_cap(cfg) as u64,
                requires: &[],
            },
            Case {
                key: "reassembly_ttl_secs",
                flag: "--reassembly-ttl",
                set_key: |l| l.reassembly_ttl_secs = Some(900),
                key_value: 900,
                flag_value: "120",
                flag_number: 120,
                shipped: crate::capture::reassembly::DEFAULT_TTL.as_secs(),
                resolve: Cli::reassembly_ttl_secs,
                requires: &[],
            },
            Case {
                key: "mcp_max_findings",
                flag: "--mcp-max-findings",
                set_key: |l| l.mcp_max_findings = Some(50),
                key_value: 50,
                flag_value: "5000",
                flag_number: 5_000,
                shipped: Cli::DEFAULT_MCP_MAX_FINDINGS,
                resolve: Cli::mcp_findings_cap,
                requires: &[],
            },
            Case {
                key: "mcp_sweep_max_files",
                flag: "--mcp-sweep-max-files",
                set_key: |l| l.mcp_sweep_max_files = Some(40),
                key_value: 40,
                flag_value: "60",
                flag_number: 60,
                shipped: Cli::DEFAULT_MCP_SWEEP_MAX_FILES,
                resolve: |c, cfg| c.mcp_sweep_limits(cfg).max_files as u64,
                requires: &[],
            },
            Case {
                key: "mcp_sweep_deadline_ms",
                flag: "--mcp-sweep-deadline-ms",
                set_key: |l| l.mcp_sweep_deadline_ms = Some(120_000),
                key_value: 120_000,
                flag_value: "5000",
                flag_number: 5_000,
                shipped: Cli::DEFAULT_MCP_SWEEP_DEADLINE_MS,
                resolve: |c, cfg| c.mcp_sweep_limits(cfg).deadline_ms,
                requires: &[],
            },
            Case {
                key: "mcp_sweep_max_running",
                flag: "--mcp-sweep-max-running",
                set_key: |l| l.mcp_sweep_max_running = Some(2),
                key_value: 2,
                flag_value: "6",
                flag_number: 6,
                shipped: Cli::DEFAULT_MCP_SWEEP_MAX_RUNNING,
                resolve: |c, cfg| c.mcp_sweep_job_limits(cfg).max_running as u64,
                requires: &[],
            },
            Case {
                key: "mcp_sweep_max_held_results",
                flag: "--mcp-sweep-max-held-results",
                set_key: |l| l.mcp_sweep_max_held_results = Some(3),
                key_value: 3,
                flag_value: "40",
                flag_number: 40,
                shipped: Cli::DEFAULT_MCP_SWEEP_MAX_HELD_RESULTS,
                resolve: |c, cfg| c.mcp_sweep_job_limits(cfg).max_held_results as u64,
                requires: &[],
            },
            Case {
                key: "mcp_sweep_result_retention_secs",
                flag: "--mcp-sweep-result-retention-secs",
                set_key: |l| l.mcp_sweep_result_retention_secs = Some(30),
                key_value: 30,
                flag_value: "3600",
                flag_number: 3_600,
                shipped: Cli::DEFAULT_MCP_SWEEP_RESULT_RETENTION_SECS,
                resolve: |c, cfg| c.mcp_sweep_job_limits(cfg).result_retention_secs,
                requires: &[],
            },
        ];

        for c in &cases {
            let mut bare_args: Vec<&str> = vec!["sipnab", "-N", "-I", "x.pcap"];
            bare_args.extend_from_slice(c.requires);
            let bare = Cli::parse_from_args(bare_args.clone());

            // Anti-vacuity: the key and flag values must differ from the
            // shipped figure, or every assertion below passes on a broken
            // resolver.
            assert_ne!(
                c.key_value, c.shipped,
                "{}: key value is the default",
                c.key
            );
            assert_ne!(
                c.flag_number, c.key_value,
                "{}: flag and key values must differ",
                c.key
            );

            assert_eq!(
                (c.resolve)(&bare, &crate::config::Config::default()),
                c.shipped,
                "with neither given, {} must resolve to the constant the code \
                 enforces",
                c.key
            );

            let mut tuned = crate::config::Config::default();
            (c.set_key)(&mut tuned.limits);
            assert_eq!(
                (c.resolve)(&bare, &tuned),
                c.key_value,
                "[limits] {} must reach the resolver",
                c.key
            );

            let mut flag_args = bare_args;
            flag_args.push(c.flag);
            flag_args.push(c.flag_value);
            let flagged = Cli::parse_from_args(flag_args);
            assert_eq!(
                (c.resolve)(&flagged, &tuned),
                c.flag_number,
                "{} must outrank the [limits] {} it shadows",
                c.flag,
                c.key
            );
        }
        Ok(())
    }

    /// `[limits] max_tracked_peers` reaches the resolver, and with no key set
    /// the resolver reports the limiter's own constant rather than a second
    /// copy of the figure kept here.
    ///
    /// Config-only by design, so there is no flag to outrank it; the effect on
    /// a running listener is proved end-to-end by the `[limits]` gate in
    /// `tests/config_wiring_test.rs`.
    #[test]
    fn the_tracked_peer_capacity_comes_from_the_file_or_the_limiters_constant()
    -> Result<(), TestError> {
        let bare = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        assert_eq!(
            bare.tracked_peer_capacity(&crate::config::Config::default()),
            Cli::DEFAULT_MAX_TRACKED_PEERS,
            "with nothing set, the resolver must report what the limiter ships"
        );

        let mut tuned = crate::config::Config::default();
        tuned.limits.max_tracked_peers = Some(9);
        assert_ne!(
            9,
            Cli::DEFAULT_MAX_TRACKED_PEERS,
            "the case value must differ from the default, or it proves nothing"
        );
        assert_eq!(
            bare.tracked_peer_capacity(&tuned),
            9,
            "[limits] max_tracked_peers must reach the resolver"
        );
        Ok(())
    }

    /// `--hep-hmac-window` beats `[security] hep_hmac_window_secs`, which beats
    /// the verifier's own constant.
    ///
    /// The precedence half only; that the resolved window decides whether a
    /// clock-skewed sender is HEARD is proved end-to-end against the real
    /// listener in `tests/hep_test.rs`.
    #[cfg(feature = "hep")]
    #[test]
    fn the_hmac_window_is_flag_then_key_then_the_verifiers_constant() -> Result<(), TestError> {
        let bare = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        let shipped = crate::capture::hep::DEFAULT_HMAC_WINDOW_SECS;
        assert_eq!(
            bare.hep_hmac_window_secs(&crate::config::Config::default()),
            shipped,
            "with nothing set the resolver must report what the verifier ships"
        );

        let mut tuned = crate::config::Config::default();
        tuned.security.hep_hmac_window_secs = Some(90);
        assert_ne!(90, shipped, "the case value must differ from the default");
        assert_eq!(
            bare.hep_hmac_window_secs(&tuned),
            90,
            "[security] hep_hmac_window_secs must reach the resolver"
        );

        let flagged = Cli::parse_from_args([
            "sipnab",
            "-N",
            "-L",
            "127.0.0.1:9060",
            "--hep-hmac-window",
            "7",
        ]);
        assert_eq!(
            flagged.hep_hmac_window_secs(&tuned),
            7,
            "--hep-hmac-window must outrank the key it shadows"
        );
        Ok(())
    }

    /// Neither end of the HMAC window can be reached from the command line.
    ///
    /// The file is refused by `SecurityConfig::validate` from the same numbers;
    /// this is the half that keeps the flag from being the lenient way in.
    #[cfg(feature = "hep")]
    #[test]
    fn clap_refuses_an_hmac_window_outside_the_documented_range() -> Result<(), TestError> {
        // With the listener the window governs, so the range alone decides.
        for bad in ["0", "301"] {
            let err =
                Cli::try_parse_from(["sipnab", "-L", "127.0.0.1:0", "--hep-hmac-window", bad])
                    .err()
                    .ok_or("refused")?;
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ValueValidation,
                "--hep-hmac-window {bad} must be refused by clap for its range, as the file is"
            );
        }
        assert!(
            Cli::try_parse_from([
                "sipnab",
                "-L",
                "127.0.0.1:0",
                "--hep-hmac-window",
                &crate::config::MAX_HEP_HMAC_WINDOW_SECS.to_string(),
            ])
            .is_ok(),
            "the documented maximum itself must be accepted, or the range is off by one"
        );
        Ok(())
    }

    /// `0` is refused by clap on every byte/count cap, so the permissive
    /// reading — "unlimited" — cannot be reached from the command line either.
    ///
    /// The config layer refuses it by name; a flag that accepted it would make
    /// the guard bypassable by the shorter route.
    #[test]
    fn zero_is_refused_on_every_truncation_flag() -> Result<(), TestError> {
        for flag in [
            "--max-lost-sequences",
            "--max-metadata-file-bytes",
            "--max-gunzip-bytes",
            "--mcp-max-body-bytes",
            "--mcp-max-response-bytes",
            "--mcp-max-wait-seconds",
            "--mcp-sweep-max-files",
            "--mcp-sweep-deadline-ms",
            "--mcp-sweep-max-running",
            "--mcp-sweep-max-held-results",
            "--mcp-sweep-result-retention-secs",
            // `--api-rate-limit-per-peer` is deliberately absent: 0 DISABLES
            // that cap, the reading every per-peer rate knob here carries.
            "--api-max-rows",
        ] {
            let err = Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", flag, "0"])
                .err()
                .ok_or("0 must be refused")?;
            assert!(
                err.to_string().contains("0"),
                "{flag} must refuse 0 and say so: {err}"
            );
        }
        for flag in ["--max-groups", "--max-grouped-messages"] {
            let err = Cli::try_parse_from([
                "sipnab",
                "-N",
                "-I",
                "x.pcap",
                "--group-by",
                "call-id",
                flag,
                "0",
            ])
            .err()
            .ok_or("0 must be refused")?;
            assert!(
                err.to_string().contains("0"),
                "{flag} must refuse 0 and say so: {err}"
            );
        }
        Ok(())
    }

    /// Neither sweep ceiling can be raised past its documented maximum from
    /// the command line, and the maximum itself is accepted.
    ///
    /// The file is refused by `LimitsConfig::validate` from the same
    /// constants; this is the half that keeps the flag from being the lenient
    /// way in.
    #[test]
    fn clap_refuses_a_sweep_ceiling_above_its_maximum() -> Result<(), TestError> {
        for (flag, max) in [
            (
                "--mcp-sweep-max-files",
                crate::config::MAX_MCP_SWEEP_MAX_FILES,
            ),
            (
                "--mcp-sweep-deadline-ms",
                crate::config::MAX_MCP_SWEEP_DEADLINE_MS,
            ),
            (
                "--mcp-sweep-max-running",
                crate::config::MAX_MCP_SWEEP_MAX_RUNNING,
            ),
            (
                "--mcp-sweep-max-held-results",
                crate::config::MAX_MCP_SWEEP_MAX_HELD_RESULTS,
            ),
            (
                "--mcp-sweep-result-retention-secs",
                crate::config::MAX_MCP_SWEEP_RESULT_RETENTION_SECS,
            ),
        ] {
            let over = (max + 1).to_string();
            assert!(
                Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", flag, &over]).is_err(),
                "{flag} {over} must be refused by clap, as the file is"
            );
            let at = max.to_string();
            assert!(
                Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", flag, &at]).is_ok(),
                "{flag} {at} is the documented maximum and must be accepted"
            );
        }
        Ok(())
    }

    /// `--mcp-sweep-deadline-ms` accepts twelve hours and refuses one
    /// millisecond more. Numbers rather than the constant, so a change to the
    /// constant is a change this test sees.
    #[test]
    fn the_sweep_deadline_flag_accepts_twelve_hours_and_no_more() -> Result<(), TestError> {
        let flag = "--mcp-sweep-deadline-ms";
        let at = Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", flag, "43200000"])
            .map_err(|e| format!("43200000 ms is twelve hours and must be accepted: {e}"))?;
        assert_eq!(at.mcp_args.mcp_sweep_deadline_ms, Some(43_200_000));
        assert!(
            Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", flag, "43200001"]).is_err(),
            "43200001 ms is past twelve hours and must be refused"
        );
        Ok(())
    }

    /// The shipped sweep ceilings are 20 files and 30000 ms, the figures the
    /// tool enforced before they were settings.
    #[test]
    fn the_shipped_sweep_ceilings_are_twenty_files_and_thirty_seconds() -> Result<(), TestError> {
        assert_eq!(Cli::DEFAULT_MCP_SWEEP_MAX_FILES, 20);
        assert_eq!(Cli::DEFAULT_MCP_SWEEP_DEADLINE_MS, 30_000);
        assert_eq!(
            McpSweepLimits::default(),
            McpSweepLimits {
                max_files: 20,
                deadline_ms: 30_000,
            }
        );
        let bare = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        assert_eq!(
            bare.mcp_sweep_limits(&crate::config::Config::default()),
            McpSweepLimits::default(),
            "with nothing set, the resolver must report the shipped ceilings"
        );
        Ok(())
    }

    /// The shipped job bounds are four running sweeps, sixteen held results
    /// and 600 seconds of retention, the figures the sweep jobs enforced
    /// before they were settings. The maxima are 64, 256 and twelve hours.
    ///
    /// Written as numbers rather than through the constants, so a change to
    /// a constant is a change this test sees.
    #[test]
    fn the_shipped_sweep_job_bounds_are_four_sixteen_and_ten_minutes() -> Result<(), TestError> {
        assert_eq!(Cli::DEFAULT_MCP_SWEEP_MAX_RUNNING, 4);
        assert_eq!(Cli::DEFAULT_MCP_SWEEP_MAX_HELD_RESULTS, 16);
        assert_eq!(Cli::DEFAULT_MCP_SWEEP_RESULT_RETENTION_SECS, 600);
        assert_eq!(crate::config::MAX_MCP_SWEEP_MAX_RUNNING, 64);
        assert_eq!(crate::config::MAX_MCP_SWEEP_MAX_HELD_RESULTS, 256);
        assert_eq!(crate::config::MAX_MCP_SWEEP_RESULT_RETENTION_SECS, 43_200);
        assert_eq!(
            McpSweepJobLimits::default(),
            McpSweepJobLimits {
                max_running: 4,
                max_held_results: 16,
                result_retention_secs: 600,
            }
        );
        let bare = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        assert_eq!(
            bare.mcp_sweep_job_limits(&crate::config::Config::default()),
            McpSweepJobLimits::default(),
            "with nothing set, the resolver must report the shipped bounds"
        );
        Ok(())
    }

    /// A per-call `max_files` / `deadline_ms` is clamped to the CONFIGURED
    /// ceiling, a smaller one is honored, and `0` or absent means the
    /// configured value.
    ///
    /// The ceiling here is above the shipped default on purpose: clamping to
    /// the constant instead of the setting is the defect this replaces, and
    /// it would pass a test whose ceiling equals the default.
    #[test]
    fn a_per_call_sweep_limit_is_clamped_to_the_configured_ceiling() -> Result<(), TestError> {
        let ceiling = McpSweepLimits {
            max_files: 40,
            deadline_ms: 60_000,
        };
        assert_eq!(ceiling.clamp(Some(100), Some(90_000)), ceiling, "above");
        assert_eq!(
            ceiling.clamp(Some(30), Some(45_000)),
            McpSweepLimits {
                max_files: 30,
                deadline_ms: 45_000,
            },
            "a request inside the ceiling is honored, including one above the \
             shipped default"
        );
        assert_eq!(ceiling.clamp(Some(0), Some(0)), ceiling, "0 = configured");
        assert_eq!(ceiling.clamp(None, None), ceiling, "absent = configured");
        assert_eq!(
            ceiling.clamp(Some(40), Some(60_000)),
            ceiling,
            "exactly the ceiling"
        );
        Ok(())
    }

    /// The registration-flood policy resolves flag over `[security]` key over
    /// the built-in, field by field, and a run that sets nothing gets the
    /// shipped 50 failures, one-second window and 32-second Timer F.
    #[test]
    fn reg_flood_policy_resolves_flag_over_key_over_built_in() -> Result<(), TestError> {
        use crate::security::RegFloodPolicy;
        let bare = Cli::parse_from_args(["sipnab", "-I", "x.pcap"]);
        let none = crate::config::Config::default();
        assert_eq!(bare.reg_flood_policy(&none), RegFloodPolicy::BUILT_IN);
        assert_eq!(
            RegFloodPolicy::BUILT_IN,
            RegFloodPolicy {
                threshold: 50,
                window_secs: 1,
                transaction_timeout_ms: 32_000
            },
            "the shipped policy must not move"
        );

        let mut keyed = crate::config::Config::default();
        keyed.security.reg_flood_threshold = Some(7);
        keyed.security.reg_flood_window_secs = Some(10);
        keyed.security.reg_flood_transaction_timeout_ms = Some(64_000);
        assert_eq!(
            bare.reg_flood_policy(&keyed),
            RegFloodPolicy {
                threshold: 7,
                window_secs: 10,
                transaction_timeout_ms: 64_000
            },
            "each [security] key must reach the policy"
        );

        let flagged = Cli::parse_from_args([
            "sipnab",
            "-I",
            "x.pcap",
            "--reg-flood-threshold",
            "9",
            "--reg-flood-window",
            "30",
            "--reg-flood-transaction-timeout",
            "40000",
        ]);
        assert_eq!(
            flagged.reg_flood_policy(&keyed),
            RegFloodPolicy {
                threshold: 9,
                window_secs: 30,
                transaction_timeout_ms: 40_000
            },
            "each flag must beat its key"
        );
        Ok(())
    }

    /// clap refuses the same absurd values `SecurityConfig::validate` refuses
    /// for the two registration-flood policy flags, so neither door is the
    /// lenient way in.
    #[test]
    fn reg_flood_policy_flags_refuse_absurd_values() -> Result<(), TestError> {
        use crate::security::reg_flood::{
            MAX_TRANSACTION_TIMEOUT_MS, MAX_WINDOW_SECS, MIN_TRANSACTION_TIMEOUT_MS,
        };
        let cases: [(&str, u64, [u64; 2]); 2] = [
            (
                "--reg-flood-window",
                MAX_WINDOW_SECS,
                [0, MAX_WINDOW_SECS + 1],
            ),
            (
                "--reg-flood-transaction-timeout",
                MIN_TRANSACTION_TIMEOUT_MS,
                [
                    MIN_TRANSACTION_TIMEOUT_MS - 1,
                    MAX_TRANSACTION_TIMEOUT_MS + 1,
                ],
            ),
        ];
        for (flag, edge, bad) in cases {
            let edge = edge.to_string();
            assert!(
                Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", flag, &edge]).is_ok(),
                "{flag} {edge} is inside the range and must parse, or this test is vacuous"
            );
            for v in bad {
                let v = v.to_string();
                let err = Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", flag, &v])
                    .err()
                    .ok_or("an out-of-range value must be refused")?;
                let msg = err.to_string();
                assert!(
                    msg.contains(flag) && msg.contains(&v),
                    "the refusal must name {flag} and {v}: {msg}"
                );
            }
        }
        Ok(())
    }

    /// `0` is refused by clap on the fraud, registration-flood, dialog-limit
    /// and lint-cap flags, so the permissive reading each config key already
    /// refuses (`SecurityConfig`/`LimitsConfig::validate`) cannot be reached
    /// from the command line either. The `scanner_*` siblings were hardened
    /// this way; these were left as the lenient way in — the flag accepted a
    /// `0` that silently disabled or inverted the detector it configures
    /// (`--fraud-short-call 0` counts no call as short, so wangiri never fires;
    /// `--reg-flood-threshold 0` reports every REGISTER as a flood).
    #[test]
    fn zero_is_refused_on_fraud_reg_flood_and_cap_flags() -> Result<(), TestError> {
        // (flag, extra args the flag needs before it can parse)
        let cases: &[(&str, &[&str])] = &[
            ("--reg-flood-threshold", &[]),
            ("--fraud-short-call", &[]),
            ("--fraud-wangiri-calls", &[]),
            ("--fraud-sequential-calls", &[]),
            ("--fraud-volume-multiplier", &[]),
            ("--fraud-volume-min-calls", &[]),
            ("--limit", &[]),
            ("--lint-max-per-rule", &["--lint"]),
        ];
        for &(flag, extra) in cases {
            // A positive value must parse — otherwise the refusal below could be
            // vacuous (the base invocation, not the `0`, being rejected).
            let mut ok = vec!["sipnab", "-N", "-I", "x.pcap"];
            ok.extend_from_slice(extra);
            ok.push(flag);
            ok.push("5");
            assert!(
                Cli::try_parse_from(ok.iter().copied()).is_ok(),
                "{flag} with a positive value must parse, or this test is vacuous"
            );

            let mut zero = vec!["sipnab", "-N", "-I", "x.pcap"];
            zero.extend_from_slice(extra);
            zero.push(flag);
            zero.push("0");
            let err = Cli::try_parse_from(zero.iter().copied())
                .err()
                .ok_or("0 must be refused by clap, as the config file refuses it")?;
            assert!(
                err.to_string().contains('0'),
                "{flag} must refuse 0 and say so: {err}"
            );
        }
        Ok(())
    }

    /// `--quality-threshold` is a MOS on the documented 1.0-5.0 scale, so a
    /// non-finite or out-of-range value is refused rather than silently
    /// changing whether `--on-quality-exec` fires. `nan` made `mos >= threshold`
    /// always false (hooks never fire); a negative made it always true (fires on
    /// every stream); both parsed without complaint before.
    #[test]
    fn quality_threshold_rejects_non_finite_and_out_of_range() -> Result<(), TestError> {
        for bad in ["nan", "-1", "0", "6", "inf"] {
            assert!(
                Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", "--quality-threshold", bad])
                    .is_err(),
                "--quality-threshold {bad} must be refused"
            );
        }
        for good in ["1.0", "3.0", "4.5", "5.0"] {
            assert!(
                Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", "--quality-threshold", good])
                    .is_ok(),
                "--quality-threshold {good} must be accepted"
            );
        }
        Ok(())
    }

    /// A `--max-tcp-buffer` below one SIP header line is refused by clap, by
    /// the same number `crate::config::LimitsConfig::validate` refuses it by
    /// name from a file.
    ///
    /// The bound is not `0` here: `1` and `4096` are equally unusable — no SIP
    /// message survives a ceiling narrower than one of its header lines — and a
    /// flag that accepted them would let a run destroy every SIP/TCP message in
    /// the capture on a value that looked like a setting.
    #[test]
    fn a_tcp_buffer_below_one_header_line_is_refused_by_clap_and_by_the_file()
    -> Result<(), TestError> {
        let floor = crate::capture::reassembly::MIN_TCP_BUFFER;
        for value in ["0", "1", "4096"] {
            let err =
                Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", "--max-tcp-buffer", value])
                    .err()
                    .ok_or("a ceiling below one header line must be refused")?;
            assert!(
                err.to_string().contains(&floor.to_string()),
                "--max-tcp-buffer must name the floor it enforces: {err}"
            );

            let limits = crate::config::LimitsConfig {
                max_tcp_buffer: Some(value.parse()?),
                ..Default::default()
            };
            let err = limits
                .validate()
                .err()
                .ok_or("the file must not be the lenient way in")?;
            assert!(
                err.to_string().contains("max_tcp_buffer"),
                "the file's refusal must name the key: {err}"
            );
        }
        // And the floor itself is accepted from both, or the two enforcement
        // points would be refusing different numbers.
        assert!(
            Cli::try_parse_from([
                "sipnab",
                "-N",
                "-I",
                "x.pcap",
                "--max-tcp-buffer",
                &floor.to_string(),
            ])
            .is_ok(),
            "the floor must be reachable from the flag"
        );
        let limits = crate::config::LimitsConfig {
            max_tcp_buffer: Some(floor as u64),
            ..Default::default()
        };
        assert!(
            limits.validate().is_ok(),
            "the floor must be reachable from the file"
        );
        Ok(())
    }

    /// `--cn-suppression-ratio` resolves over `[diagnosis] cn_suppression_ratio`
    /// over the built-in, and both refuse a ratio that is not a share of 1.
    ///
    /// The refusal matters more here than on any other threshold, because this
    /// one SUPPRESSES a finding: `0` would accept comfort noise as the
    /// explanation for one-way audio on every call carrying a single CN frame,
    /// and the operator would see a quiet report rather than an error.
    #[test]
    fn the_cn_suppression_ratio_resolves_and_refuses_a_non_share() -> Result<(), TestError> {
        let built_in = crate::rtp::diagnosis::AsymmetryThresholds::BUILT_IN.cn_suppression_ratio;
        let bare = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        assert_eq!(
            bare.asymmetry_thresholds(&crate::config::Config::default())
                .cn_suppression_ratio,
            built_in,
            "with neither given, the resolver must answer with the built-in"
        );

        let mut tuned = crate::config::Config::default();
        tuned.diagnosis.cn_suppression_ratio = Some(0.9);
        assert_eq!(
            bare.asymmetry_thresholds(&tuned).cn_suppression_ratio,
            0.9,
            "[diagnosis] cn_suppression_ratio must reach the thresholds"
        );

        let flagged = Cli::parse_from_args([
            "sipnab",
            "-N",
            "-I",
            "x.pcap",
            "--cn-suppression-ratio",
            "0.5",
        ]);
        assert_eq!(
            flagged.asymmetry_thresholds(&tuned).cn_suppression_ratio,
            0.5,
            "--cn-suppression-ratio must outrank the key it shadows"
        );

        for value in ["0", "-0.1", "1.5", "nan"] {
            // `--flag=value`, not `--flag value`: clap reads a bare `-0.1` as
            // an unknown short flag before any value parser sees it.
            let err = Cli::try_parse_from([
                "sipnab",
                "-N",
                "-I",
                "x.pcap",
                &format!("--cn-suppression-ratio={value}"),
            ])
            .err()
            .ok_or("a ratio outside (0, 1] must be refused")?;
            assert!(
                err.to_string().contains("cn-suppression-ratio"),
                "the refusal must name the flag: {err}"
            );

            let cfg = crate::config::DiagnosisConfig {
                cn_suppression_ratio: Some(value.parse()?),
                ..Default::default()
            };
            let err = cfg
                .validate()
                .err()
                .ok_or("the file must not be the lenient way in")?;
            assert!(
                err.to_string().contains("cn_suppression_ratio"),
                "the file's refusal must name the key: {err}"
            );
        }
        Ok(())
    }

    /// `-E` / `--hep-parse` or `[capture] hep_parse = true` turns HEP
    /// unwrapping on (issue #343). The flag has no negative form, so the file
    /// cannot be overridden off from the command line, only on; an explicit
    /// `false` in the file is the default, not a veto over the flag.
    #[test]
    fn switch_follows_the_flag_typed_then_the_key_then_the_default() -> Result<(), TestError> {
        // (on flag, off flag, key, default) -> value
        let cases = [
            (true, false, None, false, true),
            (true, false, Some(false), false, true),
            (false, true, None, true, false),
            (false, true, Some(true), false, false),
            (false, false, Some(true), false, true),
            (false, false, Some(false), true, false),
            (false, false, None, false, false),
            (false, false, None, true, true),
        ];
        for (on, off, key, default, want) in cases {
            assert_eq!(
                super::switch(on, off, key, default),
                want,
                "{on} {off} {key:?} {default}"
            );
        }
        Ok(())
    }

    /// `--no-hep-parse` turns off what `[capture] hep_parse = true` turned
    /// on, and the last of `-E` / `--no-hep-parse` typed wins.
    #[test]
    fn no_hep_parse_overrides_the_file_and_the_last_flag_typed_wins() -> Result<(), TestError> {
        let mut on = crate::config::Config::default();
        on.capture.hep_parse = Some(true);
        let off = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", "--no-hep-parse"]);
        assert!(
            !off.hep_parse(&on),
            "--no-hep-parse must beat the file's true"
        );
        let last_on =
            Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", "--no-hep-parse", "-E"]);
        assert!(
            last_on.hep_parse(&crate::config::Config::default()),
            "-E typed last wins"
        );
        let last_off =
            Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", "-E", "--no-hep-parse"]);
        assert!(!last_off.hep_parse(&on), "--no-hep-parse typed last wins");
        Ok(())
    }

    /// Every switch: (on flag, off flag, set the key to true, read the value).
    type Switch = (
        &'static str,
        &'static str,
        fn(&mut crate::config::Config),
        fn(&Cli, &crate::config::Config) -> bool,
    );

    fn switches() -> Vec<Switch> {
        vec![
            (
                "--hep-parse",
                "--no-hep-parse",
                |c| c.capture.hep_parse = Some(true),
                |cli, c| cli.hep_parse(c),
            ),
            (
                "--no-rtp",
                "--rtp",
                |c| c.capture.no_rtp = Some(true),
                |cli, c| cli.no_rtp(c),
            ),
            (
                "--delta-time",
                "--no-delta-time",
                |c| c.display.delta_time = Some(true),
                |cli, c| cli.delta_time(c),
            ),
            (
                "--sngrep-mode",
                "--no-sngrep-mode",
                |c| c.display.sngrep_mode = Some(true),
                |cli, c| cli.sngrep_mode(c),
            ),
            (
                "--no-priv-drop",
                "--priv-drop",
                |c| c.privilege.no_priv_drop = Some(true),
                |cli, c| cli.no_priv_drop(c),
            ),
            (
                "--fraud-detect",
                "--no-fraud-detect",
                |c| c.security.fraud_detect = Some(true),
                |cli, c| cli.fraud_detect(c),
            ),
            (
                "--kill-scanner",
                "--no-kill-scanner",
                |c| c.security.kill_scanner = Some(true),
                |cli, c| cli.kill_scanner(c),
            ),
            (
                "--kill-scanner-detect-only",
                "--no-kill-scanner-detect-only",
                |c| c.security.kill_scanner_detect_only = Some(true),
                |cli, c| cli.kill_scanner_detect_only(c),
            ),
            (
                "--reverse-dns",
                "--no-reverse-dns",
                |c| c.names.reverse_dns = Some(true),
                |cli, c| cli.reverse_dns(c),
            ),
            (
                "--resolve",
                "--no-resolve",
                |c| c.names.enabled = Some(true),
                |cli, c| cli.resolve_names(c),
            ),
        ]
    }

    fn parse(extra: &[&str]) -> Cli {
        let mut args = vec!["sipnab", "-N", "-I", "x.pcap"];
        args.extend_from_slice(extra);
        Cli::parse_from_args(args)
    }

    /// Detect-only builds the scanner detector on its own, from the flag or
    /// from the config key, so `--kill-scanner` is not also required. It
    /// never turns `--kill-scanner` itself on.
    #[test]
    fn detect_only_arms_scanner_detection_without_kill_scanner() -> Result<(), TestError> {
        let none = crate::config::Config::default();
        assert!(!parse(&[]).scanner_detection(&none), "nothing asked for it");

        let flag = parse(&["--kill-scanner-detect-only"]);
        assert!(flag.kill_scanner_detect_only(&none));
        assert!(
            flag.scanner_detection(&none),
            "the flag builds the detector"
        );
        assert!(
            !flag.kill_scanner(&none),
            "detect-only is not --kill-scanner"
        );

        let mut cfg = crate::config::Config::default();
        cfg.security.kill_scanner_detect_only = Some(true);
        assert!(
            parse(&[]).scanner_detection(&cfg),
            "the config key builds the detector"
        );
        assert!(
            !parse(&["--no-kill-scanner-detect-only"]).scanner_detection(&cfg),
            "the off flag beats the key, and nothing else asked for detection"
        );

        let both = parse(&["--kill-scanner", "--kill-scanner-detect-only"]);
        assert!(both.scanner_detection(&none));
        assert!(both.kill_scanner_detect_only(&none));
        Ok(())
    }

    /// The failure that motivated the off flags: a file turns a switch on, and
    /// the off flag turns it off again. Before, only `--no-config` could.
    #[test]
    fn every_off_flag_beats_a_file_that_turned_its_switch_on() -> Result<(), TestError> {
        for (on, off, set, read) in switches() {
            let mut cfg = crate::config::Config::default();
            set(&mut cfg);
            assert!(read(&parse(&[]), &cfg), "{on}: the file alone turns it on");
            assert!(
                !read(&parse(&[off]), &cfg),
                "{off} must beat the file's true"
            );
        }
        Ok(())
    }

    /// The last of the pair typed wins, in either order.
    #[test]
    fn the_last_of_each_switch_pair_typed_wins() -> Result<(), TestError> {
        let cfg = crate::config::Config::default();
        for (on, off, _, read) in switches() {
            assert!(
                read(&parse(&[off, on]), &cfg),
                "{off} {on}: {on} typed last"
            );
            assert!(
                !read(&parse(&[on, off]), &cfg),
                "{on} {off}: {off} typed last"
            );
        }
        Ok(())
    }

    /// With no flag, the key decides, and its absence means the default.
    #[test]
    fn every_switch_falls_back_to_its_key_then_off() -> Result<(), TestError> {
        for (on, _, set, read) in switches() {
            assert!(
                !read(&parse(&[]), &crate::config::Config::default()),
                "{on}: default off"
            );
            let mut cfg = crate::config::Config::default();
            set(&mut cfg);
            assert!(read(&parse(&[]), &cfg), "{on}: the key decides");
        }
        Ok(())
    }

    /// A classical key exchange is allowed by default, unlike what the other
    /// switches turn on. The key decides without a flag, and the last flag
    /// typed over the key.
    #[test]
    fn classical_tls_is_on_unless_the_key_or_the_last_flag_says_no() {
        const YES: &str = "--allow-classical-tls";
        const NO: &str = "--no-classical-tls";
        for (key, args, want) in [
            (None, &[][..], true),
            (Some(true), &[], true),
            (Some(false), &[], false),
            (None, &[NO], false),
            (Some(true), &[NO], false),
            (Some(false), &[YES], true),
            (None, &[YES, NO], false),
            (Some(false), &[NO, YES], true),
        ] {
            let mut cfg = crate::config::Config::default();
            cfg.tls.allow_classical_tls = key;
            assert_eq!(
                parse(args).allow_classical_tls(&cfg),
                want,
                "key {key:?}, flags {args:?}"
            );
        }
    }

    /// `--no-resolve` wins over every other way names get turned on.
    #[test]
    fn no_resolve_beats_names_files_hosts_files_and_reverse_dns() -> Result<(), TestError> {
        let mut cfg = crate::config::Config::default();
        cfg.names.hosts_file = Some("/etc/sipnab/hosts".into());
        cfg.names.reverse_dns = Some(true);
        let cli = parse(&["--names", "lab.hosts", "--reverse-dns", "--no-resolve"]);
        assert!(
            !cli.resolve_names(&cfg),
            "--no-resolve must beat --names and hosts_file"
        );
        assert!(!cli.reverse_dns(&cfg), "no lookups when names are off");
        assert!(parse(&["--names", "lab.hosts"]).resolve_names(&crate::config::Config::default()));
        Ok(())
    }

    #[test]
    fn hep_parse_resolves_from_the_flag_or_the_config_key() -> Result<(), TestError> {
        let bare = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        let flagged = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", "-E"]);
        let unset = crate::config::Config::default();
        let mut on = crate::config::Config::default();
        on.capture.hep_parse = Some(true);
        let mut off = crate::config::Config::default();
        off.capture.hep_parse = Some(false);

        assert!(!bare.hep_parse(&unset), "neither source: off");
        assert!(!bare.hep_parse(&off), "an explicit false in the file: off");
        assert!(
            bare.hep_parse(&on),
            "[capture] hep_parse = true must reach the resolver"
        );
        assert!(flagged.hep_parse(&unset), "-E alone: on");
        assert!(
            flagged.hep_parse(&off),
            "-E must not be vetoed by the file's false"
        );
        Ok(())
    }

    /// `--ws-portrange` resolves over `[capture] ws_ports` over the shipped
    /// set, and a malformed range from either source is refused by its source's
    /// name.
    #[test]
    fn the_ws_port_range_resolves_and_names_a_malformed_source() -> Result<(), TestError> {
        let bare = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        assert_eq!(
            bare.ws_port_range(&crate::config::Config::default())?,
            None,
            "with neither given the shipped set stands, which is NOT an empty set"
        );

        let mut tuned = crate::config::Config::default();
        tuned.capture.ws_ports = Some("8081-8090".into());
        assert_eq!(
            bare.ws_port_range(&tuned)?,
            Some((8081, 8090)),
            "[capture] ws_ports must reach the resolver"
        );

        let flagged = Cli::parse_from_args([
            "sipnab",
            "-N",
            "-I",
            "x.pcap",
            "--ws-portrange",
            "5443-5443",
        ]);
        assert_eq!(
            flagged.ws_port_range(&tuned)?,
            Some((5443, 5443)),
            "--ws-portrange must outrank the [capture] ws_ports it shadows"
        );

        let mut broken = crate::config::Config::default();
        broken.capture.ws_ports = Some("8090-8081".into());
        let err = bare
            .ws_port_range(&broken)
            .err()
            .ok_or("start > end must be refused")?;
        assert!(
            err.to_string().contains("ws_ports"),
            "the refusal must name the source that carried it: {err}"
        );
        let flagged =
            Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", "--ws-portrange", "80"]);
        let err = flagged
            .ws_port_range(&crate::config::Config::default())
            .err()
            .ok_or("a single port is not a range")?;
        assert!(
            err.to_string().contains("--ws-portrange"),
            "the refusal must name the flag that carried it: {err}"
        );
        Ok(())
    }

    /// A bad `--ws-portrange` is a flag error, not a config error: no config
    /// file is involved, so "invalid config value" would send the operator
    /// looking for one. A bad `[capture] ws_ports` stays a config error.
    #[test]
    fn a_bad_ws_portrange_flag_is_a_flag_error() -> Result<(), TestError> {
        let flagged =
            Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap", "--ws-portrange", "80"]);
        let err = flagged
            .ws_port_range(&crate::config::Config::default())
            .err()
            .ok_or("a single port is not a range")?;
        assert!(matches!(err, crate::Error::CliValidation(_)), "{err:?}");
        assert!(
            err.to_string().starts_with("Invalid --ws-portrange: "),
            "{err}"
        );

        let bare = Cli::parse_from_args(["sipnab", "-N", "-I", "x.pcap"]);
        let mut broken = crate::config::Config::default();
        broken.capture.ws_ports = Some("80".into());
        let err = bare
            .ws_port_range(&broken)
            .err()
            .ok_or("a single port is not a range")?;
        assert!(matches!(err, crate::Error::ConfigInvalid(_)), "{err:?}");
        Ok(())
    }

    /// `--max-groups` and `--max-grouped-messages` arm nothing without
    /// `--group-by`, so clap refuses them alone.
    ///
    /// The same rule commit 30a5689 applied to the detection flags: a flag
    /// accepted and then ignored looks, from the operator's side, exactly like
    /// one that worked.
    #[test]
    fn the_group_caps_are_refused_without_the_grouping_they_bound() -> Result<(), TestError> {
        for flag in ["--max-groups", "--max-grouped-messages"] {
            let err = Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap", flag, "5"])
                .err()
                .ok_or("must require --group-by")?;
            assert!(
                err.to_string().contains("--group-by"),
                "{flag} without --group-by must name what it needs: {err}"
            );
        }
        Ok(())
    }
}

/// The one-shot registry is what `normalize` and `validate` read, proved with
/// declarations injected by the test rather than by any real query flag.
#[cfg(test)]
mod one_shot_plumbing_tests {
    use super::*;

    // ── Owed for a cookbook checker that restated which flags imply -N ──────

    /// The regeneration switch for `.config/implies-no-tui.txt`.
    const BLESS_IMPLIES: &str = "SIPNAB_BLESS_IMPLIES_NO_TUI";

    /// `.config/implies-no-tui.txt` is exactly what the CLI declares.
    ///
    /// `scripts/check-cookbook.py` reads that file to decide whether a
    /// command raises the TUI. Held equal here, it is the CLI's own list and
    /// not a copy that drifts when a query flag is added.
    #[test]
    fn the_implies_no_tui_file_is_what_the_cli_declares() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab"]).map_err(|e| format!("parse: {e}"))?;
        let want = one_shot::listing(&cli.implying_no_tui());
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".config/implies-no-tui.txt");
        if std::env::var_os(BLESS_IMPLIES).is_some() {
            std::fs::write(&path, &want).map_err(|e| format!("write: {e}"))?;
            // not a prerequisite: the bless mode writes the listing instead of checking it
            return Ok(());
        }
        let have = std::fs::read_to_string(&path).map_err(|e| format!("read: {e}"))?;
        assert!(
            have == want,
            "{} is stale; regenerate with `{BLESS_IMPLIES}=1 cargo test --features full \
             --lib -- the_implies_no_tui_file`.\nwant:\n{want}\nhave:\n{have}",
            path.display()
        );
        Ok(())
    }

    /// The table names the flags `normalize` handles by name and the query
    /// family, and `--mcp` carries its http exception.
    #[test]
    fn the_implying_table_names_every_family() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab"]).map_err(|e| format!("parse: {e}"))?;
        let table = cli.implying_no_tui();
        let names: Vec<&str> = table.iter().map(|f| f.name).collect();
        for flag in [
            "--call-report",
            "--export-vcon",
            "--export-vcon-when",
            "--mcp",
            "--count-by",
            "--timeline",
            "--talkers",
            "--call-tree",
        ] {
            assert!(names.contains(&flag), "{flag} is missing: {names:?}");
        }
        let mcp = table.iter().find(|f| f.name == "--mcp").ok_or("--mcp")?;
        assert_eq!(
            mcp.unless,
            Some(("--mcp-transport", "http")),
            "MCP over HTTP serves beside the TUI"
        );
        assert!(
            table.iter().all(|f| !f.active),
            "a bare command line set {table:?}"
        );
        Ok(())
    }

    /// Every entry that is active implies `-N`, and `normalize` reads the
    /// table: each flag on its own makes the run headless.
    #[test]
    fn each_listed_flag_alone_makes_the_run_headless() -> Result<(), TestError> {
        let bare = Cli::try_parse_from(["sipnab"]).map_err(|e| format!("parse: {e}"))?;
        for f in bare.implying_no_tui() {
            let mut cli = Cli::try_parse_from(["sipnab"]).map_err(|e| format!("parse: {e}"))?;
            match f.name {
                "--call-report" => cli.output_args.call_report = Some("x@example.com".into()),
                "--export-vcon" => cli.output_args.export_vcon = Some("x@example.com".into()),
                "--mcp" => cli.mcp_args.mcp = true,
                _ => continue,
            }
            assert!(
                cli.implying_no_tui()
                    .iter()
                    .any(|g| g.name == f.name && g.active),
                "{} set but not active in the table",
                f.name
            );
            cli.normalize();
            assert!(cli.mode_args.no_tui, "{} did not imply -N", f.name);
        }
        Ok(())
    }

    /// The listing writes one flag per line under a header, and the
    /// exception in the `unless` form the script parses.
    #[test]
    fn the_listing_writes_the_exception_form() {
        let text = one_shot::listing(&[
            one_shot::ImpliesNoTui {
                name: "--a",
                active: false,
                unless: None,
            },
            one_shot::ImpliesNoTui {
                name: "--b",
                active: true,
                unless: Some(("--c", "d")),
            },
        ]);
        let body: Vec<&str> = text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .collect();
        assert_eq!(
            body,
            ["--a", "--b unless --c d"],
            "one flag per line, the exception in its written form"
        );
        assert!(text.starts_with("# "), "no header: {text}");
    }

    type TestError = Box<dyn std::error::Error>;

    /// A parsed command line plus one injected declaration, normalized the way
    /// `parse_from_args` normalizes a real one.
    fn with_shot(argv: &[&str], shot: OneShot) -> Result<Cli, TestError> {
        let mut full = vec!["sipnab"];
        full.extend_from_slice(argv);
        let mut cli = Cli::try_parse_from(full)?;
        cli.test_one_shots.push(shot);
        cli.normalize();
        Ok(cli)
    }

    /// An active declaration that implies `-N` makes the run headless.
    #[test]
    fn an_implying_one_shot_makes_the_run_headless() -> Result<(), TestError> {
        let cli = with_shot(
            &["-I", "x.pcap"],
            OneShot {
                name: "--test-implies",
                active: true,
                implies_no_tui: true,
                owns_stdout: true,
            },
        )?;
        assert!(cli.mode_args.no_tui, "the declaration implies -N");
        let idle = with_shot(
            &["-I", "x.pcap"],
            OneShot {
                name: "--test-implies",
                active: false,
                implies_no_tui: true,
                owns_stdout: true,
            },
        )?;
        assert_eq!(
            idle.mode_args.no_tui,
            cfg!(not(feature = "tui")),
            "an inactive flag implies nothing"
        );
        Ok(())
    }

    /// An active declaration that does not imply `-N` is refused without it,
    /// by name, and accepted with it.
    ///
    /// In a build with the `tui` feature. A build without it has no TUI, and
    /// `normalize` makes every run of it the run `-N` asks for.
    #[cfg(feature = "tui")]
    #[test]
    fn a_non_implying_one_shot_needs_no_tui() -> Result<(), TestError> {
        let shot = OneShot {
            name: "--test-needs",
            active: true,
            implies_no_tui: false,
            owns_stdout: true,
        };
        let err = with_shot(&["-I", "x.pcap"], shot)?
            .validate()
            .err()
            .ok_or("an active one-shot without -N must be refused")?
            .to_string();
        assert!(err.contains("--test-needs"), "names the flag: {err}");
        assert!(err.contains("-N/--no-tui"), "names the remedy: {err}");
        with_shot(&["-N", "-I", "x.pcap"], shot)?.validate()?;
        Ok(())
    }

    /// An active declaration that writes stdout is refused beside `--mcp` on
    /// stdio, and one that writes elsewhere is not.
    #[test]
    fn a_stdout_one_shot_is_refused_beside_mcp() -> Result<(), TestError> {
        let writes = OneShot {
            name: "--test-stdout",
            active: true,
            implies_no_tui: true,
            owns_stdout: true,
        };
        let err = with_shot(&["--mcp", "-I", "x.pcap"], writes)?
            .validate()
            .err()
            .ok_or("a stdout one-shot beside --mcp must be refused")?
            .to_string();
        assert!(err.contains("--test-stdout"), "names the flag: {err}");
        assert!(err.contains("JSON-RPC"), "says why: {err}");
        let elsewhere = OneShot {
            owns_stdout: false,
            ..writes
        };
        with_shot(&["--mcp", "-I", "x.pcap"], elsewhere)?.validate()?;
        Ok(())
    }

    /// Every flag that writes its answer to standard output, with the
    /// arguments it needs to parse.
    const STDOUT_FLAGS: &[&[&str]] = &[
        &["--json"],
        &["--json-pretty"],
        &["--json-dialogs"],
        &["--report"],
        &["--stun"],
        &["--json-stun"],
        &["--analyze"],
        &["--json-analyze"],
        &["--yang-analyze"],
        &["--hexdump"],
        &["--fail2ban"],
        &["--group-by", "call-id"],
        &["--recommend-block", "all"],
        &["--wireshark"],
        &["--tshark-filter", "sip"],
    ];

    /// `--mcp` on stdio owns stdout for the JSON-RPC wire, so every flag that
    /// writes its answer there is refused beside it, by name.
    #[test]
    fn every_stdout_flag_is_refused_beside_mcp() -> Result<(), TestError> {
        let mut missed = Vec::new();
        for flag in STDOUT_FLAGS {
            let mut argv = vec!["sipnab", "--mcp", "-I", "x.pcap"];
            argv.extend_from_slice(flag);
            let mut cli = Cli::try_parse_from(&argv)?;
            cli.normalize();
            let refused = cli
                .validate()
                .err()
                .map(|e| e.to_string())
                .is_some_and(|e| e.contains("JSON-RPC") && e.contains(flag[0]));
            if !refused {
                missed.push(flag[0]);
            }
        }
        assert!(missed.is_empty(), "accepted beside --mcp: {missed:?}");
        Ok(())
    }

    /// Without `-N` the TUI would own the terminal and the answer would never
    /// be printed, so every flag that writes its answer to stdout needs `-N`.
    ///
    /// In a build with the `tui` feature. A build without it has no TUI to
    /// own the terminal, and `normalize` makes every run of it the run `-N`
    /// asks for.
    #[cfg(feature = "tui")]
    #[test]
    fn every_stdout_flag_needs_no_tui() -> Result<(), TestError> {
        let mut missed = Vec::new();
        for flag in STDOUT_FLAGS {
            let mut argv = vec!["sipnab", "-I", "x.pcap"];
            argv.extend_from_slice(flag);
            let mut cli = Cli::try_parse_from(&argv)?;
            cli.normalize();
            let refused = cli
                .validate()
                .err()
                .map(|e| e.to_string())
                .is_some_and(|e| e.contains("-N/--no-tui") && e.contains(flag[0]));
            if !refused {
                missed.push(flag[0]);
            }
        }
        assert!(missed.is_empty(), "accepted without -N: {missed:?}");
        Ok(())
    }

    /// The flags the stdio refusal adds to [`STDOUT_FLAGS`] only when their
    /// output lands on stdout, each with the arguments that put it there.
    const CONDITIONAL_STDOUT_FLAGS: &[&[&str]] = &[
        &["--call-report", "call-1@example.com"],
        &["--export-vcon", "all"],
        &["--evidence-out", "-"],
    ];

    /// The flag a [`CONDITIONAL_STDOUT_FLAGS`] entry is named by in the
    /// refusal.
    fn conditional_flag_name(flag: &[&str]) -> &'static str {
        match flag[0] {
            "--call-report" => "--call-report",
            "--export-vcon" => "--export-vcon",
            _ => "--evidence-out -",
        }
    }

    /// Whether this build carries the Cargo feature `flag` needs. A flag whose
    /// feature is absent is refused for that reason before the stdout rule
    /// is asked, so it says nothing about the rule.
    fn compiled_in(flag: &[&str]) -> bool {
        flag[0] != "--export-vcon" || cfg!(feature = "vcon")
    }

    /// Validate `-N -I x.pcap --mcp` with `transport` and `flag`.
    fn validate_beside_mcp(
        transport: &str,
        flag: &[&str],
    ) -> Result<Result<(), String>, TestError> {
        let mut argv = vec![
            "sipnab",
            "-N",
            "-I",
            "x.pcap",
            "--mcp",
            "--mcp-transport",
            transport,
        ];
        argv.extend_from_slice(flag);
        let mut cli = Cli::try_parse_from(&argv)?;
        cli.normalize();
        Ok(cli.validate().map_err(|e| e.to_string()))
    }

    /// Over HTTP the JSON-RPC wire is a socket and stdout is free, so no
    /// flag the stdio refusal covers is refused for that reason: every
    /// stdout-writing flag is accepted beside `--mcp --mcp-transport http`.
    #[test]
    fn every_stdout_flag_is_allowed_beside_mcp_over_http() -> Result<(), TestError> {
        let mut refused = Vec::new();
        for flag in STDOUT_FLAGS
            .iter()
            .chain(CONDITIONAL_STDOUT_FLAGS)
            .filter(|flag| compiled_in(flag))
        {
            if let Err(e) = validate_beside_mcp("http", flag)? {
                refused.push(format!("{}: {e}", flag[0]));
            }
        }
        assert!(
            refused.is_empty(),
            "refused beside MCP over HTTP: {refused:?}"
        );
        Ok(())
    }

    /// Each flag that writes to stdout only in one spelling is refused beside
    /// MCP on stdio, by name, in that spelling.
    #[test]
    fn every_conditional_stdout_flag_is_refused_beside_mcp_on_stdio() -> Result<(), TestError> {
        for flag in CONDITIONAL_STDOUT_FLAGS
            .iter()
            .filter(|flag| compiled_in(flag))
        {
            let name = conditional_flag_name(flag);
            let e = validate_beside_mcp("stdio", flag)?
                .err()
                .ok_or_else(|| format!("{name} beside --mcp on stdio must be refused"))?;
            assert!(
                e.contains("JSON-RPC wire") && e.contains(name),
                "the refusal must name {name}: {e}"
            );
        }
        Ok(())
    }

    /// Boundary: the same flags in a spelling that writes a file are not
    /// refused beside MCP on stdio, so the transport, not the flag name,
    /// decides.
    #[test]
    fn a_file_spelling_is_allowed_beside_mcp_on_stdio() -> Result<(), TestError> {
        for flag in [
            &["--export-vcon", "all", "--vcon-out", "out.vcon"][..],
            &["--evidence-out", "evidence.jsonl"][..],
        ]
        .into_iter()
        .filter(|flag| compiled_in(flag))
        {
            validate_beside_mcp("stdio", flag)?
                .map_err(|e| format!("{flag:?} writes a file, not the wire: {e}"))?;
        }
        Ok(())
    }

    /// A relay poll is accepted beside MCP on stdio: the poll prints nothing
    /// on the JSON-RPC wire there, and its readings are what the MCP tool
    /// `relay_stats_polled` answers with, so refusing it left that tool with
    /// nothing to report.
    #[test]
    fn a_relay_poll_is_allowed_beside_mcp_on_stdio() -> Result<(), TestError> {
        validate_beside_mcp(
            "stdio",
            &[
                "--rtpengine-control",
                "127.0.0.1:22222",
                "--relay-stats-interval",
                "5",
            ],
        )?
        .map_err(|e| format!("a poll writes nothing to the wire under --mcp: {e}"))?;
        Ok(())
    }

    /// A stdout one-shot is accepted beside MCP over HTTP, where the stdio
    /// refusal does not apply.
    #[test]
    fn a_stdout_one_shot_is_allowed_beside_mcp_over_http() -> Result<(), TestError> {
        let writes = OneShot {
            name: "--test-stdout",
            active: true,
            implies_no_tui: true,
            owns_stdout: true,
        };
        with_shot(
            &["-N", "--mcp", "--mcp-transport", "http", "-I", "x.pcap"],
            writes,
        )?
        .validate()?;
        Ok(())
    }

    /// A misspelled `--lint-fail-on` level is refused at parse time, exit 2,
    /// instead of reading as "no threshold" and turning the gate off.
    #[test]
    fn lint_fail_on_takes_only_a_known_severity() -> Result<(), TestError> {
        let parse = |level: &str| {
            Cli::try_parse_from([
                "sipnab",
                "-N",
                "-I",
                "x.pcap",
                "--lint",
                "--lint-fail-on",
                level,
            ])
        };
        for level in ["info", "notice", "warning", "warn", "error", "ERROR"] {
            parse(level)?;
        }
        for typo in ["critical", "warnings", ""] {
            let err = parse(typo).err().ok_or(format!("{typo:?} was accepted"))?;
            assert_eq!(err.exit_code(), 2, "{err}");
        }
        Ok(())
    }

    /// The four query groups are flattened in and declare nothing yet, so a
    /// plain command line carries no one-shot at all.
    #[test]
    fn a_plain_command_line_declares_no_active_one_shot() -> Result<(), TestError> {
        let cli = Cli::try_parse_from(["sipnab", "-N", "-I", "x.pcap"])?;
        assert!(cli.one_shots().iter().all(|s| !s.active));
        Ok(())
    }

    /// `--relay-holdings-max` sets the default for every surface that asks
    /// the relay, so it is accepted beside `--rtpengine-control` with no
    /// one-shot flag: a TUI, REST or MCP run takes it.
    #[test]
    fn the_cap_flag_sets_the_default_for_a_tui_rest_or_mcp_run()
    -> Result<(), Box<dyn std::error::Error>> {
        for extra in [
            &[][..],
            &["-N", "--api", "127.0.0.1:0", "--api-allow-relay-query"][..],
        ] {
            let mut argv = vec![
                "sipnab",
                "-L",
                "127.0.0.1:0",
                "--rtpengine-control",
                "127.0.0.1:22222",
                "--relay-holdings-max",
                "64",
            ];
            argv.extend_from_slice(extra);
            Cli::try_parse_from_args(&argv)?
                .validate()
                .map_err(|e| format!("{argv:?} must validate: {e}"))?;
        }
        Ok(())
    }

    /// Without a relay to ask, `--relay-holdings-max` is refused, naming
    /// `--rtpengine-control`.
    #[test]
    fn the_cap_flag_needs_a_relay_to_ask() -> Result<(), Box<dyn std::error::Error>> {
        let e =
            Cli::try_parse_from_args(["sipnab", "-L", "127.0.0.1:0", "--relay-holdings-max", "5"])?
                .validate()
                .err()
                .map(|e| e.to_string())
                .ok_or("a cap with no relay to ask is refused")?;
        assert!(e.contains("--rtpengine-control"), "{e}");
        Ok(())
    }

    /// `--relay-holdings-max 0` is refused in the cap rule's own words.
    #[test]
    fn the_cap_flag_refuses_zero_in_the_rules_words() {
        let e = Cli::try_parse_from_args([
            "sipnab",
            "--rtpengine-control",
            "127.0.0.1:22222",
            "--relay-holdings",
            "--relay-holdings-max",
            "0",
        ])
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(e.contains("at least 1") && e.contains("1024"), "{e}");
    }
}
