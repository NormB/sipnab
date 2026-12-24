// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab fleet inventory` and `sipnab fleet serve`: the command line of the
//! commands that read the inventory of many sipnab instances and run a fleet
//! center (docs/fleet.md).
//!
//! A command of its own, not flags of [`super::Cli`], for the reason
//! `sipnab g729` is one: it shares none of a capture run's flags, and
//! `src/main.rs` dispatches it on the first argument before the capture
//! command line is parsed. It opens no capture.

use std::path::PathBuf;

/// `sipnab fleet`: manage many sipnab instances as one fleet.
#[derive(clap::Parser, Debug)]
#[command(
    name = "sipnab fleet",
    about = "Read the inventory of many sipnab instances, or run a fleet center (docs/fleet.md)"
)]
pub struct FleetCli {
    /// What to do.
    #[command(subcommand)]
    pub command: FleetCommand,
}

/// The `sipnab fleet` commands.
#[derive(clap::Subcommand, Debug)]
pub enum FleetCommand {
    /// Ask every instance in a hosts file for its inventory, and report the
    /// fleet: each instance's build, binary and configuration digests,
    /// privilege and health, the instances that did not answer, and the
    /// findings across them.
    ///
    /// Exits 0 when every instance answered and there is no finding, 1 when
    /// an instance did not answer or there is a finding, and 2 when the
    /// hosts file cannot be used.
    Inventory {
        /// The hosts file: one `[[host]]` table per instance, with `name`,
        /// `url` and `token_file`, and optionally `ca_file`.
        #[arg(long, value_name = "FILE")]
        hosts: PathBuf,
        /// Print the report as JSON instead of a table.
        #[arg(long)]
        json: bool,
        /// Seconds to wait for each instance to connect and answer.
        #[arg(long, value_name = "SECS", default_value_t = 10,
              value_parser = clap::value_parser!(u64).range(1..=300))]
        timeout: u64,
        /// TLS profile of the connections to the instances: hybrid
        /// (default), approved (no X25519 alone, no ChaCha20-Poly1305) or
        /// cnsa2 (TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024 and ML-DSA-87
        /// only).
        #[arg(long, value_name = "PROFILE")]
        tls_profile: Option<crate::config::TlsProfile>,
        /// Refuse a peer without a post-quantum key exchange (ML-KEM, FIPS 203):
        /// only TLS 1.3 with X25519MLKEM768 or SecP256r1MLKEM768.
        #[arg(long)]
        no_classical_tls: bool,
        /// The user to run as when started as root.
        #[command(flatten)]
        run_as: RunAs,
    },
    /// Create the key a fleet center encrypts its store under: a new file,
    /// readable by this user only, holding 32 random bytes in base64.
    /// Prints the key's id, which is not secret.
    ///
    /// Back the file up. Without it the center's store cannot be read by
    /// anyone. Exits 2 when the file exists or cannot be written: a key
    /// file is never overwritten.
    Keygen {
        /// The key file to create.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Run a fleet center: take heartbeats, call records and rollups from
    /// fleet members on `POST /v1/fleet/ingest`, keep each member's newest
    /// heartbeat in a store file and the rest in a history store beside it,
    /// and serve the members, their history, calls, traffic, legs and
    /// alerts on `/v1/fleet/*`, and the center's own health, readiness,
    /// metrics and inventory.
    ///
    /// Runs until SIGINT or SIGTERM, then exits 0. Exits 2 when an argument,
    /// the signing key, the store or the listener is refused.
    Serve(Box<ServeFlags>),
    /// Read every row of every file of a fleet center's history store and
    /// report each file that is refused: one line for a refused file,
    /// then one line for each class.
    ///
    /// Changes nothing, so it runs beside a running center and on a
    /// backup copy. Exits 0 when no file is refused, 1 when one is, and 2
    /// when the pass cannot run: an argument or a key file is refused, or
    /// there is no history directory beside `--store`.
    Verify(VerifyFlags),
    /// Ask a fleet center for its members' traffic over a window, from the
    /// rollups they send: calls, ASR, NER, ACD, setup time, MOS and loss,
    /// grouped by member, time, next hop, To domain, response class or
    /// codec.
    ///
    /// Exits 0 when the center answered whole, 1 when it left a file
    /// unread, refused the question or could not be reached, and 2 when
    /// the center file cannot be used.
    Traffic(TrafficFlags),
    /// Ask a fleet center what its alert rules find now: members silent,
    /// more than one version, and members whose ASR, median MOS or capture
    /// drops moved against their own baseline.
    ///
    /// Exits 0 when there is no alert, 1 when there is one or the center
    /// left a file unread, refused the question or could not be reached,
    /// and 2 when the center file cannot be used.
    Alerts(AlertFlags),
    /// Ask a fleet center to drill into its members for the calls of a
    /// window: each member answers from its memory and, where it keeps
    /// them, its capture files. Every member asked is listed with its
    /// status: answered, aged_out or unreachable.
    ///
    /// Exits 0 when every member asked answered whole or aged out, 1 when
    /// the answer is partial (a member unreachable, or an answer cut), the
    /// center refused the question or could not be reached, and 2 when the
    /// center file cannot be used.
    Dialogs(DialogsFlags),
    /// Ask a fleet center for the other legs of one call: the call records
    /// it holds, of any member, that the identifiers they carry tie to the
    /// call (Session-ID, a configured header, P-Charging-Vector, SDP
    /// origin, Via branch), each with the strategy that joined it.
    ///
    /// Exits 0 when the center answered whole, 1 when it holds no such
    /// record, left a file unread, refused the question or could not be
    /// reached, and 2 when the center file cannot be used.
    Correlated(CorrelatedFlags),
    /// Ask a fleet center for its members: each one's health, build and
    /// last heartbeat, by id, a page at a time.
    ///
    /// Exits 0 when the center answered, 1 when it refused the question or
    /// could not be reached, and 2 when the center file cannot be used.
    Members(MembersFlags),
    /// Ask a fleet center for the heartbeats it holds of one member,
    /// newest first, a page at a time.
    ///
    /// Exits 0 when the center answered whole, 1 when it left a file
    /// unread, refused the question or could not be reached, and 2 when
    /// the center file cannot be used.
    History(HistoryFlags),
    /// Ask a fleet center for the call records it holds, newest first, a
    /// page at a time. The center file's token must be of scope `full`.
    ///
    /// Exits 0 when the center answered whole, 1 when it left a file
    /// unread, refused the question or could not be reached, and 2 when
    /// the center file cannot be used.
    Calls(CallsFlags),
}

/// How `sipnab fleet members`, `history` and `calls` page: at most
/// `--limit` rows, after `--cursor`. The answer's `next` is the cursor of
/// the page after it.
#[derive(clap::Args, Debug)]
pub struct PageFlags {
    /// The most rows of this page, 1 to 1000. Default: every member for
    /// `members`, 100 for `history` and `calls`.
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
    /// Start after this cursor: the `next` a page before printed.
    #[arg(long, value_name = "CURSOR")]
    pub cursor: Option<String>,
}

/// The flags of `sipnab fleet members`.
#[derive(clap::Args, Debug)]
pub struct MembersFlags {
    /// The center.
    #[command(flatten)]
    pub center: CenterFlags,
    /// One member only.
    #[arg(long, value_name = "ID")]
    pub member: Option<String>,
    /// The silent members only.
    #[arg(long, conflicts_with = "reporting")]
    pub silent: bool,
    /// The members that report only.
    #[arg(long)]
    pub reporting: bool,
    /// The page.
    #[command(flatten)]
    pub page: PageFlags,
}

/// The flags of `sipnab fleet history`.
#[derive(clap::Args, Debug)]
pub struct HistoryFlags {
    /// The center.
    #[command(flatten)]
    pub center: CenterFlags,
    /// The member.
    #[arg(long, value_name = "ID")]
    pub member: String,
    /// Heartbeats received at this RFC 3339 time or later.
    #[arg(long, value_name = "TIME")]
    pub from: Option<String>,
    /// Heartbeats received before this RFC 3339 time.
    #[arg(long, value_name = "TIME")]
    pub to: Option<String>,
    /// The page.
    #[command(flatten)]
    pub page: PageFlags,
}

/// The flags of `sipnab fleet calls`. The center file's token must be of
/// scope `full`: the answer names calls.
#[derive(clap::Args, Debug)]
pub struct CallsFlags {
    /// The center.
    #[command(flatten)]
    pub center: CenterFlags,
    /// One member's call records only.
    #[arg(long, value_name = "ID")]
    pub member: Option<String>,
    /// The records of the call with this Call-ID only.
    #[arg(long, value_name = "CALL_ID")]
    pub call_id: Option<String>,
    /// Records received at this RFC 3339 time or later.
    #[arg(long, value_name = "TIME")]
    pub from: Option<String>,
    /// Records received before this RFC 3339 time.
    #[arg(long, value_name = "TIME")]
    pub to: Option<String>,
    /// The page.
    #[command(flatten)]
    pub page: PageFlags,
}

/// The flags of `sipnab fleet correlated`. The center file's token must be
/// of scope `full`: the answer names calls.
#[derive(clap::Args, Debug)]
pub struct CorrelatedFlags {
    /// The center.
    #[command(flatten)]
    pub center: CenterFlags,
    /// The member that pushed the call.
    #[arg(long, value_name = "ID")]
    pub member: String,
    /// The call's Call-ID on that member.
    #[arg(long, value_name = "CALL_ID")]
    pub call_id: String,
    /// How long after the call ended a leg's record may have reached the
    /// center and still be searched, 60 to 604800 seconds. Default: 86400.
    #[arg(long, value_name = "SECS")]
    pub window_secs: Option<u64>,
}

/// How `sipnab fleet traffic`, `alerts`, `correlated`, `members`, `history`
/// and `calls` reach the center.
#[derive(clap::Args, Debug)]
pub struct CenterFlags {
    /// The center file: a hosts file with one `[[host]]`, the center, whose
    /// `token_file` holds a token of scope `inventory` (`full` for
    /// `correlated` and `calls`).
    #[arg(long, value_name = "FILE")]
    pub center: PathBuf,
    /// Print the center's answer as JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    /// Seconds to wait for the center to connect and answer.
    #[arg(long, value_name = "SECS", default_value_t = 30,
          value_parser = clap::value_parser!(u64).range(1..=300))]
    pub timeout: u64,
    /// TLS profile of the connection to the center: hybrid (default),
    /// approved or cnsa2.
    #[arg(long, value_name = "PROFILE")]
    pub tls_profile: Option<crate::config::TlsProfile>,
    /// Refuse a peer without a post-quantum key exchange (ML-KEM, FIPS 203):
    /// only TLS 1.3 with X25519MLKEM768 or SecP256r1MLKEM768.
    #[arg(long)]
    pub no_classical_tls: bool,
    /// The user to run as when started as root.
    #[command(flatten)]
    pub run_as: RunAs,
}

/// The flags of `sipnab fleet traffic`. Each question flag is passed to
/// the center as given, and the center checks it.
#[derive(clap::Args, Debug)]
pub struct TrafficFlags {
    /// The center.
    #[command(flatten)]
    pub center: CenterFlags,
    /// Intervals that start at this RFC 3339 time or later. Default: an
    /// hour before `--to`.
    #[arg(long, value_name = "TIME")]
    pub from: Option<String>,
    /// Intervals that start before this RFC 3339 time. Default: now.
    #[arg(long, value_name = "TIME")]
    pub to: Option<String>,
    /// One member's rollups only.
    #[arg(long, value_name = "ID")]
    pub member: Option<String>,
    /// Group by these dimensions, comma-separated: member, time, next_hop,
    /// to_domain, response_class, codec. Default: one total.
    #[arg(long, value_name = "DIMS")]
    pub group_by: Option<String>,
    /// The width of a `time` group, 60 to 86400 seconds. Default: 3600.
    #[arg(long, value_name = "SECS")]
    pub step_secs: Option<u64>,
    /// The most groups shown, the most calls first; the rest are summed.
    /// 1 to 1000. Default: 100.
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
}

/// The flags of `sipnab fleet alerts`.
#[derive(clap::Args, Debug)]
pub struct AlertFlags {
    /// The center.
    #[command(flatten)]
    pub center: CenterFlags,
    /// The recent window, ending now, 1 to 1440 minutes. Default: 15.
    #[arg(long, value_name = "MINS")]
    pub recent_mins: Option<u64>,
    /// The baseline window before it, 1 to 168 hours. Default: 6.
    #[arg(long, value_name = "HOURS")]
    pub baseline_hours: Option<u64>,
}

/// The flags of `sipnab fleet verify`.
#[derive(clap::Args, Debug)]
pub struct VerifyFlags {
    /// The center's store file. The history directory is beside it, under
    /// the same name with `.parquet` added. The store file itself is not
    /// read.
    #[arg(long, value_name = "FILE")]
    pub store: PathBuf,
    /// The key the store is encrypted under, readable by this user only.
    #[arg(long, value_name = "FILE")]
    pub store_key_file: PathBuf,
    /// An earlier `--store-key-file` some files may still be under
    /// (repeatable).
    #[arg(long, value_name = "FILE")]
    pub store_old_key_file: Vec<PathBuf>,
    /// Read one class only: call records, heartbeats or rollups. Default:
    /// all three.
    #[arg(long, value_name = "CLASS", value_enum)]
    pub class: Option<HistoryClass>,
    /// The first day to read, `YYYY-MM-DD` (UTC). Default: the earliest.
    #[arg(long, value_name = "DATE", value_parser = parse_day)]
    pub from: Option<chrono::NaiveDate>,
    /// The last day to read, `YYYY-MM-DD` (UTC). Default: the latest.
    #[arg(long, value_name = "DATE", value_parser = parse_day)]
    pub to: Option<chrono::NaiveDate>,
    /// Print the report as one JSON document instead of lines.
    #[arg(long)]
    pub json: bool,
    /// The user to run as when started as root.
    #[command(flatten)]
    pub run_as: RunAs,
}

/// `--class`: a data class of the history store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum HistoryClass {
    /// Call records.
    Calls,
    /// Heartbeats.
    Members,
    /// Rollups.
    Rollups,
}

impl HistoryClass {
    /// The name the flag takes, which is the class's directory.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Calls => "calls",
            Self::Members => "members",
            Self::Rollups => "rollups",
        }
    }
}

/// A day as `--from` and `--to` take it: `YYYY-MM-DD` and no other
/// spelling of the same day.
///
/// # Errors
///
/// `text` is not a day in that spelling.
pub fn parse_day(text: &str) -> Result<chrono::NaiveDate, String> {
    const FORMAT: &str = "%Y-%m-%d";
    chrono::NaiveDate::parse_from_str(text, FORMAT)
        .ok()
        .filter(|day| day.format(FORMAT).to_string() == text)
        .ok_or_else(|| format!("'{text}' is not a day as YYYY-MM-DD"))
}

/// The flags of `sipnab fleet serve`.
#[derive(clap::Args, Debug)]
pub struct ServeFlags {
    /// The address to serve on, `HOST:PORT`. Needs `--tls-cert` and
    /// `--tls-key`, or on a loopback address `--plain-http`.
    #[arg(long, value_name = "ADDR")]
    pub listen: String,
    /// The store file. Created with mode 0600; refused when other users
    /// can read it.
    #[arg(long, value_name = "FILE")]
    pub store: PathBuf,
    /// The key the store is encrypted under, readable by this user
    /// only. Required: the center stores nothing in clear. Create one
    /// with `sipnab fleet keygen --out FILE`, and back it up: without
    /// it the store cannot be read.
    #[arg(long, value_name = "FILE")]
    pub store_key_file: Option<PathBuf>,
    /// An earlier `--store-key-file` the store may still be under
    /// (repeatable). The store is rewritten under the current key at
    /// start, so the old key is needed for one start only.
    #[arg(long, value_name = "FILE")]
    pub store_old_key_file: Vec<PathBuf>,
    /// How the store is encrypted: `sealed`, each file sealed as one
    /// object. There is no unencrypted value.
    #[arg(long, value_name = "MODE", value_enum, default_value = "sealed")]
    pub store_encryption: Encryption,
    /// The key member and reader tokens are minted with, readable by
    /// this user only. Mint each member's token with
    /// `sipnab --mint-token --token-scope fleet-report --token-id <member>`.
    #[arg(long, value_name = "FILE")]
    pub signing_key_file: PathBuf,
    /// Token ids that are no longer accepted, one per line: revoke one
    /// member by its id. Re-read when it changes.
    #[arg(long, value_name = "FILE")]
    pub revoked_file: Option<PathBuf>,
    /// The PEM certificate chain to serve HTTPS with.
    #[arg(long, value_name = "FILE", requires = "tls_key")]
    pub tls_cert: Option<String>,
    /// The PEM private key of `--tls-cert`. sipnab refuses a key that every
    /// user on the host can read (`chmod 600` it, or `640` with the service
    /// account's group).
    #[arg(long, value_name = "FILE", requires = "tls_cert")]
    pub tls_key: Option<String>,
    /// Serve plain HTTP on a loopback address, without `--tls-cert`: for a
    /// TLS proxy on this machine. The center logs a warning at each start.
    #[arg(long)]
    pub plain_http: bool,
    /// Serve plain HTTP on an address that is not loopback, without
    /// `--tls-cert`: only for a TLS proxy in front, as in a container.
    /// Members' tokens and call data then cross that network in clear text,
    /// and the center logs a warning at each start.
    #[arg(long)]
    pub insecure_plain_http_on_network: bool,
    /// Pull a member's calls at an `http://` URL, to this machine only: every
    /// address its host resolves to must be loopback. For
    /// `--drill-allow-loopback`.
    #[arg(long)]
    pub allow_http: bool,
    /// Require each member to present a TLS client certificate issued
    /// by a CA in this PEM file, as well as its token. Needs
    /// `--tls-cert`. Alone it means `--tls-client-auth required`.
    #[arg(long, value_name = "FILE")]
    pub tls_client_ca: Option<String>,
    /// When the center asks for a client certificate: off, optional or
    /// required. Default: required with `--tls-client-ca`, else off.
    #[arg(long, value_name = "MODE")]
    pub tls_client_auth: Option<crate::config::ClientAuthMode>,
    /// Take a member's report only when its verified client certificate
    /// names its token's id: san-uri (the last part of a URI SAN), san-dns
    /// (a DNS SAN) or cn (the subject's CN). Needs `--tls-client-ca` with
    /// `--tls-client-auth required`. A `fleet-admin` token needs it always.
    #[arg(long, value_name = "NAME")]
    pub tls_bind_token_to_cert: Option<crate::config::CertBinding>,
    /// TLS profile of the listener: hybrid (default), approved (no X25519
    /// alone, no ChaCha20-Poly1305) or cnsa2 (TLS 1.3,
    /// TLS_AES_256_GCM_SHA384, ML-KEM-1024 and ML-DSA-87 only; the
    /// certificate and key must be ML-DSA-87).
    #[arg(long, value_name = "PROFILE")]
    pub tls_profile: Option<crate::config::TlsProfile>,
    /// Refuse a peer without a post-quantum key exchange (ML-KEM, FIPS 203):
    /// only TLS 1.3 with X25519MLKEM768 or SecP256r1MLKEM768.
    #[arg(long)]
    pub no_classical_tls: bool,
    /// Hours call records wait in the intake for a filing, and
    /// heartbeats are kept in the history store.
    #[arg(long, value_name = "HOURS", default_value_t = 72,
          value_parser = clap::value_parser!(u64).range(1..=87_600))]
    pub retention_hours: u64,
    /// Days a member is kept after its last heartbeat. Until then it is
    /// listed, silent, and `member_silent` fires; then it is forgotten,
    /// logged by id, and `member_expired` fires for 15 minutes.
    #[arg(long, value_name = "DAYS", default_value_t = 30,
          value_parser = clap::value_parser!(u32).range(1..=3650))]
    pub forget_after_days: u32,
    /// A command run through `sh -c` each time an alert starts or ends,
    /// with the alert in `SIPNAB_FLEET_ALERT_STATE` (`firing` or
    /// `resolved`), `_RULE`, `_MEMBER`, `_DETAIL` and `_SINCE`. At most
    /// 100 run at once.
    #[arg(long, value_name = "CMD")]
    pub alert_exec: Option<String>,
    /// A member is silent once more than this many of its heartbeat
    /// intervals pass without one.
    #[arg(long, value_name = "N", default_value_t = 3,
          value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub silent_after_missed: u32,
    /// A `Host` value to serve beyond loopback names and the bound
    /// address, such as the name members use (repeatable).
    #[arg(long, value_name = "HOST")]
    pub allowed_host: Vec<String>,
    /// Requests per second one address may make; 0 turns the limit off.
    #[arg(long, value_name = "N", default_value_t = 100)]
    pub rate_limit_per_peer: u32,
    /// Days of call records the history store keeps. A build without the
    /// history store has no use for it.
    #[arg(long, value_name = "DAYS", default_value_t = 90,
          value_parser = clap::value_parser!(u32).range(1..=548))]
    pub calls_retention_days: u32,
    /// Days of rollups the history store keeps. A build without the
    /// history store has no use for it.
    #[arg(long, value_name = "DAYS", default_value_t = 15,
          value_parser = clap::value_parser!(u32).range(1..=400))]
    pub rollups_retention_days: u32,
    /// Seconds between two filings of the acknowledged call records and
    /// heartbeats into the history store. A build without the history
    /// store has no use for it.
    #[arg(long, value_name = "SECS", default_value_t = 60,
          value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub calls_flush_secs: u64,
    /// The most GiB the history store holds; 0 (the default) sets no
    /// bound. Past it the oldest day of every class is removed, then the
    /// next, and today's files are never removed: when they alone are over
    /// it, the center stops filing and members wait. A build without the
    /// history store has no use for it.
    #[arg(long, value_name = "GIB", default_value_t = 0,
          value_parser = clap::value_parser!(u32).range(0..=1_048_576))]
    pub history_max_gib: u32,
    /// Bound the files the center can reach, using Landlock: the directory
    /// of `--store` (the store, its intake and its history) and the
    /// directory of `--revoked-file`. `best-effort` (the default) installs
    /// what the kernel supports and serves either way; `required` refuses
    /// to start without it; `off` installs nothing.
    #[arg(long, value_name = "MODE", value_enum,
          default_value_t = crate::cli::SandboxModeArg::BestEffort)]
    pub sandbox: crate::cli::SandboxModeArg,
    /// The most MiB of call records and rollups the intake holds while
    /// they wait to be filed. Past it the center answers `503` with
    /// `Retry-After` to a batch that holds any, keeps taking heartbeats,
    /// and removes no record it acknowledged; one member holds at most a
    /// quarter of it.
    #[arg(long, value_name = "MIB", default_value_t = 64,
          value_parser = clap::value_parser!(u32).range(1..=65_536))]
    pub intake_high_water_mib: u32,
    /// The directory of the members' drill tokens: `<member>.token`, each
    /// holding the `fleet-drill` token that member's own key minted
    /// (`sipnab --mint-token --token-scope fleet-drill`), readable by this
    /// user only. A member without a file is not pulled. Default: none, and
    /// no member is pulled.
    #[arg(long, value_name = "DIR")]
    pub drill_token_dir: Option<PathBuf>,
    /// A PEM CA file to trust for the members' REST API certificates
    /// instead of the host's bundle.
    #[arg(long, value_name = "FILE")]
    pub drill_ca_file: Option<PathBuf>,
    /// Seconds one drill-down waits for each member to connect and answer.
    #[arg(long, value_name = "SECS", default_value_t = 20,
          value_parser = clap::value_parser!(u64).range(1..=120))]
    pub drill_timeout_secs: u64,
    /// The most members one drill-down asks.
    #[arg(long, value_name = "N", default_value_t = 50,
          value_parser = clap::value_parser!(u64).range(1..=1000))]
    pub drill_max_members: u64,
    /// Pull members whose URL resolves to loopback, as when center and
    /// members share one host. Link-local addresses stay refused.
    #[arg(long)]
    pub drill_allow_loopback: bool,
    /// Seconds a relayed ask waits for its member's answer; the member is
    /// then `timed_out`.
    #[arg(long, value_name = "SECS", default_value_t = 120,
          value_parser = clap::value_parser!(u64).range(10..=600))]
    pub ask_ttl_secs: u64,
    /// Days of drill-down audit records kept.
    #[arg(long, value_name = "DAYS", default_value_t = 365,
          value_parser = clap::value_parser!(u32).range(1..=3650))]
    pub audit_retention_days: u32,
    /// The user to run as when started as root.
    #[command(flatten)]
    pub run_as: RunAs,
}

/// The flags of `sipnab fleet dialogs`. The center file's token must be of
/// scope `full`: the answer holds calls.
#[derive(clap::Args, Debug)]
pub struct DialogsFlags {
    /// The center.
    #[command(flatten)]
    pub center: CenterFlags,
    /// The window's start, RFC 3339: dialogs that began at this time or
    /// later.
    #[arg(long, value_name = "TIME", required_unless_present = "drill_id")]
    pub from: Option<String>,
    /// The window's end, RFC 3339: dialogs that began before it. At most a
    /// day after `--from`.
    #[arg(long, value_name = "TIME", required_unless_present = "drill_id")]
    pub to: Option<String>,
    /// The Call-ID asked for. `--call-id`, `--filter` or both.
    #[arg(long, value_name = "CALL_ID", conflicts_with = "drill_id")]
    pub call_id: Option<String>,
    /// A filter expression the dialogs must match (docs/filter-dsl.md).
    #[arg(long, value_name = "EXPR", conflicts_with = "drill_id")]
    pub filter: Option<String>,
    /// Ask this member only (repeatable). Default: every member.
    #[arg(long, value_name = "MEMBER", conflicts_with = "drill_id")]
    pub member: Vec<String>,
    /// The most dialogs each member lists, 1 to 100. Default: 20.
    #[arg(long, value_name = "N", conflicts_with = "drill_id")]
    pub limit: Option<usize>,
    /// Collect the answers of a drill-down asked before, by the
    /// `drill_id` its answer printed, instead of asking anew.
    #[arg(long, value_name = "ID", conflicts_with_all = ["from", "to"])]
    pub drill_id: Option<String>,
    /// Seconds the center waits for members asked through the relay, 0 to
    /// the center's `--ask-ttl-secs`. Default: its `--drill-timeout-secs`.
    #[arg(long, value_name = "SECS")]
    pub wait_secs: Option<u64>,
}

/// The user a `sipnab fleet` command runs as when it was started as root.
/// A command that was not started as root changes in nothing.
#[derive(clap::Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct RunAs {
    /// Started as root, run as this user once the key files are read (and,
    /// for `serve`, the listener is bound). Default: `nobody`.
    #[arg(long, value_name = "USER")]
    pub user: Option<String>,
    /// Started as root, stay root. One warning line says so.
    #[arg(long)]
    pub no_priv_drop: bool,
}

impl RunAs {
    /// What [`crate::early_exit::action`] is asked for this process.
    #[must_use]
    pub fn asked(&self) -> crate::early_exit::Asked<'_> {
        crate::early_exit::asked(self.user.as_deref(), None, self.no_priv_drop)
    }
}

/// `--store-encryption`: how the center encrypts what it stores. There is
/// no unencrypted value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum Encryption {
    /// Each file sealed as one object.
    #[default]
    Sealed,
    /// Parquet modular encryption. Hidden: no build reads or writes it
    /// yet, and the center refuses it at start.
    #[value(hide = true)]
    Modular,
    /// Parquet modular encryption, then the file sealed as one object.
    /// Hidden, as `Modular` is.
    #[value(hide = true)]
    Both,
}

impl Encryption {
    /// The name the flag takes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Modular => "modular",
            Self::Both => "both",
        }
    }

    /// Why this build cannot run under this value, or `None` when it can.
    #[must_use]
    pub fn unavailable(self) -> Option<String> {
        match self {
            Self::Sealed => None,
            Self::Modular | Self::Both => Some(format!(
                "--store-encryption {}: this build cannot read or write Parquet modular \
                 encryption; `sealed` is the one value it runs under",
                self.as_str()
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Encryption;

    #[test]
    fn sealed_is_available_in_this_build() {
        assert_eq!(
            Encryption::Sealed.unavailable(),
            None,
            "sealed runs in this build"
        );
        assert_eq!(
            Encryption::default(),
            Encryption::Sealed,
            "sealed is the default"
        );
    }

    #[test]
    fn modular_and_both_say_this_build_cannot_run_them() {
        for mode in [Encryption::Modular, Encryption::Both] {
            let why = mode.unavailable().unwrap_or_default();
            assert!(
                why.contains(&format!("--store-encryption {}", mode.as_str())),
                "{why}"
            );
            assert!(
                why.contains("sealed"),
                "it names the value that works: {why}"
            );
            assert!(!why.contains("  "), "one line, single spaces: {why}");
        }
    }
}
