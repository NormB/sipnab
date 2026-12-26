// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab fleet inventory`: ask every sipnab instance in a hosts file for
//! its inventory, and report the fleet.
//!
//! # Pull, from a static list
//!
//! The controller asks; the instances never call in. Each instance already
//! serves an authenticated HTTP API, so pulling needs no listener here and no
//! new trust on the instances, and an instance that does not answer is
//! itself the finding. The list is a file the operator keeps, so an instance
//! is managed only when someone named it.
//!
//! # What is pure and what is not
//!
//! [`parse_hosts`] and [`merge`] take their inputs as arguments and are where
//! every rule lives: which answer is usable, which instances disagree, which
//! HEP sender nobody listed, which listed sender a collector refuses.
//! [`fetch`] is the one function that opens a connection, and it decides
//! nothing.

use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Wire-format version of [`FleetReport`].
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// The most instances `sipnab fleet inventory` asks at once: a hosts file
/// of 2,000 lines starts 64 threads at a time, not 2,000.
pub const MAX_ASKING: usize = 64;

/// The highest inventory `schema_version` this build reads.
pub const INVENTORY_SCHEMA_VERSION: u64 = 1;

/// The most bytes of one inventory answer this command reads.
const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024;

/// The most bytes of one answer's status line and headers.
const MAX_HEAD_BYTES: usize = 16 * 1024;

/// The hosts file.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct HostsFile {
    /// One table per instance.
    #[serde(default)]
    host: Vec<HostEntry>,
}

/// One instance in the hosts file.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostEntry {
    /// The name the report shows; unique in the file.
    pub name: String,
    /// The instance's REST API base URL, `https://`.
    pub url: String,
    /// A file holding the bearer token for the instance, readable by this
    /// user only.
    pub token_file: PathBuf,
    /// A PEM CA file to trust instead of the host's bundle, for `https://`.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Take an `http://` URL, to this machine only.
    #[serde(default)]
    pub allow_http: bool,
    /// The PEM client certificate to present to an instance that asks for
    /// one; needs `client_key_file`.
    #[serde(default)]
    pub client_cert_file: Option<PathBuf>,
    /// The PEM private key of `client_cert_file`.
    #[serde(default)]
    pub client_key_file: Option<PathBuf>,
}

/// Parse a hosts file.
///
/// # Errors
///
/// Not TOML, an unknown key, no `[[host]]` table, an empty or repeated
/// name, an empty URL, or a key that names a file and holds the text of one.
/// The message names the problem and its place.
pub fn parse_hosts(text: &str) -> Result<Vec<HostEntry>, String> {
    let file: HostsFile = toml::from_str(text)
        .map_err(|e| crate::config::toml_error(text, e).message().to_string())?;
    if file.host.is_empty() {
        return Err("the hosts file names no [[host]]".to_string());
    }
    let mut seen = std::collections::BTreeSet::new();
    for h in &file.host {
        if h.name.trim().is_empty() {
            return Err("a [[host]] has an empty name".to_string());
        }
        if h.url.trim().is_empty() {
            return Err(format!("host '{}' has an empty url", h.name));
        }
        if !seen.insert(h.name.as_str()) {
            return Err(format!("host '{}' is named twice", h.name));
        }
        // A path, as every key of the table that names a file takes.
        for (key, path) in [
            ("token_file", Some(&h.token_file)),
            ("ca_file", h.ca_file.as_ref()),
            ("client_cert_file", h.client_cert_file.as_ref()),
            ("client_key_file", h.client_key_file.as_ref()),
        ] {
            let text = path.map(|path| path.as_os_str().as_encoded_bytes());
            if text.is_some_and(crate::own_text::is_no_file_name) {
                return Err(format!(
                    "host '{}': `{key}` takes the name of a file, and holds the text \
                     of one or a token",
                    h.name
                ));
            }
        }
    }
    Ok(file.host)
}

/// What one instance answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// A 200 with a JSON body.
    Inventory(serde_json::Value),
    /// An HTTP status other than 200.
    Refused(u16),
    /// No answer: no connection, a timeout, or a body that is not JSON.
    Unreachable(String),
}

/// One instance's result.
#[derive(Debug, Clone, PartialEq)]
pub struct HostResult {
    /// Its name in the hosts file.
    pub name: String,
    /// Its URL.
    pub url: String,
    /// The addresses its URL's host resolved to, for matching HEP senders.
    pub addresses: Vec<IpAddr>,
    /// What it answered.
    pub answer: Answer,
}

/// The fleet report.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FleetReport {
    /// Wire-format version, [`REPORT_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Whether every instance answered and there is no finding.
    pub ok: bool,
    /// One row per instance, in hosts-file order.
    pub hosts: Vec<HostRow>,
    /// What the fleet as a whole needs looked at.
    pub findings: Vec<Finding>,
}

/// One instance in the report.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HostRow {
    /// Its name in the hosts file.
    pub name: String,
    /// Its URL.
    pub url: String,
    /// `ok`, `refused`, `unreachable` or `incompatible`.
    pub state: String,
    /// Why it is not `ok`.
    pub error: Option<String>,
    /// The inventory it returned, when `ok`.
    pub inventory: Option<serde_json::Value>,
}

/// One finding across the fleet.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    /// `version_split`, `unlisted_hep_sender` or `hep_sender_refused`.
    pub kind: String,
    /// What was found, naming the instances.
    pub detail: String,
}

/// How a `hep_sender_refused` finding labels its refusals.
///
/// One label for every authentication reason, because the reason a collector
/// records does not say which end is wrong: a wrong key and a sender on a
/// different HMAC version can both arrive as a MAC that does not verify. The
/// label names both causes and claims neither.
pub const REFUSED_AUTHENTICATION: &str = "refused: authentication (wrong key or HMAC version)";

/// The `hep_sender_refused` finding for one refused-source row of
/// `collector`'s inventory, when the row's address is a listed instance's
/// and the collector refused it for authentication; `None` otherwise.
///
/// `listed` maps each address a listed URL resolved to onto the names that
/// resolved to it. Reasons are read by name with
/// [`HepRefusal::from_name`](crate::capture::hep_roster::HepRefusal::from_name),
/// so a reason this build does not know is not counted as authentication.
///
/// The collector counts refusals for as long as it runs, so a sender whose
/// key was fixed keeps them. `senders` is the collector's list of admitted
/// senders: when it admitted a packet from the same address after the last
/// refusal, the sender is fixed and this is `None`. A time that is missing
/// or does not parse is read as no proof of a fix.
fn refused_sender(
    collector: &str,
    row: &serde_json::Value,
    senders: &[serde_json::Value],
    listed: &std::collections::BTreeMap<IpAddr, Vec<String>>,
) -> Option<Finding> {
    use crate::capture::hep_roster::HepRefusal;
    let peer = row["peer"].as_str()?;
    let names = listed.get(&peer.parse::<IpAddr>().ok()?)?;
    let time = |v: &serde_json::Value| {
        v["last_seen"]
            .as_str()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
    };
    if let Some(refused_at) = time(row) {
        let admitted_after = senders
            .iter()
            .filter(|s| s["peer"].as_str() == Some(peer))
            .filter_map(time)
            .any(|admitted_at| admitted_at > refused_at);
        if admitted_after {
            return None;
        }
    }
    let reasons: Vec<(&str, u64)> = row["by_reason"]
        .as_object()?
        .iter()
        .filter(|(name, _)| HepRefusal::from_name(name).is_some_and(HepRefusal::is_authentication))
        .filter_map(|(name, n)| Some((name.as_str(), n.as_u64().filter(|n| *n > 0)?)))
        .collect();
    if reasons.is_empty() {
        return None;
    }
    let total = reasons
        .iter()
        .fold(0u64, |sum, (_, n)| sum.saturating_add(*n));
    let packets = if total == 1 { "packet" } else { "packets" };
    let detail = reasons
        .iter()
        .map(|(name, n)| format!("{name} {n}"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(Finding {
        kind: "hep_sender_refused".to_string(),
        detail: format!(
            "{collector} refused {total} HEP {packets} from {} ({peer}): \
             {REFUSED_AUTHENTICATION}; the collector's reasons: {detail}",
            names.join(", ")
        ),
    })
}

/// The report for `results`.
#[must_use]
pub fn merge(results: Vec<HostResult>) -> FleetReport {
    let mut listed_names: std::collections::BTreeMap<IpAddr, Vec<String>> = Default::default();
    for r in &results {
        for ip in &r.addresses {
            let names = listed_names.entry(*ip).or_default();
            if !names.contains(&r.name) {
                names.push(r.name.clone());
            }
        }
    }
    let mut hosts = Vec::with_capacity(results.len());
    let mut versions: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut findings = Vec::new();
    for r in results {
        let (state, error, inventory) = match r.answer {
            Answer::Refused(code) => (
                "refused",
                Some(format!("the instance answered HTTP {code}")),
                None,
            ),
            Answer::Unreachable(why) => ("unreachable", Some(why), None),
            Answer::Inventory(v) => match v["schema_version"].as_u64() {
                Some(n) if (1..=INVENTORY_SCHEMA_VERSION).contains(&n) => ("ok", None, Some(v)),
                Some(n) => (
                    "incompatible",
                    Some(format!(
                        "the instance answered inventory schema_version {n}; this sipnab \
                         reads up to {INVENTORY_SCHEMA_VERSION}"
                    )),
                    None,
                ),
                None => (
                    "incompatible",
                    Some("the answer carries no inventory schema_version".to_string()),
                    None,
                ),
            },
        };
        if let Some(v) = &inventory {
            let build = super::fleet_rollups::build_of(v).unwrap_or_else(|| "unknown".to_string());
            versions.entry(build).or_default().push(r.name.clone());
            let senders = v["hep_listener"]["senders"].as_array().map(Vec::as_slice);
            for peer in senders.unwrap_or_default() {
                let Some(text) = peer["peer"].as_str() else {
                    continue;
                };
                let known = text
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| listed_names.contains_key(&ip));
                if !known {
                    findings.push(Finding {
                        kind: "unlisted_hep_sender".to_string(),
                        detail: format!(
                            "{} receives HEP from {text}, which is no instance in the \
                             hosts file",
                            r.name
                        ),
                    });
                }
            }
            let refused = v["hep_listener"]["refused_sources"]
                .as_array()
                .map(Vec::as_slice);
            findings.extend(refused.unwrap_or_default().iter().filter_map(|row| {
                refused_sender(&r.name, row, senders.unwrap_or_default(), &listed_names)
            }));
        }
        hosts.push(HostRow {
            name: r.name,
            url: r.url,
            state: state.to_string(),
            error,
            inventory,
        });
    }
    if versions.len() > 1 {
        let detail = versions
            .iter()
            .map(|(line, names)| format!("{} run {line}", names.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        findings.insert(
            0,
            Finding {
                kind: "version_split".to_string(),
                detail,
            },
        );
    }
    let ok = findings.is_empty() && hosts.iter().all(|h| h.state == "ok");
    FleetReport {
        schema_version: REPORT_SCHEMA_VERSION,
        ok,
        hosts,
        findings,
    }
}

/// The report as a table, one line per instance, then the findings. The
/// version, an error and a finding quote what an instance claims, so each
/// control character in them becomes U+FFFD
/// ([`crate::output::query::clean`]).
#[must_use]
pub fn render_table(report: &FleetReport) -> String {
    use crate::output::query::clean;
    use std::fmt::Write as _;
    /// The first twelve characters of a digest, or `-`.
    fn short(v: &serde_json::Value) -> String {
        v.as_str().map_or_else(
            || "-".to_string(),
            |d| clean(&d.chars().take(12).collect::<String>()),
        )
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<16} {:<12} {:<12} {:<12} {:<12} {:<12} {:>6} {:>10}",
        "NAME", "STATE", "VERSION", "COMMIT", "BINARY", "CONFIG", "UID", "UPTIME_S"
    );
    for h in &report.hosts {
        match &h.inventory {
            Some(v) => {
                let _ = writeln!(
                    out,
                    "{:<16} {:<12} {:<12} {:<12} {:<12} {:<12} {:>6} {:>10}",
                    h.name,
                    h.state,
                    clean(v["build"]["version"].as_str().unwrap_or("-")),
                    short(&v["build"]["commit"]),
                    short(&v["binary"]["sha256"]),
                    short(&v["config"]["effective_sha256"]),
                    v["privilege"]["uid"]
                        .as_u64()
                        .map_or_else(|| "-".to_string(), |u| u.to_string()),
                    v["process"]["uptime_seconds"]
                        .as_u64()
                        .map_or_else(|| "-".to_string(), |u| u.to_string()),
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "{:<16} {:<12} {}",
                    h.name,
                    h.state,
                    clean(h.error.as_deref().unwrap_or(""))
                );
            }
        }
    }
    for f in &report.findings {
        let _ = writeln!(out, "finding {}: {}", f.kind, clean(&f.detail));
    }
    out
}

/// Ask `entry` for its inventory, waiting at most `timeout` for each step.
///
/// The token is read from `entry.token_file` and goes nowhere but the
/// `Authorization` header: no error this returns quotes it.
#[must_use]
pub fn fetch(entry: &HostEntry, timeout: std::time::Duration) -> HostResult {
    fetch_with(entry, read_files(entry), timeout)
}

/// The URL of `entry` as the report shows it: one with credentials in it is
/// refused, and is still in the report.
fn shown_url(entry: &HostEntry) -> String {
    super::run_provenance::shown_url(&entry.url)
}

/// [`fetch`], with the files of `entry` already read by [`read_files`].
/// Reads no file: this is the part that uses the network.
#[must_use]
pub fn fetch_with(
    entry: &HostEntry,
    files: Result<HostFiles, String>,
    timeout: std::time::Duration,
) -> HostResult {
    let mut addresses = Vec::new();
    let answer = match files {
        Ok(files) => ask(&files, timeout, &mut addresses),
        Err(e) => {
            // The report names what the host resolved to even when a file
            // of the entry was refused.
            if let Ok(base) = super::https_client::Endpoint::parse(
                &entry.url,
                super::https_client::UrlUse::FLEET,
                entry.allow_http,
            ) {
                resolve_into(&base, &mut addresses);
            }
            Err(e)
        }
    }
    .unwrap_or_else(Answer::Unreachable);
    HostResult {
        name: entry.name.clone(),
        url: shown_url(entry),
        addresses,
        answer,
    }
}

/// What a request to one instance takes from files: read before the first
/// connection, so a run started as root reads them as root and asks as the
/// user it dropped to.
pub struct HostFiles {
    /// The instance's URL, parsed.
    base: super::https_client::Endpoint,
    /// The bearer token, checked to be one token on one line.
    token: String,
    /// The TLS client configuration, for an `https` URL.
    tls: Option<std::sync::Arc<super::https_client::TlsClient>>,
}

impl HostFiles {
    /// The bearer token read from the token file.
    #[must_use]
    pub(crate) fn token(&self) -> &str {
        &self.token
    }
}

/// Read the token file, the CA file and the client certificate of `entry`.
/// Makes no connection and resolves no name.
///
/// # Errors
///
/// The URL, the token file, the CA file or the client certificate is refused;
/// the text is the instance's [`Answer::Unreachable`] message, and never
/// quotes the token.
pub fn read_files(entry: &HostEntry) -> Result<HostFiles, String> {
    files_with(entry, |trust| {
        super::https_client::client_config_with_cert(
            entry.ca_file.as_deref(),
            None,
            trust,
            crate::tls_files::identity::CertFiles {
                cert: entry.client_cert_file.as_deref(),
                key: entry.client_key_file.as_deref(),
                names: crate::tls_files::identity::CertNames {
                    cert: "client_cert_file",
                    key: "client_key_file",
                },
            },
        )
    })
}

/// [`read_files`] for a center's drill-down into a member, which presents no
/// client certificate and has no setting to name one.
///
/// # Errors
///
/// As [`read_files`].
pub(crate) fn read_files_without_cert(entry: &HostEntry) -> Result<HostFiles, String> {
    files_with(entry, |trust| {
        super::https_client::client_config(entry.ca_file.as_deref(), None, trust)
    })
}

/// [`read_files`], with the TLS client of an `https` URL made by `tls` from
/// the names its trust errors carry.
fn files_with(
    entry: &HostEntry,
    tls: impl FnOnce(
        &crate::tls_files::TrustNames<'_>,
    ) -> Result<std::sync::Arc<super::https_client::TlsClient>, String>,
) -> Result<HostFiles, String> {
    use super::https_client::{Endpoint, UrlUse};
    use std::io::Read as _;

    let base = Endpoint::parse(&entry.url, UrlUse::FLEET, entry.allow_http)?;
    let mut token = String::new();
    sipnab_common::private_file::open_private_file(&entry.token_file, "token_file")?
        .read_to_string(&mut token)
        .map_err(|e| format!("token_file '{}': {e}", entry.token_file.display()))?;
    let token = token.trim();
    if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "token_file '{}' does not hold one token on one line",
            entry.token_file.display()
        ));
    }
    let tls = if base.tls {
        Some(tls(&crate::tls_files::TrustNames {
            ca: "ca_file",
            extra: "ca_file",
            issuer: "the instance's issuer",
        })?)
    } else {
        None
    };
    Ok(HostFiles {
        base,
        token: token.to_string(),
        tls,
    })
}

/// Add what the host of `base` resolves to, if it resolves.
fn resolve_into(base: &super::https_client::Endpoint, addresses: &mut Vec<IpAddr>) {
    use std::net::ToSocketAddrs as _;
    if let Ok(found) = (base.host.as_str(), base.port).to_socket_addrs() {
        addresses.extend(found.map(|a| a.ip()));
    }
}

/// [`fetch_with`]'s work, with every failure as the message for
/// [`Answer::Unreachable`]. `addresses` receives what the URL's host
/// resolved to, even when the request then fails.
fn ask(
    files: &HostFiles,
    timeout: std::time::Duration,
    addresses: &mut Vec<IpAddr>,
) -> Result<Answer, String> {
    resolve_into(&files.base, addresses);
    get_with(files, "/v1/inventory", timeout, &mut |reader| {
        read_inventory(reader)
    })
}

/// `GET route` on the instance `files` reach, `route` being a path and its
/// query under the URL's own path, with the instance's token; its answer is
/// read by `read`.
///
/// # Errors
///
/// No connection, or what `read` returns. No message quotes the token.
pub(crate) fn get_with<T>(
    files: &HostFiles,
    route: &str,
    timeout: std::time::Duration,
    read: &mut dyn FnMut(&mut dyn std::io::BufRead) -> Result<T, String>,
) -> Result<T, String> {
    let request = get_request(files, route);
    let HostFiles { base, tls, .. } = files;
    super::https_client::exchange(base, timeout, tls.as_ref(), request.as_bytes(), |r| read(r))
}

/// [`get_with`] at `addrs`, whatever the URL's host resolves to by now, all
/// of it by `deadline` ([`super::https_client::exchange_at`]).
///
/// # Errors
///
/// As [`get_with`], or `deadline` passed.
#[cfg(feature = "api")]
pub(crate) fn get_at<T>(
    files: &HostFiles,
    route: &str,
    addrs: &[std::net::SocketAddr],
    deadline: std::time::Instant,
    read: &mut dyn FnMut(&mut dyn std::io::BufRead) -> Result<T, String>,
) -> Result<T, String> {
    let request = get_request(files, route);
    let HostFiles { base, tls, .. } = files;
    super::https_client::exchange_at(
        base,
        addrs,
        deadline,
        tls.as_ref(),
        request.as_bytes(),
        |r| read(r),
    )
}

/// The request of a `GET route` on the instance `files` reach.
fn get_request(files: &HostFiles, route: &str) -> String {
    let HostFiles { base, token, .. } = files;
    let path = format!("{}{route}", base.target.trim_end_matches('/'));
    format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
         Accept: application/json\r\nConnection: close\r\n\r\n",
        base.host_header()
    )
}

/// An instance's answer to `GET /v1/inventory`, read from `reader`.
/// Public for the fuzz target `fuzz_fleet_answer`: the answer is what a
/// member sends.
///
/// # Errors
///
/// The answer is not HTTP, its headers or body are over their limits, its
/// body did not arrive whole (a timeout or a close in the middle, named as
/// such), or the body is not JSON.
pub fn read_inventory(reader: &mut dyn std::io::BufRead) -> Result<Answer, String> {
    let head = super::https_client::read_head(reader, MAX_HEAD_BYTES, "the answer's headers")?;
    let status = super::https_client::status_of(&head)?;
    if status != 200 {
        return Ok(Answer::Refused(status));
    }
    let (body, more) = super::https_client::read_body(reader, &head, MAX_ANSWER_BYTES)?;
    if more {
        return Err(format!(
            "the answer is larger than {MAX_ANSWER_BYTES} bytes"
        ));
    }
    serde_json::from_slice(&body)
        .map(Answer::Inventory)
        .map_err(|e| format!("the answer is not JSON: {e}"))
}

/// `sipnab fleet verify` in a build that links the history store: the
/// pass of [`super::fleet_verify::run`] on the standard streams. Returns
/// the exit code.
#[cfg(feature = "fleet-store")]
fn verify_command(flags: crate::cli::fleet_args::VerifyFlags) -> i32 {
    let args = super::fleet_verify::VerifyArgs {
        store: flags.store,
        store_key_file: flags.store_key_file,
        store_old_key_files: flags.store_old_key_file,
        class: flags
            .class
            .map(crate::cli::fleet_args::HistoryClass::as_str),
        from: flags.from,
        to: flags.to,
        json: flags.json,
    };
    if crate::privilege::is_root() {
        // For the one line `--no-priv-drop` or the macOS rule logs. A run
        // that is not root logs nothing new.
        crate::app::bootstrap::init_logging_at("warn");
    }
    let run_as = flags.run_as;
    super::fleet_verify::run(
        &args,
        chrono::Utc::now(),
        // Every key file first, then the drop, then the history files: a
        // run started as root lists and reads them as the user it dropped
        // to, and is refused here when that user cannot (COMMANDS-KEEP-ROOT).
        &mut |history| {
            crate::early_exit::confine(
                "fleet verify",
                run_as.asked(),
                &crate::early_exit::read_tree_needs(history, HISTORY_OF_STORE),
            )
            .map(|_| ())
        },
        &mut crate::output::stdout::lock(),
        &mut std::io::stderr().lock(),
    )
}

/// What the refusal of a start calls the history directory, in
/// `sipnab fleet verify` as in `sipnab fleet serve`.
#[cfg(feature = "fleet-store")]
pub(super) const HISTORY_OF_STORE: &str = "the history store of --store";

/// `sipnab fleet verify` in a build without the history store: there is
/// nothing it could read, so the pass cannot run. Returns exit code 2.
#[cfg(not(feature = "fleet-store"))]
fn verify_command(flags: crate::cli::fleet_args::VerifyFlags) -> i32 {
    use std::io::Write as _;
    let _ = flags;
    let _ = writeln!(std::io::stderr(), "sipnab fleet verify: {NO_HISTORY_STORE}");
    2
}

/// What `sipnab fleet verify` says in a build without the history store.
#[cfg(not(feature = "fleet-store"))]
const NO_HISTORY_STORE: &str = "this build has no history store (Cargo feature `fleet-store`): \
     run the command from the build the center runs";

/// `sipnab fleet ...`, with `args` as its whole command line, the first
/// being the command's own name. Returns the exit code.
pub fn main(args: impl IntoIterator<Item = std::ffi::OsString>) -> i32 {
    use clap::Parser as _;
    use std::io::Write as _;
    let cli = match crate::cli::fleet_args::FleetCli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            let e = crate::cli::given::without_value(e);
            return crate::output::stdout::clap_exit_code(&e);
        }
    };
    let (hosts, json, timeout, run_as) = match cli.command {
        crate::cli::fleet_args::FleetCommand::Inventory {
            hosts,
            json,
            timeout,
            tls_profile,
            no_classical_tls,
            run_as,
        } => {
            crate::app::bootstrap::install_tls_rules(
                crate::config::TlsProfile::effective(tls_profile, None),
                !no_classical_tls,
            );
            (hosts, json, timeout, run_as)
        }
        crate::cli::fleet_args::FleetCommand::Keygen { out } => {
            return match sipnab_common::seal::write_new_key_file(
                &out,
                &sipnab_common::seal::system_draw,
            ) {
                Ok(id) => {
                    let line = format!("{}: key id {id}\n", out.display());
                    i32::from(!super::batch::write_stdout(&line))
                }
                Err(e) => {
                    let _ = writeln!(std::io::stderr(), "sipnab fleet keygen: {e}");
                    2
                }
            };
        }
        crate::cli::fleet_args::FleetCommand::Serve(flags) => {
            let crate::cli::fleet_args::ServeFlags {
                listen,
                store,
                store_key_file,
                store_old_key_file,
                store_encryption,
                signing_key_file,
                revoked_file,
                tls_cert,
                tls_key,
                tls_client_ca,
                tls_client_auth,
                tls_bind_token_to_cert,
                tls_profile,
                no_classical_tls,
                plain_http,
                insecure_plain_http_on_network,
                allow_http,
                retention_hours,
                forget_after_days,
                alert_exec,
                silent_after_missed,
                allowed_host,
                rate_limit_per_peer,
                calls_retention_days,
                rollups_retention_days,
                calls_flush_secs,
                history_max_gib,
                sandbox,
                intake_high_water_mib,
                drill_token_dir,
                drill_ca_file,
                drill_timeout_secs,
                drill_max_members,
                drill_allow_loopback,
                ask_ttl_secs,
                audit_retention_days,
                run_as,
            } = *flags;
            crate::app::bootstrap::init_logging_at("info");
            crate::app::bootstrap::install_tls_rules(
                crate::config::TlsProfile::effective(tls_profile, None),
                !no_classical_tls,
            );
            return super::fleet_center::serve(super::fleet_center::ServeArgs {
                listen,
                store,
                store_key_file,
                store_old_key_files: store_old_key_file,
                store_encryption,
                signing_key_file,
                revoked_file,
                tls_cert,
                tls_key,
                client_auth: crate::config::ClientCertAuth {
                    ca: tls_client_ca,
                    mode: tls_client_auth,
                },
                bind_token_to_cert: tls_bind_token_to_cert,
                plain_http: crate::plain_http::PlainHttp {
                    on_network: insecure_plain_http_on_network,
                    on_loopback: plain_http,
                },
                retention_hours,
                forget_after_days,
                alert_exec,
                silent_after_missed,
                allowed_hosts: allowed_host,
                rate_limit_per_peer,
                calls_retention_days,
                rollups_retention_days,
                calls_flush_secs,
                history_max_gib,
                sandbox: sandbox.into(),
                intake_high_water_mib,
                drill: super::fleet_dialogs::DrillSettings {
                    token_dir: drill_token_dir,
                    ca_file: drill_ca_file,
                    timeout: std::time::Duration::from_secs(drill_timeout_secs),
                    max_members: usize::try_from(drill_max_members).unwrap_or(usize::MAX),
                    allow_loopback: drill_allow_loopback,
                    allow_http,
                    ask_ttl: std::time::Duration::from_secs(ask_ttl_secs),
                },
                audit_retention_days,
                run_as,
            });
        }
        crate::cli::fleet_args::FleetCommand::Verify(flags) => return verify_command(flags),
        crate::cli::fleet_args::FleetCommand::Traffic(flags) => {
            return super::fleet_query::traffic_command(flags);
        }
        crate::cli::fleet_args::FleetCommand::Alerts(flags) => {
            return super::fleet_query::alerts_command(flags);
        }
        crate::cli::fleet_args::FleetCommand::Correlated(flags) => {
            return super::fleet_query::correlated_command(flags);
        }
        crate::cli::fleet_args::FleetCommand::Members(flags) => {
            return super::fleet_query::members_command(flags);
        }
        crate::cli::fleet_args::FleetCommand::History(flags) => {
            return super::fleet_query::history_command(flags);
        }
        crate::cli::fleet_args::FleetCommand::Calls(flags) => {
            return super::fleet_query::calls_command(flags);
        }
        crate::cli::fleet_args::FleetCommand::Dialogs(flags) => {
            return super::fleet_query::dialogs_command(flags);
        }
    };
    let mut err = std::io::stderr();
    let entries = match std::fs::read_to_string(&hosts)
        .map_err(|e| e.to_string())
        .and_then(|t| parse_hosts(&t))
    {
        Ok(entries) => entries,
        Err(e) => {
            let _ = writeln!(err, "sipnab fleet: --hosts '{}': {e}", hosts.display());
            return 2;
        }
    };
    let timeout = std::time::Duration::from_secs(timeout);
    // Every file first, then the drop, then the network: a run started as
    // root reads its token files as root and asks each host as the user it
    // dropped to (COMMANDS-KEEP-ROOT).
    let files: Vec<_> = entries.iter().map(read_files).collect();
    if crate::privilege::is_root() {
        // For the one line `--no-priv-drop` or the macOS rule logs. A run
        // that is not root logs nothing new.
        crate::app::bootstrap::init_logging_at("warn");
    }
    if let Err(e) = crate::early_exit::confine("fleet inventory", run_as.asked(), &[]) {
        let _ = writeln!(err, "sipnab {e}");
        return 2;
    }
    // One thread per instance, at most MAX_ASKING at once, so one slow host
    // costs one timeout, not one per host after it, and a long hosts file
    // does not start a thread per line. The order of the report is the
    // file's order.
    let mut results: Vec<HostResult> = Vec::with_capacity(entries.len());
    let mut files = files.into_iter();
    for batch in entries.chunks(MAX_ASKING) {
        let batch_files: Vec<_> = files.by_ref().take(batch.len()).collect();
        std::thread::scope(|scope| {
            let handles: Vec<_> = batch
                .iter()
                .zip(batch_files)
                .map(|(e, files)| scope.spawn(move || fetch_with(e, files, timeout)))
                .collect();
            results.extend(handles.into_iter().zip(batch).map(|(h, e)| {
                h.join().unwrap_or_else(|_| HostResult {
                    name: e.name.clone(),
                    url: shown_url(e),
                    addresses: Vec::new(),
                    answer: Answer::Unreachable("the request thread failed".to_string()),
                })
            }));
        });
    }
    let report = merge(results);
    let text = if json {
        match serde_json::to_string_pretty(&report) {
            Ok(t) => t + "\n",
            Err(e) => {
                let _ = writeln!(err, "sipnab fleet: the report did not serialize: {e}");
                return 1;
            }
        }
    } else {
        crate::text::answer_text(&render_table(&report)).into_owned()
    };
    if !super::batch::write_stdout(&text) {
        return 1;
    }
    i32::from(!report.ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A URL with credentials in it is refused, and the report shows the
    /// instance without them.
    #[test]
    fn the_report_shows_a_refused_url_without_its_credentials() -> Result<(), String> {
        let hosts = parse_hosts(
            "[[host]]\nname = \"a\"\nurl = \"https://user:pw@a.example.net\"\ntoken_file = \"t\"\n",
        )?;
        let results = hosts
            .iter()
            .map(|entry| fetch_with(entry, read_files(entry), std::time::Duration::ZERO))
            .collect();
        let said = serde_json::to_string(&merge(results)).map_err(|e| e.to_string())?;
        assert!(said.contains("@a.example.net"), "{said}");
        assert!(!said.contains("pw"), "{said}");
        Ok(())
    }

    /// An inventory answer read from `wire`, as `ask` reads one.
    fn inventory_of(wire: &[u8]) -> Result<Answer, String> {
        read_inventory(&mut std::io::BufReader::new(wire))
    }

    #[test]
    fn a_whole_inventory_answer_is_the_inventory() {
        let got = inventory_of(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"calls\":3}");
        assert_eq!(
            got,
            Ok(Answer::Inventory(serde_json::json!({"calls": 3}))),
            "a whole JSON body is the inventory"
        );
    }

    #[test]
    fn an_inventory_answer_cut_short_says_so_and_not_that_it_is_not_json() {
        let got = inventory_of(b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"calls\":");
        let e = got.expect_err("a body cut short is not an inventory");
        assert!(e.contains("9 of its 40 bytes"), "names the short read: {e}");
        assert!(
            !e.contains("not JSON"),
            "a short body is not reported as bad JSON: {e}"
        );
    }

    #[test]
    fn a_chunked_inventory_answer_without_its_last_chunk_is_refused() {
        let got = inventory_of(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{\"calls\":\r\n",
        );
        let e = got.expect_err("a chunked body without its last chunk is not an inventory");
        assert!(
            e.contains("before its last chunk"),
            "names what is missing: {e}"
        );
    }

    #[test]
    fn a_whole_inventory_answer_that_is_not_json_says_so() {
        let got = inventory_of(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc");
        let e = got.expect_err("a whole body that is not JSON is refused");
        assert!(e.contains("not JSON"), "names the parse failure: {e}");
    }

    type TestError = Box<dyn std::error::Error>;

    fn inv(node: &str, version_line: &str, senders: &[&str]) -> serde_json::Value {
        let senders: Vec<serde_json::Value> = senders
            .iter()
            .map(|p| serde_json::json!({"peer": p, "capture_id": 7, "silent": false}))
            .collect();
        serde_json::json!({
            "schema_version": 1,
            "node_name": node,
            "build": {"version_line": version_line, "version": version_line, "commit": "abc"},
            "binary": {"sha256": "00"},
            "config": {
                "parsed_sha256": "parsedparsedparsed",
                "file_sha256": "filefilefilefile",
                "effective_sha256": format!("eff0{node}0123456789"),
            },
            "privilege": {"uid": 1000, "root": false},
            "process": {"uptime_seconds": 5},
            "hep_listener": {"listening": !senders.is_empty(), "senders": senders},
        })
    }

    fn host(name: &str, ip: &str, answer: Answer) -> Result<HostResult, TestError> {
        Ok(HostResult {
            name: name.to_string(),
            url: format!("http://{ip}:8080"),
            addresses: vec![ip.parse()?],
            answer,
        })
    }

    /// One instance down: the report still lists the other, says which one
    /// failed and why, and is not ok.
    #[test]
    fn one_unreachable_host_is_reported_and_the_rest_listed() -> Result<(), TestError> {
        let r = merge(vec![
            host(
                "edge-a",
                "192.0.2.10",
                Answer::Inventory(inv("edge-a", "v1", &[])),
            )?,
            host(
                "edge-b",
                "192.0.2.11",
                Answer::Unreachable("connection refused".into()),
            )?,
            host("edge-c", "192.0.2.12", Answer::Refused(401))?,
        ]);
        assert!(!r.ok, "two of three hosts failed, so the fleet is not ok");
        let states: Vec<&str> = r.hosts.iter().map(|h| h.state.as_str()).collect();
        assert_eq!(
            states,
            ["ok", "unreachable", "refused"],
            "one row per host, in hosts-file order, each with its own state"
        );
        assert_eq!(
            r.hosts[1].error.as_deref(),
            Some("connection refused"),
            "the unreachable row carries the reason the request failed"
        );
        assert!(
            r.hosts[2]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("401")),
            "the refused row names the HTTP status"
        );
        assert_eq!(
            r.hosts[0]
                .inventory
                .as_ref()
                .map(|v| v["node_name"].clone()),
            Some(serde_json::json!("edge-a")),
            "the answering host's inventory is kept"
        );
        assert_eq!(
            r.hosts[1].inventory, None,
            "no inventory for a host that did not answer"
        );
        Ok(())
    }

    /// All answering, same build, no stray sender: ok, no findings.
    #[test]
    fn a_healthy_fleet_is_ok() -> Result<(), TestError> {
        let r = merge(vec![
            host(
                "edge-a",
                "192.0.2.10",
                Answer::Inventory(inv("edge-a", "v1", &[])),
            )?,
            host(
                "hub",
                "192.0.2.1",
                Answer::Inventory(inv("hub", "v1", &["192.0.2.10"])),
            )?,
        ]);
        assert!(r.ok, "{r:?}");
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        assert_eq!(r.hosts.len(), 2, "both answering hosts are listed");
        Ok(())
    }

    /// A newer inventory schema, or none, is reported as incompatible and
    /// not read as zeros.
    #[test]
    fn an_unknown_schema_is_incompatible_not_misread() -> Result<(), TestError> {
        let mut newer = inv("edge-a", "v1", &[]);
        newer["schema_version"] = serde_json::json!(2);
        let r = merge(vec![
            host("edge-a", "192.0.2.10", Answer::Inventory(newer))?,
            host(
                "edge-b",
                "192.0.2.11",
                Answer::Inventory(serde_json::json!({"x": 1})),
            )?,
        ]);
        assert!(!r.ok, "an incompatible answer makes the fleet not ok");
        for row in &r.hosts {
            assert_eq!(row.state, "incompatible", "{row:?}");
            assert_eq!(
                row.inventory, None,
                "an unreadable record was passed on: {row:?}"
            );
        }
        assert!(
            r.hosts[0].error.as_deref().is_some_and(|e| e.contains('2')),
            "the error names the schema_version the host sent"
        );
        Ok(())
    }

    /// A HEP sender whose address is no listed instance's is a finding,
    /// naming the collector and the address; a listed one is not.
    #[test]
    fn an_unlisted_hep_sender_is_a_finding() -> Result<(), TestError> {
        let r = merge(vec![
            host(
                "edge-a",
                "192.0.2.10",
                Answer::Inventory(inv("edge-a", "v1", &[])),
            )?,
            host(
                "hub",
                "192.0.2.1",
                Answer::Inventory(inv("hub", "v1", &["192.0.2.10", "198.51.100.66"])),
            )?,
        ]);
        assert!(!r.ok, "an unlisted HEP sender makes the fleet not ok");
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        assert_eq!(
            r.findings[0].kind, "unlisted_hep_sender",
            "the finding is the unlisted sender"
        );
        assert!(
            r.findings[0].detail.contains("198.51.100.66"),
            "{:?}",
            r.findings
        );
        assert!(r.findings[0].detail.contains("hub"), "{:?}", r.findings);
        Ok(())
    }

    /// `v` with one refused source at `peer`, refused for `reasons`.
    fn refusing(
        mut v: serde_json::Value,
        peer: &str,
        reasons: &[(&str, u64)],
    ) -> serde_json::Value {
        let by_reason: serde_json::Map<String, serde_json::Value> = reasons
            .iter()
            .map(|(r, n)| ((*r).to_string(), serde_json::json!(n)))
            .collect();
        let packets: u64 = reasons.iter().map(|(_, n)| n).sum();
        let row = serde_json::json!({"peer": peer, "packets": packets, "by_reason": by_reason});
        match v["hep_listener"]["refused_sources"].as_array_mut() {
            Some(rows) => rows.push(row),
            None => v["hep_listener"]["refused_sources"] = serde_json::json!([row]),
        }
        v
    }

    /// The case seen live: a listed sender whose every packet the collector
    /// refuses for authentication. The report is not ok, and the finding
    /// names the collector, the sender, its address and how many packets,
    /// with the one label that does not claim to know which of the two
    /// causes it was.
    #[test]
    fn a_listed_sender_refused_for_authentication_is_a_finding() -> Result<(), TestError> {
        let hub = refusing(
            inv("hub", "v1", &["192.0.2.11"]),
            "192.0.2.13",
            &[("hmac_unsupported_version", 10)],
        );
        let r = merge(vec![
            host("hub", "192.0.2.10", Answer::Inventory(hub))?,
            host(
                "edge-a",
                "192.0.2.11",
                Answer::Inventory(inv("edge-a", "v1", &[])),
            )?,
            host("edge-old", "192.0.2.13", Answer::Refused(404))?,
        ]);
        assert!(!r.ok, "a refused listed sender makes the fleet not ok");
        let refused: Vec<&Finding> = r
            .findings
            .iter()
            .filter(|f| f.kind == "hep_sender_refused")
            .collect();
        assert_eq!(refused.len(), 1, "{:?}", r.findings);
        let d = &refused[0].detail;
        for want in [
            "hub",
            "edge-old",
            "192.0.2.13",
            "10",
            "refused: authentication (wrong key or HMAC version)",
            "hmac_unsupported_version",
        ] {
            assert!(d.contains(want), "{want} missing from {d}");
        }
        assert!(
            !d.contains("edge-a"),
            "the finding names only the refused sender: {d}"
        );
        Ok(())
    }

    /// Every authentication reason is flagged, and the packet count is the
    /// authentication refusals only; a listed sender refused only for a
    /// reason a key does not decide (the rate limit, the allowlist, a packet
    /// that does not parse) is no such finding.
    #[test]
    fn only_authentication_refusals_of_a_listed_sender_are_flagged() -> Result<(), TestError> {
        for reason in crate::capture::hep_roster::HepRefusal::ALL {
            let hub = refusing(
                inv("hub", "v1", &[]),
                "192.0.2.11",
                &[(reason.as_str(), 3), ("rate_limit_per_peer", 5)],
            );
            let r = merge(vec![
                host("hub", "192.0.2.10", Answer::Inventory(hub))?,
                host(
                    "edge-a",
                    "192.0.2.11",
                    Answer::Inventory(inv("edge-a", "v1", &[])),
                )?,
            ]);
            let found: Vec<&Finding> = r
                .findings
                .iter()
                .filter(|f| f.kind == "hep_sender_refused")
                .collect();
            if reason.is_authentication() {
                assert_eq!(found.len(), 1, "{reason:?}: {:?}", r.findings);
                assert!(
                    found[0].detail.contains("refused 3 HEP packets"),
                    "{reason:?}: the count is the authentication refusals: {}",
                    found[0].detail
                );
                assert!(!r.ok, "{reason:?}");
            } else {
                assert!(found.is_empty(), "{reason:?}: {:?}", r.findings);
            }
        }
        Ok(())
    }

    /// The collector counts refusals for as long as it runs, so a sender
    /// whose key was fixed still has them. Once the collector has admitted
    /// a packet from that address after its last refusal, the sender is no
    /// longer flagged; while the last refusal is the newer, it is. A row
    /// that carries no time is read as current, so nothing is hidden.
    #[test]
    fn a_sender_admitted_after_its_last_refusal_is_not_flagged() -> Result<(), TestError> {
        let at =
            |admitted: Option<&str>, refused: Option<&str>| -> Result<FleetReport, TestError> {
                let mut hub = inv("hub", "v1", &["192.0.2.11"]);
                if let Some(t) = admitted {
                    hub["hep_listener"]["senders"][0]["last_seen"] = serde_json::json!(t);
                }
                let mut hub = refusing(hub, "192.0.2.11", &[("hmac_bad_mac", 7)]);
                if let Some(t) = refused {
                    hub["hep_listener"]["refused_sources"][0]["last_seen"] = serde_json::json!(t);
                }
                Ok(merge(vec![
                    host("hub", "192.0.2.10", Answer::Inventory(hub))?,
                    host(
                        "edge-a",
                        "192.0.2.11",
                        Answer::Inventory(inv("edge-a", "v1", &[])),
                    )?,
                ]))
            };
        let flagged = |r: &FleetReport| r.findings.iter().any(|f| f.kind == "hep_sender_refused");
        let fixed = at(
            Some("2026-11-07T12:00:05.000Z"),
            Some("2026-11-07T12:00:01.000Z"),
        )?;
        assert!(!flagged(&fixed), "admitted after the refusals: {fixed:?}");
        assert!(fixed.ok, "{fixed:?}");
        let broken = at(
            Some("2026-11-07T12:00:01.000Z"),
            Some("2026-11-07T12:00:05.000Z"),
        )?;
        assert!(
            flagged(&broken),
            "refused after the last admission: {broken:?}"
        );
        let same = at(
            Some("2026-11-07T12:00:01.000Z"),
            Some("2026-11-07T12:00:01.000Z"),
        )?;
        assert!(flagged(&same), "a tie is not proof of a fix: {same:?}");
        // Another sender admitted later proves nothing about this one.
        let mut hub = inv("hub", "v1", &["192.0.2.99"]);
        hub["hep_listener"]["senders"][0]["last_seen"] =
            serde_json::json!("2026-11-07T12:00:09.000Z");
        let mut hub = refusing(hub, "192.0.2.11", &[("hmac_bad_mac", 7)]);
        hub["hep_listener"]["refused_sources"][0]["last_seen"] =
            serde_json::json!("2026-11-07T12:00:01.000Z");
        let other = merge(vec![
            host("hub", "192.0.2.10", Answer::Inventory(hub))?,
            host(
                "edge-a",
                "192.0.2.11",
                Answer::Inventory(inv("edge-a", "v1", &[])),
            )?,
            host(
                "edge-b",
                "192.0.2.99",
                Answer::Inventory(inv("edge-b", "v1", &[])),
            )?,
        ]);
        assert!(flagged(&other), "another address was admitted: {other:?}");
        for (a, r) in [
            (None, Some("2026-11-07T12:00:01.000Z")),
            (Some("2026-11-07T12:00:05.000Z"), None),
            (Some("not a time"), Some("2026-11-07T12:00:01.000Z")),
        ] {
            let rep = at(a, r)?;
            assert!(flagged(&rep), "{a:?} / {r:?}: {rep:?}");
        }
        Ok(())
    }

    /// An address no listed instance accounts for is not this finding: the
    /// collector's own refused-source list is where to read it, and an
    /// unlisted address is often not a sipnab at all.
    #[test]
    fn an_unlisted_refused_source_is_not_a_finding() -> Result<(), TestError> {
        let hub = refusing(
            inv("hub", "v1", &[]),
            "198.51.100.66",
            &[("hmac_bad_mac", 40)],
        );
        let r = merge(vec![host("hub", "192.0.2.10", Answer::Inventory(hub))?]);
        assert!(r.ok, "{r:?}");
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        Ok(())
    }

    /// Two builds in one fleet is a finding naming both.
    #[test]
    fn two_builds_in_one_fleet_is_a_finding() -> Result<(), TestError> {
        let r = merge(vec![
            host(
                "edge-a",
                "192.0.2.10",
                Answer::Inventory(inv("edge-a", "0.5.130", &[])),
            )?,
            host(
                "edge-b",
                "192.0.2.11",
                Answer::Inventory(inv("edge-b", "0.5.131", &[])),
            )?,
        ]);
        assert!(!r.ok, "two builds make the fleet not ok");
        assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
        assert_eq!(
            r.findings[0].kind, "version_split",
            "the finding is the build mismatch"
        );
        assert!(
            r.findings[0].detail.contains("0.5.130") && r.findings[0].detail.contains("0.5.131"),
            "the finding names both builds"
        );
        Ok(())
    }

    /// One version built from two commits is two builds, as the center's
    /// `version_split` counts them; one version and one commit with other
    /// features is one.
    #[test]
    fn one_version_from_two_commits_is_a_split() -> Result<(), TestError> {
        let at = |line: &str, commit: &str| {
            let mut v = inv("edge", line, &[]);
            v["build"]["version"] = serde_json::json!("0.5.300");
            v["build"]["commit"] = serde_json::json!(commit);
            v
        };
        let split = merge(vec![
            host("edge-a", "192.0.2.10", Answer::Inventory(at("a", "1111")))?,
            host("edge-b", "192.0.2.11", Answer::Inventory(at("b", "2222")))?,
        ]);
        assert_eq!(
            split
                .findings
                .iter()
                .map(|f| f.kind.as_str())
                .collect::<Vec<_>>(),
            vec!["version_split"],
            "two commits of one version: {:?}",
            split.findings
        );
        let one = merge(vec![
            host(
                "edge-a",
                "192.0.2.10",
                Answer::Inventory(at("a +tui", "1111")),
            )?,
            host("edge-b", "192.0.2.11", Answer::Inventory(at("b", "1111")))?,
        ]);
        assert!(
            one.findings.is_empty(),
            "one version and one commit: {:?}",
            one.findings
        );
        Ok(())
    }

    /// The hosts file: names, URLs and token files; unknown keys, repeated
    /// names and an empty list refused.
    #[test]
    fn the_hosts_file_is_parsed_and_checked() {
        let good = "[[host]]\nname = \"edge-a\"\nurl = \"https://edge-a.example.net:8443\"\n\
                    token_file = \"/etc/sipnab/fleet/edge-a.token\"\n\
                    [[host]]\nname = \"hub\"\nurl = \"http://192.0.2.1:8080\"\n\
                    token_file = \"hub.token\"\nca_file = \"ca.pem\"\n";
        let hosts = parse_hosts(good);
        assert_eq!(hosts.as_ref().map(Vec::len), Ok(2), "{hosts:?}");
        let refused = [
            ("", "no host"),
            (
                "[[host]]\nname = \"a\"\nurl = \"http://192.0.2.1\"\ntoken_file = \"t\"\nport = 1\n",
                "unknown",
            ),
            (
                "[[host]]\nname = \"a\"\nurl = \"http://192.0.2.1\"\ntoken_file = \"t\"\n\
              [[host]]\nname = \"a\"\nurl = \"http://192.0.2.2\"\ntoken_file = \"t\"\n",
                "twice",
            ),
            (
                "[[host]]\nname = \"\"\nurl = \"http://192.0.2.1\"\ntoken_file = \"t\"\n",
                "empty name",
            ),
        ];
        for (text, why) in refused {
            assert!(parse_hosts(text).is_err(), "accepted ({why}): {text:?}");
        }
    }

    /// The table names every instance and its state, and every finding.
    #[test]
    fn the_table_shows_every_host_and_finding() -> Result<(), TestError> {
        let r = merge(vec![
            host(
                "edge-a",
                "192.0.2.10",
                Answer::Inventory(inv("edge-a", "0.5.130", &[])),
            )?,
            host(
                "edge-b",
                "192.0.2.11",
                Answer::Inventory(inv("edge-b", "0.5.131", &[])),
            )?,
            host(
                "edge-c",
                "192.0.2.12",
                Answer::Unreachable("timed out".into()),
            )?,
        ]);
        let t = render_table(&r);
        for want in [
            "edge-a",
            "edge-b",
            "edge-c",
            "unreachable",
            "timed out",
            "version_split",
        ] {
            assert!(t.contains(want), "{want} missing from:\n{t}");
        }
        // CONFIG is the effective digest, per instance: the one that also
        // moves when a flag does.
        let row = |name: &str| t.lines().find(|l| l.starts_with(name)).unwrap_or_default();
        assert!(row("edge-a").contains("eff0edge-a01"), "{t}");
        assert!(row("edge-b").contains("eff0edge-b01"), "{t}");
        assert!(
            !t.contains("parsedparsed"),
            "the parsed digest is not CONFIG:\n{t}"
        );
        Ok(())
    }
}

/// One behavior each, by category, for the inventory report's rules
/// (SUCCESS, FAILURE, EDGE): [`merge`], [`parse_hosts`] and
/// [`render_table`].
#[cfg(test)]
mod behavior_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    fn inv(node: &str, line: &str) -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "node_name": node,
            "build": {"version_line": line, "version": line, "commit": "abc"},
            "binary": {"sha256": "00"},
            "config": {"effective_sha256": "eff0123456789abc"},
            "privilege": {"uid": 1000},
            "process": {"uptime_seconds": 42},
            "hep_listener": {"listening": false, "senders": [], "refused_sources": []},
        })
    }

    fn host(name: &str, ips: &[&str], answer: Answer) -> Result<HostResult, TestError> {
        Ok(HostResult {
            name: name.to_string(),
            url: format!("http://{name}.example.net:8080"),
            addresses: ips.iter().map(|ip| ip.parse()).collect::<Result<_, _>>()?,
            answer,
        })
    }

    fn with_senders(mut v: serde_json::Value, peers: &[&str]) -> serde_json::Value {
        v["hep_listener"]["senders"] = serde_json::json!(
            peers
                .iter()
                .map(|p| serde_json::json!({"peer": p}))
                .collect::<Vec<_>>()
        );
        v
    }

    fn with_refused(
        mut v: serde_json::Value,
        peer: &str,
        by_reason: serde_json::Value,
    ) -> serde_json::Value {
        v["hep_listener"]["refused_sources"] =
            serde_json::json!([{"peer": peer, "packets": 1, "by_reason": by_reason}]);
        v
    }

    fn kinds(r: &FleetReport) -> Vec<&str> {
        r.findings.iter().map(|f| f.kind.as_str()).collect()
    }

    const ONE_HOST: &str =
        "[[host]]\nname = \"a\"\nurl = \"http://192.0.2.1:8080\"\ntoken_file = \"t\"\n";

    // ── SUCCESS ─────────────────────────────────────────────────────────

    /// One instance that answers is a healthy fleet of one.
    #[test]
    fn success_a_fleet_of_one_is_ok() -> Result<(), TestError> {
        let r = merge(vec![host(
            "a",
            &["192.0.2.1"],
            Answer::Inventory(inv("a", "v1")),
        )?]);
        assert!(r.ok && r.findings.is_empty(), "{r:?}");
        Ok(())
    }

    /// The report says which format it is.
    #[test]
    fn success_the_report_names_its_schema_version() -> Result<(), TestError> {
        let r = merge(vec![host(
            "a",
            &["192.0.2.1"],
            Answer::Inventory(inv("a", "v1")),
        )?]);
        assert_eq!(r.schema_version, REPORT_SCHEMA_VERSION, "{r:?}");
        Ok(())
    }

    /// A hosts entry's `ca_file` is read.
    #[test]
    fn success_a_hosts_ca_file_is_read() -> Result<(), TestError> {
        let hosts = parse_hosts(&format!("{ONE_HOST}ca_file = \"/etc/sipnab/ca.pem\"\n"))?;
        assert_eq!(
            hosts[0].ca_file.as_deref(),
            Some(std::path::Path::new("/etc/sipnab/ca.pem")),
            "{hosts:?}"
        );
        Ok(())
    }

    /// The table shows each instance's uptime and user id.
    #[test]
    fn success_the_table_shows_uid_and_uptime() -> Result<(), TestError> {
        let r = merge(vec![host(
            "a",
            &["192.0.2.1"],
            Answer::Inventory(inv("a", "v1")),
        )?]);
        let t = render_table(&r);
        let row = t.lines().find(|l| l.starts_with('a')).ok_or("a row")?;
        assert!(
            row.contains("1000") && row.trim_end().ends_with("42"),
            "{row}"
        );
        Ok(())
    }

    /// A HEP sender at a listed instance's address is no finding.
    #[test]
    fn success_a_listed_hep_sender_is_no_finding() -> Result<(), TestError> {
        let hub = with_senders(inv("hub", "v1"), &["192.0.2.2"]);
        let r = merge(vec![
            host("hub", &["192.0.2.1"], Answer::Inventory(hub))?,
            host("edge", &["192.0.2.2"], Answer::Inventory(inv("edge", "v1")))?,
        ]);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        Ok(())
    }

    // ── FAILURE ─────────────────────────────────────────────────────────

    /// A hosts file that is not TOML is refused.
    #[test]
    fn failure_a_hosts_file_that_is_not_toml_is_refused() {
        assert!(
            parse_hosts("[[host]\nname = ").is_err_and(|e| !e.contains("names no")),
            "TOML's own refusal, not the empty-file one"
        );
    }

    /// A `[[host]]` with an empty URL is refused, naming the host.
    #[test]
    fn failure_an_empty_url_is_refused_by_host() {
        let text = "[[host]]\nname = \"edge-a\"\nurl = \"\"\ntoken_file = \"t\"\n";
        assert!(
            parse_hosts(text).is_err_and(|e| e.contains("edge-a") && e.contains("url")),
            "empty url"
        );
    }

    /// A `[[host]]` without `token_file` is refused.
    #[test]
    fn failure_a_host_without_a_token_file_is_refused() {
        let text = "[[host]]\nname = \"a\"\nurl = \"http://192.0.2.1:8080\"\n";
        assert!(parse_hosts(text).is_err(), "no token_file");
    }

    /// A URL of only spaces is refused like an empty one.
    #[test]
    fn failure_a_url_of_spaces_is_refused() {
        let text = "[[host]]\nname = \"a\"\nurl = \"   \"\ntoken_file = \"t\"\n";
        assert!(parse_hosts(text).is_err(), "whitespace url");
    }

    /// A name of only spaces is refused like an empty one.
    #[test]
    fn failure_a_name_of_spaces_is_refused() {
        let text = "[[host]]\nname = \"  \"\nurl = \"http://192.0.2.1\"\ntoken_file = \"t\"\n";
        assert!(parse_hosts(text).is_err(), "whitespace name");
    }

    /// An instance answering `500` is refused, naming the status.
    #[test]
    fn failure_a_500_is_a_refused_row_naming_the_status() -> Result<(), TestError> {
        let r = merge(vec![host("a", &["192.0.2.1"], Answer::Refused(500))?]);
        assert_eq!(
            (r.hosts[0].state.as_str(), r.hosts[0].error.as_deref()),
            ("refused", Some("the instance answered HTTP 500")),
            "{r:?}"
        );
        Ok(())
    }

    /// An inventory of `schema_version` 0 is incompatible, not read.
    #[test]
    fn failure_schema_version_zero_is_incompatible() -> Result<(), TestError> {
        let mut v = inv("a", "v1");
        v["schema_version"] = serde_json::json!(0);
        let r = merge(vec![host("a", &["192.0.2.1"], Answer::Inventory(v))?]);
        assert_eq!(r.hosts[0].state, "incompatible", "{r:?}");
        Ok(())
    }

    /// A `schema_version` that is a string is incompatible.
    #[test]
    fn failure_a_string_schema_version_is_incompatible() -> Result<(), TestError> {
        let mut v = inv("a", "v1");
        v["schema_version"] = serde_json::json!("1");
        let r = merge(vec![host("a", &["192.0.2.1"], Answer::Inventory(v))?]);
        assert_eq!(r.hosts[0].state, "incompatible", "{r:?}");
        Ok(())
    }

    /// An instance that is down makes the report not ok even with no finding.
    #[test]
    fn failure_one_host_down_makes_the_fleet_not_ok() -> Result<(), TestError> {
        let r = merge(vec![host(
            "a",
            &["192.0.2.1"],
            Answer::Unreachable("timed out".into()),
        )?]);
        assert!(!r.ok && r.findings.is_empty(), "{r:?}");
        Ok(())
    }

    // ── EDGE ────────────────────────────────────────────────────────────

    /// A HEP sender over IPv6 at a listed address is matched.
    #[test]
    fn edge_an_ipv6_sender_is_matched() -> Result<(), TestError> {
        let hub = with_senders(inv("hub", "v1"), &["2001:db8::2"]);
        let r = merge(vec![
            host("hub", &["2001:db8::1"], Answer::Inventory(hub))?,
            host(
                "edge",
                &["2001:db8::2"],
                Answer::Inventory(inv("edge", "v1")),
            )?,
        ]);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        Ok(())
    }

    /// A sender whose peer is not an address is reported unlisted, never
    /// matched by accident.
    #[test]
    fn edge_a_sender_that_is_not_an_address_is_unlisted() -> Result<(), TestError> {
        let hub = with_senders(inv("hub", "v1"), &["not-an-ip"]);
        let r = merge(vec![host("hub", &["192.0.2.1"], Answer::Inventory(hub))?]);
        assert_eq!(kinds(&r), ["unlisted_hep_sender"], "{:?}", r.findings);
        Ok(())
    }

    /// Two instances on one address are both named in a refusal finding.
    #[test]
    fn edge_two_instances_on_one_address_are_both_named() -> Result<(), TestError> {
        let hub = with_refused(
            inv("hub", "v1"),
            "192.0.2.2",
            serde_json::json!({"hmac_bad_mac": 3}),
        );
        let r = merge(vec![
            host("hub", &["192.0.2.1"], Answer::Inventory(hub))?,
            host(
                "edge-x",
                &["192.0.2.2"],
                Answer::Inventory(inv("edge-x", "v1")),
            )?,
            host(
                "edge-y",
                &["192.0.2.2"],
                Answer::Inventory(inv("edge-y", "v1")),
            )?,
        ]);
        let f = r
            .findings
            .iter()
            .find(|f| f.kind == "hep_sender_refused")
            .ok_or("a finding")?;
        assert!(f.detail.contains("edge-x, edge-y"), "{}", f.detail);
        Ok(())
    }

    /// A refused source with no reasons recorded is no finding.
    #[test]
    fn edge_a_refused_source_with_no_reasons_is_no_finding() -> Result<(), TestError> {
        let hub = with_refused(inv("hub", "v1"), "192.0.2.2", serde_json::json!({}));
        let r = merge(vec![
            host("hub", &["192.0.2.1"], Answer::Inventory(hub))?,
            host("edge", &["192.0.2.2"], Answer::Inventory(inv("edge", "v1")))?,
        ]);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        Ok(())
    }

    /// An authentication reason counted zero times is no finding.
    #[test]
    fn edge_a_zero_count_is_no_finding() -> Result<(), TestError> {
        let hub = with_refused(
            inv("hub", "v1"),
            "192.0.2.2",
            serde_json::json!({"hmac_bad_mac": 0}),
        );
        let r = merge(vec![
            host("hub", &["192.0.2.1"], Answer::Inventory(hub))?,
            host("edge", &["192.0.2.2"], Answer::Inventory(inv("edge", "v1")))?,
        ]);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        Ok(())
    }

    /// A reason name this build does not know is not counted as
    /// authentication.
    #[test]
    fn edge_an_unknown_reason_is_not_authentication() -> Result<(), TestError> {
        let hub = with_refused(
            inv("hub", "v1"),
            "192.0.2.2",
            serde_json::json!({"from_the_future": 9}),
        );
        let r = merge(vec![
            host("hub", &["192.0.2.1"], Answer::Inventory(hub))?,
            host("edge", &["192.0.2.2"], Answer::Inventory(inv("edge", "v1")))?,
        ]);
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        Ok(())
    }

    /// One refused packet is said in the singular.
    #[test]
    fn edge_one_refused_packet_is_singular() -> Result<(), TestError> {
        let hub = with_refused(
            inv("hub", "v1"),
            "192.0.2.2",
            serde_json::json!({"auth_missing": 1}),
        );
        let r = merge(vec![
            host("hub", &["192.0.2.1"], Answer::Inventory(hub))?,
            host("edge", &["192.0.2.2"], Answer::Inventory(inv("edge", "v1")))?,
        ]);
        assert!(
            r.findings[0].detail.contains("refused 1 HEP packet from"),
            "{}",
            r.findings[0].detail
        );
        Ok(())
    }

    /// An instance whose URL resolved to nothing never matches a sender.
    #[test]
    fn edge_a_host_with_no_addresses_matches_nothing() -> Result<(), TestError> {
        let hub = with_senders(inv("hub", "v1"), &["192.0.2.2"]);
        let r = merge(vec![
            host("hub", &["192.0.2.1"], Answer::Inventory(hub))?,
            host("edge", &[], Answer::Unreachable("no such host".into()))?,
        ]);
        assert!(
            kinds(&r).contains(&"unlisted_hep_sender"),
            "{:?}",
            r.findings
        );
        Ok(())
    }

    /// Unicode host names keep their row and their order.
    #[test]
    fn edge_unicode_host_names_keep_their_rows() -> Result<(), TestError> {
        let text = "[[host]]\nname = \"zürich\"\nurl = \"http://192.0.2.1\"\ntoken_file = \"t\"\n\
                    [[host]]\nname = \"東京\"\nurl = \"http://192.0.2.2\"\ntoken_file = \"t\"\n";
        let names: Vec<String> = parse_hosts(text)?.into_iter().map(|h| h.name).collect();
        assert_eq!(names, ["zürich", "東京"], "order and spelling kept");
        Ok(())
    }

    /// A table row's digest columns show at most twelve characters.
    #[test]
    fn edge_digests_are_cut_to_twelve_characters() -> Result<(), TestError> {
        let r = merge(vec![host(
            "a",
            &["192.0.2.1"],
            Answer::Inventory(inv("a", "v1")),
        )?]);
        let t = render_table(&r);
        assert!(
            t.contains("eff012345678 ") && !t.contains("eff0123456789"),
            "{t}"
        );
        Ok(())
    }

    /// An inventory missing its build still gets a row, with dashes.
    #[test]
    fn edge_a_missing_build_shows_dashes() -> Result<(), TestError> {
        let mut v = inv("a", "v1");
        v["build"] = serde_json::json!(null);
        let r = merge(vec![host("a", &["192.0.2.1"], Answer::Inventory(v))?]);
        let row = render_table(&r)
            .lines()
            .find(|l| l.starts_with('a'))
            .map(str::to_string)
            .ok_or("row")?;
        let version = row.split_whitespace().nth(2);
        assert_eq!(version, Some("-"), "the VERSION column is a dash: {row}");
        Ok(())
    }

    /// A version an instance claims with a terminal escape in it reaches
    /// the table, its row and the mismatch finding, as U+FFFD, and the
    /// error of a host that did not answer likewise.
    #[test]
    fn failure_a_claimed_version_cannot_drive_the_terminal() -> Result<(), TestError> {
        let mut claimed = inv("a", "v1\u{1b}[2J");
        claimed["build"]["version"] = serde_json::json!("v1\u{1b}[2J");
        let r = merge(vec![
            host("a", &["192.0.2.1"], Answer::Inventory(claimed))?,
            host("b", &["192.0.2.2"], Answer::Inventory(inv("b", "v2")))?,
            host(
                "c",
                &["192.0.2.3"],
                Answer::Unreachable("refused \u{9b}31m".into()),
            )?,
        ]);
        let t = render_table(&r);
        assert!(
            !t.contains('\u{1b}') && !t.contains('\u{9b}'),
            "no control character reaches the terminal: {t:?}"
        );
        assert_eq!(
            t.matches("v1\u{FFFD}[2J").count(),
            2,
            "the row and the finding show the version, the escape as U+FFFD: {t}"
        );
        assert!(
            t.contains("refused \u{FFFD}31m"),
            "the error's C1 escape is U+FFFD: {t}"
        );
        Ok(())
    }
}
