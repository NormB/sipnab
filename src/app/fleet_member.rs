// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A fleet member: this run reports its heartbeat to a fleet center
//! (`sipnab fleet serve`, [`super::fleet_center`]).
//!
//! Every `[fleet] heartbeat_secs` the member writes its inventory
//! (`GET /v1/inventory`, built by [`crate::output::inventory::current`]) as
//! one heartbeat file in its spool, and a delivery pass sends the spool to
//! the center's `POST /v1/fleet/ingest`, oldest first. The spool is the vCon
//! forwarder's ([`super::spool`]): the same naming, staging, ordering,
//! status classification and retry spacing, so a center that is away for a
//! while costs the member nothing but files, and the spool drains when it
//! returns.
//!
//! # Capture first
//!
//! The member runs on threads of its own, one that writes the spool and one
//! that sends it, and touches nothing the capture uses. A center that is
//! down, slow or refusing makes the member wait and retry; the capture never
//! waits on it, and the heartbeats keep their interval. A spool past
//! `[fleet] spool_max_files` drops its oldest heartbeats, which a newer one
//! supersedes anyway.
//!
//! # Replays
//!
//! The spool chooses a stream id once and numbers its heartbeats in it, and
//! keeps both in two dot-files beside them, so a restarted member continues
//! its stream. A heartbeat the center took but whose answer was lost is sent
//! again, and the center counts it once
//! ([`sipnab_common::positions::Positions::holds`]).

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use crate::secret_files::FileStamp;

/// The default seconds between heartbeats.
pub const DEFAULT_HEARTBEAT_SECS: u64 = 30;

/// The default most heartbeats the spool keeps: a day at the default
/// interval.
pub const DEFAULT_SPOOL_MAX_FILES: u64 = 2880;

/// The spool's stream id file.
const STREAM_FILE: &str = ".stream";

/// The spool's next-position file.
const SEQ_FILE: &str = ".next-seq";

/// Where heartbeats the center refused for good go.
const FAILED_DIR: &str = "failed";

/// How long one delivery may take to connect, send and be answered.
///
/// Not a setting: a center answers a heartbeat at once or not at all, and
/// the delivery retries on its own spacing either way.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// The most of the center's answer the member reads, head and body each.
const MAX_ANSWER_BYTES: usize = 16 * 1024;

/// What a member run reports, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberPlan {
    /// The center.
    pub url: super::https_client::Endpoint,
    /// The member's token file.
    pub token_file: PathBuf,
    /// The CA to trust for the center, if not the host's bundle.
    pub ca_file: Option<PathBuf>,
    /// The client certificate this member presents to the center, and its
    /// key.
    pub client_cert: (Option<PathBuf>, Option<PathBuf>),
    /// Where heartbeats wait.
    pub spool: PathBuf,
    /// Seconds between heartbeats.
    pub heartbeat_secs: u64,
    /// The most heartbeats the spool keeps.
    pub spool_max_files: u64,
    /// How the member pushes its ended calls; `None` when it pushes none.
    pub calls: Option<CallPlan>,
    /// `[fleet] rollup_secs`: the seconds of a rollup interval; 0 when the
    /// member sends no rollup.
    pub rollup_secs: u64,
    /// `[fleet] advertise_url`: where the center pulls drill-downs from,
    /// sent in each heartbeat.
    pub advertise_url: Option<String>,
    /// `[fleet] drill_history`: the capture files a drill-down reads, which
    /// the member prunes to `history_hours`.
    pub history: Option<super::fleet_drill::HistoryPlan>,
    /// `[fleet] answer_asks`: check in at the center for relayed asks.
    pub answer_asks: bool,
}

/// How often a member with a fleet history prunes it.
const PRUNE_EVERY: Duration = Duration::from_secs(60);

/// The longest `[fleet] advertise_url`, in bytes.
pub const MAX_ADVERTISE_URL_BYTES: usize = 2048;

/// `[fleet] advertise_url`, checked: an `https://` URL of at most
/// [`MAX_ADVERTISE_URL_BYTES`], or with `allow_http` an `http://` URL to this
/// machine.
///
/// # Errors
///
/// The URL is too long, does not parse, or is plain HTTP without
/// `allow_http` or to another machine. The message names the key.
pub fn advertise_url(url: &str, allow_http: bool) -> Result<String, String> {
    use super::https_client::{Endpoint, UrlUse};
    advertise_url_length(url)?;
    Endpoint::parse(url, UrlUse::FLEET_REPORT, allow_http)
        .map_err(|e| format!("[fleet] advertise_url {e}"))?;
    Ok(url.to_string())
}

/// Refuse a `[fleet] advertise_url` over [`MAX_ADVERTISE_URL_BYTES`].
///
/// # Errors
///
/// The URL is too long.
pub fn advertise_url_length(url: &str) -> Result<(), String> {
    if url.len() > MAX_ADVERTISE_URL_BYTES {
        return Err(format!(
            "[fleet] advertise_url is longer than {MAX_ADVERTISE_URL_BYTES} bytes"
        ));
    }
    Ok(())
}

/// How a member pushes its ended calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallPlan {
    /// `[fleet] call_push`: `exceptions` or `all`.
    pub rule: super::fleet_calls::CallPush,
    /// `[fleet] exception_max_per_sec`.
    pub max_per_sec: u32,
    /// `[fleet] spool_key_file`.
    pub key_file: PathBuf,
}

/// The call push `[fleet]` asks for; `None` when the member pushes no call.
///
/// With no `call_push`, a member that has a `spool_key_file` pushes
/// `exceptions` and one without pushes none, so a member set up before call
/// records existed runs as it did.
///
/// # Errors
///
/// `call_push` is not one of its three values, `exception_max_per_sec` is
/// out of range, or `call_push` asks for records with no `spool_key_file`
/// to seal them under. The message names the key.
pub fn call_plan(keys: &crate::config::FleetConfig) -> Result<Option<CallPlan>, String> {
    use super::fleet_calls::{CallPush, DEFAULT_EXCEPTION_MAX_PER_SEC, MAX_EXCEPTION_MAX_PER_SEC};
    let written = keys.call_push.as_deref().map(CallPush::parse).transpose()?;
    let max_per_sec = keys
        .exception_max_per_sec
        .unwrap_or(DEFAULT_EXCEPTION_MAX_PER_SEC);
    if !(1..=MAX_EXCEPTION_MAX_PER_SEC).contains(&max_per_sec) {
        return Err(format!(
            "[fleet] exception_max_per_sec {max_per_sec} is outside 1 to {MAX_EXCEPTION_MAX_PER_SEC}"
        ));
    }
    let rule = match (written, &keys.spool_key_file) {
        (Some(CallPush::None), _) | (None, None) => return Ok(None),
        (Some(rule), Some(_)) => rule,
        (None, Some(_)) => CallPush::Exceptions,
        (Some(rule), None) => {
            return Err(format!(
                "[fleet] call_push {:?} needs [fleet] spool_key_file: call records wait on disk \
                 only in sealed files. Create a key with `sipnab fleet keygen --out FILE`",
                rule.name()
            ));
        }
    };
    Ok(keys.spool_key_file.clone().map(|key_file| CallPlan {
        rule,
        max_per_sec,
        key_file,
    }))
}

impl MemberPlan {
    /// The member this run is, from its flags and `[fleet]` keys, a flag
    /// overriding its key; `None` when no report URL is set.
    ///
    /// # Errors
    ///
    /// A URL that does not parse or is plain HTTP to another machine, no
    /// token file or spool directory named, a CA file or client certificate
    /// that does not load, or an interval or cap out of range. The message
    /// names the setting. The token file itself is read and checked where the
    /// member starts (`prepare`), through `secret_files`, which read it before
    /// the privilege drop.
    pub fn resolve(
        cli: &crate::cli::Cli,
        config: &crate::config::Config,
    ) -> Result<Option<Self>, String> {
        use super::https_client::{Endpoint, UrlUse};
        let args = &cli.listener_args;
        let keys = &config.fleet;
        // Checked whether or not a URL is set, so a setting that cannot work
        // is refused when it is written, not when a URL is added later. An
        // empty flag value never gets here: the command line refuses it.
        let written = [
            ("report_token_file", &keys.report_token_file),
            ("report_ca_file", &keys.report_ca_file),
            ("report_client_cert_file", &keys.report_client_cert_file),
            ("report_client_key_file", &keys.report_client_key_file),
            ("spool_dir", &keys.spool_dir),
            ("spool_key_file", &keys.spool_key_file),
            ("center_file", &keys.center_file),
        ];
        for (key, path) in written {
            if path.as_ref().is_some_and(|p| p.as_os_str().is_empty()) {
                return Err(format!("[fleet] {key} is empty; give a path"));
            }
        }
        let heartbeat_secs = keys.heartbeat_secs.unwrap_or(DEFAULT_HEARTBEAT_SECS);
        let range =
            super::fleet_center::MIN_HEARTBEAT_SECS..=super::fleet_center::MAX_HEARTBEAT_SECS;
        if !range.contains(&heartbeat_secs) {
            return Err(format!(
                "[fleet] heartbeat_secs {heartbeat_secs} is outside {} to {}",
                range.start(),
                range.end()
            ));
        }
        let spool_max_files = keys.spool_max_files.unwrap_or(DEFAULT_SPOOL_MAX_FILES);
        if spool_max_files == 0 {
            return Err("[fleet] spool_max_files must be 1 or more".to_string());
        }
        let rollup_secs = rollup_secs(keys)?;
        let calls = call_plan(keys)?;
        let allow_http = keys.allow_http.unwrap_or(false);
        let advertise = keys
            .advertise_url
            .as_deref()
            .map(|url| advertise_url(url, allow_http))
            .transpose()?;
        let history = super::fleet_drill::HistoryPlan::resolve(
            keys,
            cli.capture_args.output.as_deref(),
            cli.capture_args.split.is_some(),
        )?;
        let answer_asks = keys.answer_asks.unwrap_or(false);
        let (url, url_from) = match (&args.fleet_report_url, &keys.report_url) {
            (Some(url), _) => (url.clone(), "--fleet-report-url"),
            (None, Some(url)) => (url.clone(), "[fleet] report_url"),
            (None, None) if history.is_some() => {
                return Err(
                    "[fleet] drill_history needs [fleet] report_url: the fleet member prunes the \
                     capture files, and a run that reports to no center would fill the disk"
                        .to_string(),
                );
            }
            (None, None) if advertise.is_some() => {
                return Err(
                    "[fleet] advertise_url needs [fleet] report_url: the URL travels in the \
                     heartbeat"
                        .to_string(),
                );
            }
            (None, None) if answer_asks => {
                return Err(
                    "[fleet] answer_asks needs [fleet] report_url: the member checks in at its \
                     center"
                        .to_string(),
                );
            }
            (None, None) => return Ok(None),
        };
        let endpoint = Endpoint::parse(&url, UrlUse::FLEET_REPORT, allow_http)
            .map_err(|e| format!("{url_from} {e}"))?;
        let token_file = args
            .fleet_report_token_file
            .clone()
            .or(keys.report_token_file.clone())
            .ok_or_else(|| {
                "--fleet-report-url needs --fleet-report-token-file ([fleet] \
                 report_token_file): the member's fleet-report token"
                    .to_string()
            })?;
        let spool = args
            .fleet_spool_dir
            .clone()
            .or(keys.spool_dir.clone())
            .ok_or_else(|| {
                "--fleet-report-url needs --fleet-spool-dir ([fleet] spool_dir): where \
                 heartbeats wait for the center"
                    .to_string()
            })?;
        let ca_file = args
            .fleet_report_ca_file
            .clone()
            .or(keys.report_ca_file.clone());
        let client_cert = (
            args.fleet_report_client_cert_file
                .clone()
                .or(keys.report_client_cert_file.clone()),
            args.fleet_report_client_key_file
                .clone()
                .or(keys.report_client_key_file.clone()),
        );
        if endpoint.tls {
            tls_client(ca_file.as_deref(), &client_cert)?;
        }
        Ok(Some(Self {
            url: endpoint,
            token_file,
            ca_file,
            client_cert,
            spool,
            heartbeat_secs,
            spool_max_files,
            calls,
            rollup_secs,
            advertise_url: advertise,
            history,
            answer_asks,
        }))
    }
}

/// The rollup interval `[fleet] rollup_secs` asks for:
/// [`super::fleet_rollups::DEFAULT_ROLLUP_SECS`] when unset, 0 for none.
///
/// # Errors
///
/// The value is past [`super::fleet_rollups::MAX_ROLLUP_SECS`].
pub fn rollup_secs(keys: &crate::config::FleetConfig) -> Result<u64, String> {
    use super::fleet_rollups::{DEFAULT_ROLLUP_SECS, MAX_ROLLUP_SECS};
    let secs = keys.rollup_secs.unwrap_or(DEFAULT_ROLLUP_SECS);
    if secs > MAX_ROLLUP_SECS {
        return Err(format!(
            "[fleet] rollup_secs {secs} is outside 0 to {MAX_ROLLUP_SECS}; 0 sends no rollup"
        ));
    }
    Ok(secs)
}

/// The TLS client for the center: it trusts `ca_file`, else the host's CA
/// bundle, and presents `client_cert`, a certificate and its key.
fn tls_client(
    ca_file: Option<&Path>,
    client_cert: &(Option<PathBuf>, Option<PathBuf>),
) -> Result<std::sync::Arc<super::https_client::TlsClient>, String> {
    super::https_client::client_config_with_cert(
        ca_file,
        None,
        &crate::tls_files::TrustNames {
            ca: "--fleet-report-ca-file",
            extra: "--fleet-report-ca-file",
            issuer: "the fleet center's issuer",
        },
        crate::tls_files::identity::CertFiles {
            cert: client_cert.0.as_deref(),
            key: client_cert.1.as_deref(),
            names: crate::tls_files::identity::CertNames {
                cert: "--fleet-report-client-cert-file",
                key: "--fleet-report-client-key-file",
            },
        },
    )
}

/// The spool's own record of its stream: the id and the next position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolStream {
    /// The stream id.
    pub stream: String,
    /// The position the next heartbeat takes.
    pub next_seq: u64,
}

impl SpoolStream {
    /// The stream of the spool at `spool`: the one its dot-files record, or
    /// a new one, recorded now. Creates the directory when absent, for the
    /// member's user alone (`0700`), and narrows one that exists with more.
    ///
    /// # Errors
    ///
    /// The directory or the files cannot be created, read or written, or
    /// hold something other than what this function writes.
    pub fn open(spool: &Path) -> std::io::Result<Self> {
        super::spool::create_private_dir(spool)?;
        let stream_path = spool.join(STREAM_FILE);
        let stream = match std::fs::read_to_string(&stream_path) {
            Ok(text) => text.trim().to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let id = new_stream_id()?;
                super::spool::write_private(&stream_path, id.as_bytes())?;
                id
            }
            Err(e) => return Err(e),
        };
        if !super::fleet_center::is_valid_id(&stream) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} does not hold a stream id", stream_path.display()),
            ));
        }
        let next_seq = match std::fs::read_to_string(spool.join(SEQ_FILE)) {
            Ok(text) => text.trim().parse::<u64>().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "{} does not hold a position",
                        spool.join(SEQ_FILE).display()
                    ),
                )
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 1,
            Err(e) => return Err(e),
        };
        Ok(Self { stream, next_seq })
    }

    /// The next position, recorded as taken before it is returned, so a
    /// member that stops at any point never hands one out twice.
    ///
    /// # Errors
    ///
    /// The position file cannot be written.
    pub fn take(&mut self, spool: &Path) -> std::io::Result<u64> {
        let seq = self.next_seq;
        let next = seq.saturating_add(1);
        super::spool::write_private(&spool.join(SEQ_FILE), next.to_string().as_bytes())?;
        self.next_seq = next;
        Ok(seq)
    }

    /// The next `n` positions, recorded as taken before the first is
    /// returned.
    ///
    /// # Errors
    ///
    /// The position file cannot be written.
    pub fn take_n(&mut self, spool: &Path, n: u64) -> std::io::Result<u64> {
        let first = self.next_seq;
        if n == 0 {
            return Ok(first);
        }
        let next = first.saturating_add(n);
        super::spool::write_private(&spool.join(SEQ_FILE), next.to_string().as_bytes())?;
        self.next_seq = next;
        Ok(first)
    }
}

/// A new stream id: 32 random hex digits.
fn new_stream_id() -> std::io::Result<String> {
    let bytes: [u8; 16] = crate::crypto::random()
        .map_err(|_| std::io::Error::other("no random bytes for a stream id"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// One heartbeat as the line the center reads
/// ([`super::fleet_center::parse_batch`]), newline included.
#[must_use]
pub fn heartbeat_line(
    stream: &str,
    seq: u64,
    sent_at: DateTime<Utc>,
    heartbeat_secs: u64,
    inventory: &serde_json::Value,
) -> String {
    heartbeat_line_with(stream, seq, sent_at, heartbeat_secs, inventory, None, None)
}

/// [`heartbeat_line`] for a member that pushes call records: the line
/// carries `calls`, what the member did with its ended calls so far.
#[must_use]
pub fn heartbeat_line_with(
    stream: &str,
    seq: u64,
    sent_at: DateTime<Utc>,
    heartbeat_secs: u64,
    inventory: &serde_json::Value,
    calls: Option<super::fleet_calls::CallCounts>,
    drill: Option<&super::fleet_dialogs::DrillReport>,
) -> String {
    let mut record = serde_json::json!({
        "schema_version": super::fleet_center::RECORD_SCHEMA_VERSION,
        "kind": super::fleet_center::KIND_HEARTBEAT,
        "stream": stream,
        "seq": seq,
        "sent_at": sent_at.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        "heartbeat_secs": heartbeat_secs,
        "inventory": inventory,
    });
    if let Some(calls) = calls {
        record["calls"] = serde_json::json!(calls);
    }
    if let Some(drill) = drill {
        record["drill"] = serde_json::json!(drill);
    }
    let mut line = record.to_string();
    line.push('\n');
    line
}

/// The spool file of the heartbeat at `seq`: zero-padded, so name order is
/// position order, and ending `.json`, as the spool's rule reads.
#[must_use]
pub fn file_name(seq: u64) -> String {
    format!("{seq:020}.json")
}

/// What the spool's cap removed ([`enforce_cap`]), by kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dropped {
    /// Heartbeats.
    pub heartbeats: usize,
    /// Rollups.
    pub rollups: usize,
    /// Sealed deliveries of call records.
    pub call_batches: usize,
}

impl Dropped {
    /// The files removed.
    #[must_use]
    pub fn total(&self) -> usize {
        self.heartbeats + self.rollups + self.call_batches
    }
}

/// What a spool file holds, by the order the cap removes them in: a
/// heartbeat first, as a newer one says everything an older one did, then
/// a rollup, and a sealed delivery of call records last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SpoolKind {
    /// A heartbeat, or a file whose kind does not read.
    Heartbeat,
    /// A rollup.
    Rollup,
    /// A sealed delivery of call records.
    Calls,
}

/// The kind of the spool file `name` in `spool`. A `.json` file is read for
/// its `kind`; one that does not read counts as a heartbeat.
fn spool_kind(spool: &Path, name: &str) -> SpoolKind {
    if super::fleet_calls::is_batch_file(name) {
        return SpoolKind::Calls;
    }
    let is_rollup = std::fs::read(spool.join(name))
        .ok()
        .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
        .is_some_and(|record| record["kind"] == super::fleet_rollups::KIND_ROLLUP);
    if is_rollup {
        SpoolKind::Rollup
    } else {
        SpoolKind::Heartbeat
    }
}

/// Hold the spool to `max` files, and return what went. Heartbeats go
/// first, the oldest first, then rollups, and sealed deliveries of call
/// records only when no heartbeat or rollup is left to remove (OPS-03).
///
/// # Errors
///
/// The spool cannot be listed, or a file cannot be removed.
pub fn enforce_cap(spool: &Path, max: u64) -> std::io::Result<Dropped> {
    let names = waiting(spool)?;
    let keep = usize::try_from(max).unwrap_or(usize::MAX);
    let over = names.len().saturating_sub(keep);
    let mut dropped = Dropped::default();
    if over == 0 {
        return Ok(dropped);
    }
    let mut ranked: Vec<(SpoolKind, &String)> = names
        .iter()
        .map(|name| (spool_kind(spool, name), name))
        .collect();
    // Stable: within a kind, the oldest stays first.
    ranked.sort_by_key(|(kind, _)| *kind);
    for (kind, name) in ranked.into_iter().take(over) {
        std::fs::remove_file(spool.join(name))?;
        match kind {
            SpoolKind::Heartbeat => dropped.heartbeats += 1,
            SpoolKind::Rollup => dropped.rollups += 1,
            SpoolKind::Calls => dropped.call_batches += 1,
        }
    }
    Ok(dropped)
}

/// The files waiting in `spool`, heartbeats and sealed deliveries of call
/// records, in position order.
///
/// # Errors
///
/// The directory cannot be read.
pub fn waiting(spool: &Path) -> std::io::Result<Vec<String>> {
    super::spool::pending_with(spool, |name| {
        name.ends_with(".json") || super::fleet_calls::is_batch_file(name)
    })
}

/// Seal `selected` into `spool` as the next records of `stream`, sent at
/// `now`: one sealed file per delivery ([`super::fleet_calls::batches`]),
/// under `key`, with `source` for each file's random values. Returns how
/// many calls were written and how many were left out.
///
/// # Errors
///
/// The positions or a file cannot be written, or a delivery cannot be
/// sealed. Nothing in clear is written at any point.
pub fn spool_calls(
    spool: &Path,
    stream: &mut SpoolStream,
    selected: &[super::fleet_calls::Selected],
    now: DateTime<Utc>,
    key: &sipnab_common::seal::MasterKey,
    source: sipnab_common::seal::Draw<'_>,
) -> Result<(u64, u64), String> {
    use super::fleet_calls::{MAX_DELIVERY_BYTES, MAX_DELIVERY_RECORDS};
    if selected.is_empty() {
        return Ok((0, 0));
    }
    let first = stream
        .take_n(spool, selected.len() as u64)
        .map_err(|e| e.to_string())?;
    let lines: Vec<String> = selected
        .iter()
        .zip(first..)
        .map(|(call, seq)| {
            super::fleet_calls::call_line(
                &stream.stream,
                seq,
                now,
                call.selected_by,
                &call.call,
                Some(&call.keys),
            )
        })
        .collect();
    // A line the center would refuse for its size would refuse the whole
    // delivery: it is left out and counted, as a line over a delivery is.
    let (lines, too_large): (Vec<String>, Vec<String>) = lines
        .into_iter()
        .partition(|line| line.len() <= super::fleet_calls::MAX_CALL_LINE_BYTES);
    let (batches, left_out) =
        super::fleet_calls::batches(lines, MAX_DELIVERY_RECORDS, MAX_DELIVERY_BYTES);
    let left_out = left_out + too_large.len();
    let mut spooled = 0u64;
    let mut seq = first;
    for batch in batches {
        // Named by a position of its own: the records inside carry theirs.
        let sealed = super::fleet_calls::seal_batch(key, &batch, source)?;
        let name = super::fleet_calls::batch_file_name(seq);
        super::spool::write_private(&spool.join(name), &sealed).map_err(|e| e.to_string())?;
        spooled += batch.len() as u64;
        seq += batch.len() as u64;
    }
    Ok((spooled, left_out as u64))
}

/// What a delivery's answer means for the heartbeat that drew it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The center took it: remove it from the spool.
    Delivered,
    /// The center refused this file for good: move it to `failed/`.
    Refused,
    /// The center refused the member's token: keep it, wait, try again.
    Unauthorized,
    /// The center could not take it now: keep it, wait, try again.
    Retry,
}

/// The step for `status`, by the spool's one classification
/// ([`super::spool::classify`]), with `2xx` delivered.
///
/// A refused token is waited out rather than ending the member as the
/// forwarder ends: the member is part of a capture run that goes on, and a
/// center that is given the token back takes the spool then. A `408` or
/// `429`, a timeout or a rate limit, often of a proxy before the center,
/// is waited out too: the same delivery may be taken later.
#[must_use]
pub fn step(status: u16) -> Step {
    use super::spool::Verdict;
    if matches!(status, 408 | 429) {
        return Step::Retry;
    }
    match super::spool::classify(status, false, (200, 299)) {
        Verdict::Delivered => Step::Delivered,
        Verdict::Halt => Step::Unauthorized,
        Verdict::Refused | Verdict::Replace => Step::Refused,
        Verdict::Retry => Step::Retry,
    }
}

/// What the inventory of this run is built from.
#[derive(Clone)]
pub struct Sources {
    /// The capture meter, for the queue, exporter and HEP roster.
    pub meter: Option<crate::capture::channel::CaptureMeter>,
    /// The interfaces this run captures on.
    pub interfaces: Vec<String>,
    /// When the run started, for the uptime.
    pub started: Instant,
    /// The dialogs this run holds, which the call push reads.
    pub dialogs: std::sync::Arc<parking_lot::RwLock<crate::sip::dialog_store::DialogStore>>,
    /// The RTP streams this run holds, which the call push reads.
    pub streams: std::sync::Arc<parking_lot::RwLock<crate::rtp::stream_store::StreamStore>>,
}

/// The longest the end of a run waits for its member's last delivery
/// ([`finish`]).
pub const FINAL_FLUSH: Duration = Duration::from_secs(5);

/// The member this process runs, until [`finish`] stops it.
static MEMBER: parking_lot::Mutex<Option<Running>> = parking_lot::Mutex::new(None);

/// A member's thread, and the way to stop it.
struct Running {
    /// Its spool, which the line about an unfinished delivery names.
    spool: PathBuf,
    /// Tells the thread to flush and end.
    stop: std::sync::mpsc::Sender<()>,
    /// Closes when the thread has ended.
    ended: std::sync::mpsc::Receiver<()>,
}

/// Start the member on a thread of its own.
///
/// # Errors
///
/// The thread cannot be started.
pub fn spawn(plan: MemberPlan, sources: Sources) -> std::io::Result<()> {
    let (stop, stopped) = std::sync::mpsc::channel();
    let (ending, ended) = std::sync::mpsc::channel::<()>();
    let spool = plan.spool.clone();
    std::thread::Builder::new()
        .name("fleet-member".to_string())
        .spawn(move || {
            let _ending = ending;
            run(&plan, &sources, &stopped);
        })?;
    *MEMBER.lock() = Some(Running { spool, stop, ended });
    Ok(())
}

/// End the member as the run ends, waiting at most `bound`.
///
/// The member writes the ended calls it has not pushed, its open rollup and
/// one more heartbeat to the spool, and tries once to deliver them. What the
/// center did not acknowledge by then stays in the spool, and the next start
/// sends it. Does nothing in a run that is no member.
pub fn finish(bound: Duration) {
    let Some(member) = MEMBER.lock().take() else {
        return;
    };
    // A closed channel is a member that never started reporting.
    let _ = member.stop.send(());
    if member.ended.recv_timeout(bound) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
        tracing::warn!(
            "fleet member: the last delivery did not end within {} s; what the center did not \
             acknowledge stays in the spool '{}'",
            bound.as_secs(),
            member.spool.display()
        );
    }
}

/// How a delivery pass ended.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pass {
    /// Nothing is left to send.
    Drained,
    /// Something is left; wait before the next pass. The text says why; the
    /// duration is the wait the center asked for with `Retry-After`, when
    /// it could not take the delivery now and said how long to wait.
    Wait(String, Option<Duration>),
}

/// The longest wait a center's `Retry-After` sets: a center that asks for
/// more is tried again after this, so one bad answer cannot silence a
/// member for hours.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);

/// Write `rollup` as the next record of `stream` into `spool`, sent at
/// `now`, then hold the spool to `max` files. Returns how many old ones the
/// cap removed. A rollup holds counts and no call's numbers, so it waits in
/// clear, as a heartbeat does.
///
/// # Errors
///
/// The position, the file or the cap cannot be written.
pub fn spool_rollup(
    spool: &Path,
    stream: &mut SpoolStream,
    rollup: &super::fleet_rollups::Rollup,
    now: DateTime<Utc>,
    max: u64,
) -> Result<Dropped, String> {
    let seq = stream.take(spool).map_err(|e| e.to_string())?;
    let line = super::fleet_rollups::rollup_line(&stream.stream, seq, now, rollup);
    super::spool::write_private(&spool.join(file_name(seq)), line.as_bytes())
        .map_err(|e| e.to_string())?;
    enforce_cap(spool, max).map_err(|e| e.to_string())
}

/// What the center answered a delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reply {
    /// The HTTP status.
    status: u16,
    /// The start of the answer's body.
    text: String,
    /// The wait the answer's `Retry-After` asks for, when it holds a value
    /// [`super::https_client::retry_after`] reads.
    retry_after: Option<Duration>,
}

/// How often a member that pushes call records looks at its dialogs.
const CALL_LOOK: Duration = Duration::from_secs(5);

/// How long an ended call must be quiet before it is pushed, so the answer
/// it is pushed with is the one the call settles on.
const CALL_SETTLE: chrono::TimeDelta = chrono::TimeDelta::seconds(5);

/// How long before its token expires a member starts warning, once a day.
const TOKEN_WARN_BEFORE: chrono::TimeDelta = chrono::TimeDelta::days(7);

/// A member's push of call records while it runs.
struct CallState {
    /// The rule, the cap and the calls pushed.
    pusher: super::fleet_calls::CallPusher,
    /// The spool key, which seals the deliveries here and opens them on the
    /// delivery thread.
    keys: std::sync::Arc<sipnab_common::seal::Keys>,
    /// When the member next looks at its dialogs.
    next_look: Instant,
}

/// The member's loop: a heartbeat every interval, and a look at the ended
/// calls and the rollup every [`CALL_LOOK`] when the member pushes them.
/// Each file it writes wakes the delivery thread ([`Courier`]), which sends
/// the spool on its own, so a slow center never delays a heartbeat. Returns
/// when the member cannot start, or after a last flush ([`final_flush`])
/// once `stop` says so.
fn run(plan: &MemberPlan, sources: &Sources, stop: &std::sync::mpsc::Receiver<()>) {
    let Some(ready) = start(plan) else {
        return;
    };
    let Ready {
        mut stream,
        tls,
        token,
        spool_key,
    } = ready;
    let keys =
        spool_key.map(|key| std::sync::Arc::new(sipnab_common::seal::Keys::new(key, Vec::new())));
    if plan.answer_asks {
        let asks = super::fleet_asks::Asker {
            url: plan.url.clone(),
            tls: tls.clone(),
            token: token.copy(),
            history: plan.history.clone(),
            sources: sources.clone(),
            backoff: Duration::from_secs(plan.heartbeat_secs),
        };
        if let Err(e) = asks.spawn() {
            tracing::warn!("fleet member: the check-in for asks did not start: {e}");
        }
    }
    let mut calls = plan
        .calls
        .as_ref()
        .zip(keys.clone())
        .map(|(call, keys)| CallState {
            pusher: super::fleet_calls::CallPusher::new(call.rule, call.max_per_sec),
            keys,
            next_look: Instant::now(),
        });
    let courier = match Courier::spawn(plan.clone(), tls, token, keys) {
        Ok(courier) => courier,
        Err(e) => {
            tracing::error!("fleet member: not reporting: the delivery thread did not start: {e}");
            return;
        }
    };
    let interval = Duration::from_secs(plan.heartbeat_secs);
    let mut next_beat = Instant::now();
    let mut next_prune = Instant::now();
    let mut rollups = (plan.rollup_secs > 0).then(|| RollupState {
        roller: super::fleet_rollups::Roller::new(plan.rollup_secs, Utc::now(), drops(sources)),
        next_look: Instant::now(),
    });
    loop {
        let now = Instant::now();
        if let Some(state) = rollups.as_mut()
            && now >= state.next_look
        {
            state.next_look = now + CALL_LOOK;
            let wrote = roll(plan, sources, &mut stream, &mut state.roller, false);
            courier.spooled(wrote.map(u64::from), "a rollup was");
        }
        if let Some(state) = calls.as_mut()
            && now >= state.next_look
        {
            state.next_look = now + CALL_LOOK;
            let spooled = push_calls(plan, sources, &mut stream, state, CALL_SETTLE);
            courier.spooled(spooled, "call records were");
        }
        if let Some(history) = &plan.history
            && now >= next_prune
        {
            next_prune = now + PRUNE_EVERY;
            super::fleet_drill::prune_and_log(history, Utc::now());
        }
        if now >= next_beat {
            next_beat = now + interval;
            let counts = calls.as_ref().map(|state| state.pusher.counts());
            let wrote = write_heartbeat(plan, sources, &mut stream, counts).map(|()| 1);
            courier.spooled(wrote, "a heartbeat was");
        }
        let look = calls.as_ref().map_or(next_beat, |state| state.next_look);
        let roll_look = rollups.as_ref().map_or(next_beat, |state| state.next_look);
        let prune_look = plan.history.as_ref().map_or(next_beat, |_| next_prune);
        let until = next_beat.min(look).min(roll_look).min(prune_look);
        let wait = until.saturating_duration_since(Instant::now());
        if stop.recv_timeout(wait) != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            break;
        }
    }
    final_flush(plan, sources, &mut stream, calls, rollups, courier);
}

/// The member's last writes as the run ends: the ended calls, without the
/// wait for them to settle, the open rollup interval as it stands, and a
/// heartbeat with the final counts. Then one last delivery pass.
fn final_flush(
    plan: &MemberPlan,
    sources: &Sources,
    stream: &mut SpoolStream,
    mut calls: Option<CallState>,
    rollups: Option<RollupState>,
    courier: Courier,
) {
    if let Some(state) = calls.as_mut() {
        let spooled = push_calls(plan, sources, stream, state, chrono::TimeDelta::zero());
        courier.spooled(spooled, "call records were");
    }
    if let Some(mut state) = rollups {
        let wrote = roll(plan, sources, stream, &mut state.roller, true);
        courier.spooled(wrote.map(u64::from), "a rollup was");
    }
    let counts = calls.as_ref().map(|state| state.pusher.counts());
    let wrote = write_heartbeat(plan, sources, stream, counts).map(|()| 1);
    courier.spooled(wrote, "a heartbeat was");
    courier.finish();
}

/// A member's rollups while it runs.
struct RollupState {
    /// The open interval.
    roller: super::fleet_rollups::Roller,
    /// When the dialogs are next looked at.
    next_look: Instant,
}

/// The capture's drop counter of this run
/// ([`super::fleet_rollups::drops_total`]).
fn drops(sources: &Sources) -> u64 {
    super::fleet_rollups::drops_total(sources.meter.as_ref(), &sources.interfaces)
}

/// One look for the rollup: the ended calls are counted, and when the
/// interval has ended its rollup is written to the spool. The `last` look of
/// a run counts the calls that ended just now too, and closes the interval
/// before its end. Returns whether a rollup was written.
fn roll(
    plan: &MemberPlan,
    sources: &Sources,
    stream: &mut SpoolStream,
    roller: &mut super::fleet_rollups::Roller,
    last: bool,
) -> Result<bool, String> {
    let now = Utc::now();
    let settle = if last {
        chrono::TimeDelta::zero()
    } else {
        CALL_SETTLE
    };
    {
        // Dialogs, then streams: the order the REST API takes them in.
        let dialogs = sources.dialogs.read();
        let streams = sources.streams.read();
        roller.look(&dialogs, &streams, now, settle);
    }
    roller.note_drops(drops(sources));
    if !last && !roller.is_due(now) {
        return Ok(false);
    }
    let Some(rollup) = roller.close(now) else {
        return Ok(false);
    };
    let dropped = spool_rollup(&plan.spool, stream, &rollup, now, plan.spool_max_files)?;
    warn_capped(plan, dropped);
    Ok(true)
}

/// One look at the run's dialogs: the calls that ended and stood unchanged
/// for `settle`, and that the rule selects, are sealed into the spool.
/// Returns how many were written.
fn push_calls(
    plan: &MemberPlan,
    sources: &Sources,
    stream: &mut SpoolStream,
    state: &mut CallState,
    settle: chrono::TimeDelta,
) -> Result<u64, String> {
    let selected = {
        // Dialogs, then streams: the order the REST API takes them in.
        let dialogs = sources.dialogs.read();
        let streams = sources.streams.read();
        state.pusher.look(
            &dialogs,
            &streams,
            Utc::now(),
            sources.started.elapsed(),
            settle,
        )
    };
    if selected.is_empty() {
        return Ok(0);
    }
    let (spooled, left_out) = spool_calls(
        &plan.spool,
        stream,
        &selected,
        Utc::now(),
        state.keys.current(),
        &sipnab_common::seal::system_draw,
    )?;
    state.pusher.spooled(spooled, left_out);
    let dropped = enforce_cap(&plan.spool, plan.spool_max_files).map_err(|e| e.to_string())?;
    warn_capped(plan, dropped);
    Ok(spooled)
}

/// Log that the spool's cap removed files, by kind, when it removed any.
/// A sealed delivery removed loses its call records: that is an ERROR.
fn warn_capped(plan: &MemberPlan, dropped: Dropped) {
    if dropped.call_batches > 0 {
        tracing::error!(
            "fleet member: the spool holds [fleet] spool_max_files {} and holds no heartbeat \
             or rollup left to remove; {} sealed delivery(ies) of call records were dropped \
             unsent",
            plan.spool_max_files,
            dropped.call_batches
        );
    }
    if dropped.heartbeats + dropped.rollups > 0 {
        tracing::warn!(
            "fleet member: the spool holds [fleet] spool_max_files {}; the oldest {} \
             heartbeat(s) and {} rollup(s) were dropped",
            plan.spool_max_files,
            dropped.heartbeats,
            dropped.rollups
        );
    }
}

/// What a member needs to run, read once at its start.
struct Ready {
    /// The spool's stream.
    stream: SpoolStream,
    /// The TLS configuration for the center, when its URL is `https://`.
    tls: Option<std::sync::Arc<super::https_client::TlsClient>>,
    /// The member's token, and its file.
    token: MemberToken,
    /// The spool key, when the member pushes call records.
    spool_key: Option<sipnab_common::seal::MasterKey>,
}

/// [`prepare`], logging where the member reports, or why it does not.
fn start(plan: &MemberPlan) -> Option<Ready> {
    match prepare(plan) {
        Ok(ready) => {
            let rollups = match plan.rollup_secs {
                0 => "off".to_string(),
                secs => format!("every {secs} s"),
            };
            tracing::info!(
                "fleet member reporting to {} every {} s, spool '{}', call records: {}, rollups: {rollups}, {}",
                plan.url,
                plan.heartbeat_secs,
                plan.spool.display(),
                plan.calls.as_ref().map_or("none", |call| call.rule.name()),
                ready.token.lifetime()
            );
            Some(ready)
        }
        Err(e) => {
            tracing::error!("fleet member: not reporting: {e}");
            None
        }
    }
}

/// The member's delivery thread, and the way to tell it the spool grew.
///
/// The thread sends the spool whenever it is told a file was written, and
/// again on its own schedule while the center cannot take it. It reads the
/// token file again when it changes, and publishes what it last did for
/// the inventory ([`crate::output::inventory::record_fleet_report`]).
struct Courier {
    /// Wakes the thread.
    wake: std::sync::mpsc::Sender<Wake>,
    /// The thread.
    thread: std::thread::JoinHandle<()>,
}

/// What the delivery thread is woken for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    /// A file was written to the spool.
    Spooled,
    /// The run ends: one last pass, whatever the wait for the center.
    Stop,
}

impl Courier {
    /// Start the delivery thread.
    ///
    /// # Errors
    ///
    /// The thread cannot be started.
    fn spawn(
        plan: MemberPlan,
        tls: Option<std::sync::Arc<super::https_client::TlsClient>>,
        token: MemberToken,
        keys: Option<std::sync::Arc<sipnab_common::seal::Keys>>,
    ) -> std::io::Result<Self> {
        let (wake, woken) = std::sync::mpsc::channel();
        let delivery = Delivery::new(plan.heartbeat_secs, system_draw);
        // Published before the first heartbeat is written, so even the first
        // one says where this member reports and when its token expires.
        publish(&plan, &delivery, &Seen::default(), &token);
        let thread = std::thread::Builder::new()
            .name("fleet-delivery".to_string())
            .spawn(move || {
                deliver_loop(
                    &plan,
                    tls.as_ref(),
                    token,
                    keys.as_deref(),
                    delivery,
                    &woken,
                );
            })?;
        Ok(Self { wake, thread })
    }

    /// One last delivery pass, and the end of the thread.
    fn finish(self) {
        // A closed channel is a delivery thread that ended.
        let _ = self.wake.send(Wake::Stop);
        if self.thread.join().is_err() {
            tracing::error!("fleet member: the delivery thread panicked");
        }
    }

    /// After a look wrote `spooled` files to the spool: the delivery thread
    /// is woken when it wrote any. A write that failed is logged as `what`
    /// not written.
    fn spooled(&self, spooled: Result<u64, String>, what: &str) {
        match spooled {
            Ok(0) => {}
            Ok(_) => {
                // A closed channel is a delivery thread that ended; nothing
                // is left to wake.
                let _ = self.wake.send(Wake::Spooled);
            }
            Err(e) => tracing::warn!("fleet member: {what} not written to the spool: {e}"),
        }
    }
}

/// What the center's answers told the delivery thread so far.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Seen {
    /// The status of the center's last answer.
    last_status: Option<u16>,
    /// When the center last took a delivery.
    last_delivered_at: Option<DateTime<Utc>>,
}

/// The delivery thread: a pass over the spool, then a wait until the next
/// one is due. A wake brings the next pass forward unless the center is
/// being waited for. Returns after the pass that follows [`Wake::Stop`].
fn deliver_loop(
    plan: &MemberPlan,
    tls: Option<&std::sync::Arc<super::https_client::TlsClient>>,
    mut token: MemberToken,
    keys: Option<&sipnab_common::seal::Keys>,
    mut delivery: Delivery,
    woken: &std::sync::mpsc::Receiver<Wake>,
) {
    use std::sync::mpsc::RecvTimeoutError;
    let mut stopping = false;
    let mut link = Link::default();
    let mut seen = Seen::default();
    loop {
        // Every wake that came in so far is answered by this one pass.
        while let Ok(wake) = woken.try_recv() {
            stopping |= wake == Wake::Stop;
        }
        let now = Utc::now();
        token.reread();
        token.warn_if_expiring(now);
        let pass = {
            let token = &token;
            let seen = &mut seen;
            let link = &mut link;
            deliver_spool(
                &plan.spool,
                keys,
                |body| {
                    let reply = link.post(&plan.url, tls, token.current(), body);
                    if let Ok(reply) = &reply {
                        seen.last_status = Some(reply.status);
                        if step(reply.status) == Step::Delivered {
                            seen.last_delivered_at = Some(Utc::now());
                        }
                    }
                    reply
                },
                &|status, text| token.refusal(status, text, Utc::now()),
            )
        };
        let ended = Instant::now();
        let idle = ended + Duration::from_secs(plan.heartbeat_secs);
        delivery.after(pass, ended, idle);
        publish(plan, &delivery, &seen, &token);
        if stopping {
            return;
        }
        loop {
            let left = delivery.next_try.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match woken.recv_timeout(left) {
                Ok(Wake::Stop) => {
                    stopping = true;
                    break;
                }
                Ok(Wake::Spooled) if delivery.waiting.is_none() => break,
                Ok(Wake::Spooled) => {}
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// A uniformly random number for the retry spacing's spread.
fn system_draw() -> u32 {
    // No randomness leaves the spacing as it is: the middle of the spread.
    crate::crypto::random().map_or(super::spool::JITTER_MIDDLE, u32::from_le_bytes)
}

/// Publish the member's delivery state for the inventory, the heartbeat and
/// the scrape.
fn publish(plan: &MemberPlan, delivery: &Delivery, seen: &Seen, token: &MemberToken) {
    let census = Census::of(&plan.spool);
    let at = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    crate::output::inventory::record_fleet_report(crate::output::inventory::FleetReportInfo {
        center: plan.url.to_string(),
        state: if delivery.waiting.is_some() {
            "waiting"
        } else {
            "delivering"
        }
        .to_string(),
        waiting_reason: delivery.waiting.clone(),
        waiting_files: census.files,
        waiting_call_batches: census.call_batches,
        oldest_waiting_at: census.oldest.map(at),
        failed_files: census.failed,
        last_delivered_at: seen.last_delivered_at.map(at),
        last_status: seen.last_status,
        token_expires_at: token.expires.map(at),
    });
}

/// What the spool holds: the files waiting, how many of them are call
/// records, when the oldest was written, and the files the center refused.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Census {
    /// Files waiting, of every kind.
    files: u64,
    /// Sealed files of call records among them.
    call_batches: u64,
    /// When the oldest waiting file was written.
    oldest: Option<DateTime<Utc>>,
    /// Files in `failed/`.
    failed: u64,
}

impl Census {
    /// The census of `spool`; a spool that cannot be read counts nothing.
    fn of(spool: &Path) -> Self {
        let names = waiting(spool).unwrap_or_default();
        let oldest = names
            .first()
            .and_then(|name| std::fs::metadata(spool.join(name)).ok())
            .and_then(|meta| meta.modified().ok())
            .map(DateTime::<Utc>::from);
        let failed = super::spool::pending_with(&spool.join(FAILED_DIR), |_| true)
            .map_or(0, |names| names.len() as u64);
        Self {
            files: names.len() as u64,
            call_batches: names
                .iter()
                .filter(|name| super::fleet_calls::is_batch_file(name))
                .count() as u64,
            oldest,
            failed,
        }
    }
}

/// When the next delivery pass runs, and why the last one left heartbeats
/// waiting.
struct Delivery {
    /// When the next pass runs.
    next_try: Instant,
    /// Failed passes in a row, for the retry spacing.
    attempts: u32,
    /// Why heartbeats wait, while they do.
    waiting: Option<String>,
    /// [`reason_key`] of `waiting`: a reason is logged once, however its
    /// numbers change.
    waiting_key: Option<String>,
    /// The longest wait between passes: one heartbeat interval.
    cap_secs: u64,
    /// The random numbers that spread the retries ([`super::spool::jittered`]).
    draw: fn() -> u32,
}

impl Delivery {
    /// A schedule that tries at once, spreading its retries by `draw`.
    fn new(cap_secs: u64, draw: fn() -> u32) -> Self {
        Self {
            next_try: Instant::now(),
            attempts: 0,
            waiting: None,
            waiting_key: None,
            cap_secs,
            draw,
        }
    }

    /// Set the next try after `pass`, ended at `now`, and log what changed:
    /// a new reason heartbeats wait, or their delivery coming back. A drained
    /// spool waits until `idle` unless a file is written first. A failed
    /// pass waits the spool's doubling spacing, spread by up to a fifth
    /// either way and never past one interval; a wait the center asked for
    /// is the least the next try waits, up to [`MAX_RETRY_AFTER`]. Returns
    /// the line it logged, if any.
    fn after(&mut self, pass: Pass, now: Instant, idle: Instant) -> Option<String> {
        match pass {
            Pass::Drained => {
                self.attempts = 0;
                self.next_try = idle;
                self.waiting_key = None;
                let why = self.waiting.take()?;
                let line = format!("the center takes heartbeats again (was: {why})");
                tracing::info!("fleet member: {line}");
                Some(line)
            }
            Pass::Wait(why, asked) => {
                self.attempts = self.attempts.saturating_add(1);
                let cap = Duration::from_secs(self.cap_secs);
                let backoff = super::spool::backoff_delay(self.attempts, 1, self.cap_secs);
                let backoff = super::spool::jittered(backoff, (self.draw)()).min(cap);
                let wait = asked.map_or(backoff, |asked| backoff.max(asked.min(MAX_RETRY_AFTER)));
                self.next_try = now + wait;
                let key = reason_key(&why);
                let repeated = self.waiting_key.as_deref() == Some(key.as_str());
                self.waiting = Some(why.clone());
                self.waiting_key = Some(key);
                if repeated {
                    return None;
                }
                tracing::warn!("fleet member: heartbeats wait in the spool: {why}");
                Some(format!("heartbeats wait in the spool: {why}"))
            }
        }
    }
}

/// `why` with each run of digits as `#`: the reason a spool waits, without
/// the numbers that change from one try to the next (a certificate valid
/// "in 7193 seconds", a count of bytes), so one reason is logged once.
fn reason_key(why: &str) -> String {
    let mut key = String::with_capacity(why.len());
    let mut in_digits = false;
    for c in why.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                key.push('#');
            }
            in_digits = true;
        } else {
            key.push(c);
            in_digits = false;
        }
    }
    key
}

/// The spool's stream, the TLS configuration and the token.
fn prepare(plan: &MemberPlan) -> Result<Ready, String> {
    let stream = SpoolStream::open(&plan.spool)
        .map_err(|e| format!("--fleet-spool-dir '{}': {e}", plan.spool.display()))?;
    super::spool::create_private_dir(&plan.spool.join(FAILED_DIR))
        .map_err(|e| format!("--fleet-spool-dir '{}': {e}", plan.spool.display()))?;
    let tls = if plan.url.tls {
        Some(tls_client(plan.ca_file.as_deref(), &plan.client_cert)?)
    } else {
        None
    };
    let token = MemberToken::new(plan.token_file.clone(), read_token(&plan.token_file)?);
    let spool_key = plan
        .calls
        .as_ref()
        .map(|call| read_spool_key(&call.key_file))
        .transpose()?;
    Ok(Ready {
        stream,
        tls,
        token,
        spool_key,
    })
}

/// The spool key from `path`, a file other users cannot read.
///
/// Through `secret_files`, as the token is: a run that drops privileges
/// read the file before the drop.
fn read_spool_key(path: &Path) -> Result<sipnab_common::seal::MasterKey, String> {
    let shown = path.display();
    let label = "[fleet] spool_key_file";
    let hint = "create a key with `sipnab fleet keygen --out FILE`";
    #[cfg(unix)]
    {
        let mode = crate::secret_files::mode(path)
            .map_err(|e| format!("{label} '{shown}': {e}; {hint}"))?;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{label} '{shown}' can be read or written by other users (mode {:04o}); chmod \
                 600 it",
                mode & 0o7777
            ));
        }
    }
    let text = zeroize::Zeroizing::new(
        crate::secret_files::read_to_string(path)
            .map_err(|e| format!("{label} '{shown}': {e}; {hint}"))?,
    );
    sipnab_common::seal::MasterKey::parse(&text)
        .map_err(|why| format!("{label} '{shown}' {why}; {hint}"))
}

/// The member's token from `path`: one token on one line, in a file other
/// users cannot read.
///
/// Through `secret_files`: a run that drops privileges read the token before
/// the drop, and a root-only token is not readable after it. The mode is the
/// one the file had when it was read, by the rule every private file sipnab
/// reads follows.
fn read_token(path: &Path) -> Result<String, String> {
    checked_token(
        path,
        crate::secret_files::mode(path),
        crate::secret_files::read_to_string(path),
    )
}

/// [`read_token`] from the disk as it is now, for a token file that changed
/// since the member started: what `secret_files` read in advance is the
/// old token.
fn read_token_again(path: &Path) -> Result<String, String> {
    let mode = std::fs::metadata(path).map(|meta| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            meta.permissions().mode() & 0o7777
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            0
        }
    });
    checked_token(path, mode, std::fs::read_to_string(path))
}

/// The token `text` holds, read from `path` whose permission bits are
/// `mode`, or why it is refused.
fn checked_token(
    path: &Path,
    mode: std::io::Result<u32>,
    text: std::io::Result<String>,
) -> Result<String, String> {
    let shown = path.display();
    #[cfg(unix)]
    {
        let mode = mode.map_err(|e| format!("--fleet-report-token-file '{shown}': {e}"))?;
        if mode & 0o077 != 0 {
            return Err(format!(
                "--fleet-report-token-file '{shown}' can be read or written by other users \
                 (mode {:04o}); chmod 600 it",
                mode & 0o7777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    let token = text.map_err(|e| format!("--fleet-report-token-file '{shown}': {e}"))?;
    let token = token.trim().to_string();
    if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "--fleet-report-token-file '{shown}' does not hold one token on one line"
        ));
    }
    Ok(token)
}

/// The member's token, and the file it is read from again when the file
/// changes, so a token is replaced without a restart.
#[derive(Debug)]
struct MemberToken {
    /// `--fleet-report-token-file`.
    path: PathBuf,
    /// The token in use.
    token: String,
    /// The file as it was when `token` was read.
    stamp: Option<FileStamp>,
    /// When `token` expires, by its own `exp`; `None` when it does not say.
    expires: Option<DateTime<Utc>>,
    /// Why the changed file was last not read again: logged once.
    reread_failed: Option<String>,
    /// The day (UTC) the expiry warning was last logged.
    warned_on: Option<chrono::NaiveDate>,
}

/// The member's token for a thread of its own: read again when its file
/// changes, with no log line of its own, since the delivery thread's
/// `MemberToken` logs the change and a file that cannot be read.
#[derive(Debug)]
pub struct TokenCopy {
    /// `--fleet-report-token-file`.
    path: PathBuf,
    /// The token in use.
    token: String,
    /// The file as it was when `token` was read.
    stamp: Option<FileStamp>,
}

impl TokenCopy {
    /// The token in use, read again first when the file changed. A file
    /// that cannot be read keeps the token in use.
    pub fn current(&mut self) -> &str {
        if let Some(stamp) = FileStamp::of(&self.path)
            && self.stamp != Some(stamp)
            && let Ok(token) = read_token_again(&self.path)
        {
            self.token = token;
            self.stamp = Some(stamp);
        }
        &self.token
    }
}

impl MemberToken {
    /// A copy of the token for another thread, which reads the file again
    /// on its own.
    fn copy(&self) -> TokenCopy {
        TokenCopy {
            path: self.path.clone(),
            token: self.token.clone(),
            stamp: self.stamp,
        }
    }

    /// `token`, read from `path` just now.
    fn new(path: PathBuf, token: String) -> Self {
        let stamp = FileStamp::of(&path);
        let expires = token_expiry(&token);
        Self {
            path,
            token,
            stamp,
            expires,
            reread_failed: None,
            warned_on: None,
        }
    }

    /// The token in use.
    fn current(&self) -> &str {
        &self.token
    }

    /// The token's lifetime, for the start line.
    fn lifetime(&self) -> String {
        match self.expires {
            Some(at) => format!(
                "token expires at {}",
                at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            ),
            None => "token without an expiry".to_string(),
        }
    }

    /// Read the token file again when it changed since the token was read,
    /// and use its token from then on. A file that cannot be read keeps the
    /// token in use, and the reason is logged once. Returns the line it
    /// logged, if any.
    fn reread(&mut self) -> Option<String> {
        let stamp = FileStamp::of(&self.path)?;
        if self.stamp == Some(stamp) {
            return None;
        }
        let shown = self.path.display().to_string();
        match read_token_again(&self.path) {
            Ok(token) => {
                self.stamp = Some(stamp);
                self.reread_failed = None;
                if token == self.token {
                    return None;
                }
                self.expires = token_expiry(&token);
                self.token = token;
                self.warned_on = None;
                let lifetime = self.lifetime();
                tracing::info!(
                    "fleet member: the token file '{shown}' changed; its token is used from now \
                     on ({lifetime})"
                );
                Some(format!(
                    "the token file '{shown}' changed; its token is used from now on ({lifetime})"
                ))
            }
            Err(why) => {
                if self.reread_failed.as_deref() == Some(why.as_str()) {
                    return None;
                }
                let user = crate::privilege::dropped_to().map_or_else(String::new, |user| {
                    format!(
                        "; this run reads it as user '{user}' now, so give that user the file \
                         (mode 0600)"
                    )
                });
                tracing::warn!(
                    "fleet member: the token file '{shown}' changed but was not read again: \
                     {why}{user}; the member keeps the token it has"
                );
                let line = format!(
                    "the token file '{shown}' changed but was not read again: {why}{user}; the \
                     member keeps the token it has"
                );
                self.reread_failed = Some(why);
                Some(line)
            }
        }
    }

    /// Warn, once a day, when the token expires within
    /// [`TOKEN_WARN_BEFORE`] of `now` or has expired. Returns the line it
    /// logged, if any.
    fn warn_if_expiring(&mut self, now: DateTime<Utc>) -> Option<String> {
        let expires = self.expires?;
        let today = now.date_naive();
        if expires - now > TOKEN_WARN_BEFORE || self.warned_on == Some(today) {
            return None;
        }
        self.warned_on = Some(today);
        let at = expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let when = if expires <= now {
            format!("expired at {at}")
        } else {
            let left = expires - now;
            format!(
                "expires at {at}, in {} d {} h",
                left.num_days(),
                left.num_hours() % 24
            )
        };
        let shown = self.path.display();
        tracing::warn!(
            "fleet member: the token in '{shown}' {when}; mint a new fleet-report token with the \
             center's key and write it to that file: the member reads it again when it changes"
        );
        Some(format!(
            "the token in '{shown}' {when}; mint a new fleet-report token with the center's key \
             and write it to that file: the member reads it again when it changes"
        ))
    }

    /// Why the center refused this token with `status` and `text`, at
    /// `now`, and what to do.
    fn refusal(&self, status: u16, text: &str, now: DateTime<Utc>) -> String {
        token_refusal(&self.path, self.expires, status, text, now)
    }
}

/// The `exp` of a token, as a time.
fn token_expiry(token: &str) -> Option<DateTime<Utc>> {
    crate::auth::unverified_expiry(token).and_then(|exp| DateTime::from_timestamp(exp, 0))
}

/// Why a center refused the token from `path`, which expires at `expires`,
/// with `status` and the answer's `text`, at `now`: expired when it has, and
/// what to do either way.
fn token_refusal(
    path: &Path,
    expires: Option<DateTime<Utc>>,
    status: u16,
    text: &str,
    now: DateTime<Utc>,
) -> String {
    let said = detail(text);
    let cause = match expires {
        Some(at) if at <= now => format!(
            "; the token expired at {}",
            at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
        _ => "; it may be revoked, signed by another key or of another scope".to_string(),
    };
    format!(
        "the center refused this member's token (HTTP {status}){said}{cause}. Mint a \
         fleet-report token with the center's key and write it to '{}': the member reads the \
         file again when it changes, with no restart",
        path.display()
    )
}

/// Write one heartbeat into the spool and apply the cap.
fn write_heartbeat(
    plan: &MemberPlan,
    sources: &Sources,
    stream: &mut SpoolStream,
    calls: Option<super::fleet_calls::CallCounts>,
) -> Result<(), String> {
    let inventory = crate::output::inventory::current(
        sources.meter.as_ref(),
        &sources.interfaces,
        sources.started.elapsed().as_secs(),
    );
    let inventory = serde_json::to_value(&inventory).map_err(|e| e.to_string())?;
    let started =
        Utc::now() - chrono::Duration::from_std(sources.started.elapsed()).unwrap_or_default();
    let drill = super::fleet_dialogs::DrillReport {
        advertise_url: plan.advertise_url.clone(),
        holds: Some(super::fleet_drill::holds(
            &sources.dialogs,
            started,
            plan.history.as_ref(),
        )),
    };
    let dropped = spool_heartbeat(
        &plan.spool,
        stream,
        &inventory,
        Utc::now(),
        plan.heartbeat_secs,
        plan.spool_max_files,
        Extras {
            calls,
            drill: Some(&drill),
        },
    )?;
    warn_capped(plan, dropped);
    Ok(())
}

/// What a heartbeat carries beyond the inventory.
#[derive(Debug, Default, Clone, Copy)]
struct Extras<'a> {
    /// The call counts, when the member pushes calls.
    calls: Option<super::fleet_calls::CallCounts>,
    /// What the member says about drill-downs.
    drill: Option<&'a super::fleet_dialogs::DrillReport>,
}

/// Write `inventory` as the next heartbeat of `stream` into `spool`, sent at
/// `now`, then hold the spool to `max` files. Returns how many old ones the
/// cap removed.
///
/// # Errors
///
/// The position, the file or the cap cannot be written.
fn spool_heartbeat(
    spool: &Path,
    stream: &mut SpoolStream,
    inventory: &serde_json::Value,
    now: DateTime<Utc>,
    heartbeat_secs: u64,
    max: u64,
    extras: Extras<'_>,
) -> Result<Dropped, String> {
    let seq = stream.take(spool).map_err(|e| e.to_string())?;
    let line = heartbeat_line_with(
        &stream.stream,
        seq,
        now,
        heartbeat_secs,
        inventory,
        extras.calls,
        extras.drill,
    );
    super::spool::write_private(&spool.join(file_name(seq)), line.as_bytes())
        .map_err(|e| e.to_string())?;
    enforce_cap(spool, max).map_err(|e| e.to_string())
}

/// Spool files gathered into one delivery, in position order.
#[derive(Debug, Default)]
struct Batch {
    /// Each file's name and the records it holds, as sent.
    files: Vec<(String, Vec<u8>)>,
    /// Records in all of them.
    records: usize,
    /// Bytes in all of them.
    bytes: usize,
}

impl Batch {
    /// Whether a file of `records` records and `bytes` bytes still fits
    /// in one ingest body ([`super::fleet_center::MAX_BATCH_RECORDS`],
    /// [`super::fleet_center::MAX_INGEST_BYTES`]).
    fn fits(&self, records: usize, bytes: usize) -> bool {
        self.records + records <= super::fleet_center::MAX_BATCH_RECORDS
            && self.bytes + bytes <= super::fleet_center::MAX_INGEST_BYTES
    }

    /// Add the file `name`, whose records are `body`.
    fn push(&mut self, name: String, mut body: Vec<u8>) {
        if !body.ends_with(b"\n") {
            body.push(b'\n');
        }
        self.records += records_in(&body);
        self.bytes += body.len();
        self.files.push((name, body));
    }

    /// The one body that carries every file.
    fn body(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(self.bytes);
        for (_, records) in &self.files {
            body.extend_from_slice(records);
        }
        body
    }
}

/// The records in an ingest body: its lines that are not blank.
fn records_in(body: &[u8]) -> usize {
    body.split(|b| *b == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
        .count()
}

/// Send the spool in position order, many files to a delivery, until it is
/// empty or the center cannot take more now.
///
/// Files go together up to what one ingest body holds, so a spool that
/// waited out a long outage drains in a few requests, not one per file. A
/// center takes a body whole or refuses it whole, so a body it refuses for
/// good is sent again one file at a time, and only the file it refuses
/// alone moves to `failed/`. `send` is the one step that reaches the
/// center; `refused` says why the center refused the member's token.
fn deliver_spool(
    spool: &Path,
    keys: Option<&sipnab_common::seal::Keys>,
    mut send: impl FnMut(&[u8]) -> Result<Reply, String>,
    refused: &dyn Fn(u16, &str) -> String,
) -> Pass {
    let names = match waiting(spool) {
        Ok(names) => names,
        Err(e) => return Pass::Wait(format!("the spool cannot be read: {e}"), None),
    };
    let mut batch = Batch::default();
    for name in names {
        let path = spool.join(&name);
        let Ok(body) = std::fs::read(&path) else {
            // Gone since the listing: the cap removed it.
            continue;
        };
        let body = if super::fleet_calls::is_batch_file(&name) {
            match opened(&body, keys) {
                Ok(lines) => lines,
                Err(why) => {
                    tracing::warn!(
                        "fleet member: sealed layer: {name}: {why}; it is moved to {FAILED_DIR}/ \
                         and not sent"
                    );
                    set_aside(spool, &name);
                    cap_failed(spool);
                    continue;
                }
            }
        } else {
            body
        };
        if !batch.files.is_empty()
            && !batch.fits(records_in(&body), body.len() + 1)
            && let Some(pass) = send_batch(spool, std::mem::take(&mut batch), &mut send, refused)
        {
            return pass;
        }
        batch.push(name, body);
    }
    if !batch.files.is_empty()
        && let Some(pass) = send_batch(spool, batch, &mut send, refused)
    {
        return pass;
    }
    Pass::Drained
}

/// Send `batch` as one delivery and act on the answer. Returns the pass's
/// end when the spool must wait, `None` when the next files may go.
fn send_batch(
    spool: &Path,
    batch: Batch,
    send: &mut impl FnMut(&[u8]) -> Result<Reply, String>,
    refused: &dyn Fn(u16, &str) -> String,
) -> Option<Pass> {
    let Reply {
        status,
        text,
        retry_after,
    } = match send(&batch.body()) {
        Ok(got) => got,
        Err(e) => return Some(Pass::Wait(format!("the center did not answer: {e}"), None)),
    };
    match step(status) {
        Step::Delivered => {
            warn_duplicates(&text, batch.records);
            for (name, _) in &batch.files {
                let _ = std::fs::remove_file(spool.join(name));
            }
            None
        }
        Step::Refused if batch.files.len() > 1 => {
            for (name, body) in batch.files {
                let mut alone = Batch::default();
                alone.push(name, body);
                if let Some(pass) = send_batch(spool, alone, send, refused) {
                    return Some(pass);
                }
            }
            None
        }
        Step::Refused => {
            for (name, body) in &batch.files {
                tracing::warn!(
                    "fleet member: the center refused the {} {name} for good (HTTP \
                     {status}): {text}; it is moved to {FAILED_DIR}/",
                    kind_of(name, body)
                );
                set_aside(spool, name);
            }
            cap_failed(spool);
            None
        }
        Step::Unauthorized => Some(Pass::Wait(refused(status, &text), None)),
        Step::Retry => {
            let wait = Pass::Wait(
                format!("the center answered HTTP {status}{}", detail(&text)),
                retry_after,
            );
            // A center that cannot take call records or rollups now still
            // takes heartbeats: they go alone, so the member is not
            // reported silent while the rest waits.
            let (beats, rest): (Vec<_>, Vec<_>) = batch
                .files
                .into_iter()
                .partition(|(name, body)| kind_of(name, body) == KIND_NAME_HEARTBEAT);
            if !beats.is_empty() && !rest.is_empty() {
                let mut alone = Batch::default();
                for (name, body) in beats {
                    alone.push(name, body);
                }
                // The rest waits whatever the heartbeats' answer.
                let _ = send_batch(spool, alone, send, refused);
            }
            Some(wait)
        }
    }
}

/// What a spool file's name in a message calls a heartbeat.
const KIND_NAME_HEARTBEAT: &str = "heartbeat";

/// What the spool file `name`, whose records are `body`, holds, as a
/// message names it: `call records` for a sealed delivery, else the first
/// record's `kind`, `heartbeat` when it names none.
fn kind_of(name: &str, body: &[u8]) -> &'static str {
    if super::fleet_calls::is_batch_file(name) {
        return "call records";
    }
    let first = body.split(|b| *b == b'\n').next().unwrap_or_default();
    let is_rollup = serde_json::from_slice::<serde_json::Value>(first)
        .is_ok_and(|record| record["kind"] == super::fleet_rollups::KIND_ROLLUP);
    if is_rollup {
        "rollup"
    } else {
        KIND_NAME_HEARTBEAT
    }
}

/// Log a WARN when the center answered some of a delivery's `records` as
/// duplicates: records it held already. After an answer that was lost on
/// the way, that is the resend; otherwise another host sends under this
/// member's token, or the center lost its store (FD-04).
fn warn_duplicates(text: &str, records: usize) {
    let duplicate = serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|answer| answer["duplicate"].as_u64())
        .unwrap_or(0);
    if duplicate > 0 {
        tracing::warn!(
            "fleet member: the center answered {duplicate} of {records} record(s) as \
             duplicates it held already: a resend after a lost answer, or another host \
             sending under this member's token"
        );
    }
}

/// Move the spool file `name`, which is not sent again, to `failed/`.
fn set_aside(spool: &Path, name: &str) {
    if let Err(e) =
        super::spool::move_private(&spool.join(name), &spool.join(FAILED_DIR).join(name))
    {
        tracing::warn!("fleet member: {name} was not moved to {FAILED_DIR}/: {e}");
    }
}

/// The most files `failed/` keeps: past it the oldest go, logged.
pub const MAX_FAILED_FILES: usize = 1000;

/// Hold `failed/` of `spool` to [`MAX_FAILED_FILES`], removing the oldest
/// and logging how many went.
fn cap_failed(spool: &Path) {
    let dir = spool.join(FAILED_DIR);
    let Ok(names) = super::spool::pending_with(&dir, |_| true) else {
        return;
    };
    let over = names.len().saturating_sub(MAX_FAILED_FILES);
    let gone = names[..over]
        .iter()
        .filter(|name| std::fs::remove_file(dir.join(name)).is_ok())
        .count();
    if gone > 0 {
        tracing::warn!(
            "fleet member: {FAILED_DIR}/ holds at most {MAX_FAILED_FILES} files; the oldest \
             {gone} were removed"
        );
    }
}

/// What a center's answer says, as a clause for a log line: its problem
/// `detail`, else its `title`, else its text; empty when there is none.
fn detail(text: &str) -> String {
    let text = text.trim();
    if text.is_empty() {
        return String::new();
    }
    let said = serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| {
            ["detail", "title"]
                .iter()
                .find_map(|key| v.get(key).and_then(|d| d.as_str()).map(str::to_string))
        })
        .unwrap_or_else(|| text.to_string());
    format!(": {said}")
}

/// The body a sealed delivery holds, opened under `keys`, or why it does
/// not open.
fn opened(sealed: &[u8], keys: Option<&sipnab_common::seal::Keys>) -> Result<Vec<u8>, String> {
    let keys = keys.ok_or("no [fleet] spool_key_file is loaded")?;
    super::fleet_calls::open_batch(sealed, keys).map_err(|e| format!("the file {e}"))
}

/// The request target for the ingest under `target`, the URL's own path.
fn ingest_path(target: &str) -> String {
    format!("{}/v1/fleet/ingest", target.trim_end_matches('/'))
}

/// `POST /v1/fleet/ingest` with `body` on a connection of its own.
#[cfg(test)]
fn post(
    url: &super::https_client::Endpoint,
    tls: Option<&std::sync::Arc<super::https_client::TlsClient>>,
    token: &str,
    body: &[u8],
) -> Result<Reply, String> {
    Link::default().post(url, tls, token, body)
}

/// The connection to the center, kept open between deliveries while the
/// center keeps it: a spool that drains after an outage costs the center
/// one TLS handshake, not one per request.
#[derive(Default)]
struct Link {
    /// The open connection, when there is one.
    open: Option<std::io::BufReader<Box<dyn super::https_client::Duplex>>>,
    /// The client certificate renewals taken into use when it was opened.
    renewals: u64,
}

/// Why an exchange got no answer, and whether it was the time running out.
struct NoAnswer {
    /// What failed, for the log.
    why: String,
    /// The center did not answer within [`DELIVERY_TIMEOUT`].
    timed_out: bool,
}

impl Link {
    /// `POST /v1/fleet/ingest` with `body`: the status, the start of the
    /// answer's body and the wait its `Retry-After` asks for. A connection
    /// kept from an earlier delivery that the center has closed since is
    /// replaced by a new one, once; so is one opened with a client
    /// certificate that was renewed since.
    fn post(
        &mut self,
        url: &super::https_client::Endpoint,
        tls: Option<&std::sync::Arc<super::https_client::TlsClient>>,
        token: &str,
        body: &[u8],
    ) -> Result<Reply, String> {
        let request = request(url, token, body);
        let renewals = tls.map_or(0, |client| client.renewals());
        let kept = self.open.take().filter(|_| self.renewals == renewals);
        if let Some(mut conn) = kept {
            match exchange_on(&mut conn, &request) {
                Ok((reply, keep)) => {
                    if keep {
                        self.open = Some(conn);
                    }
                    return Ok(reply);
                }
                Err(no) if no.timed_out => return Err(no.why),
                // The center closed the idle connection: a new one.
                Err(_) => {}
            }
        }
        let stream = super::https_client::open(url, DELIVERY_TIMEOUT, tls)?;
        let mut conn = std::io::BufReader::new(stream);
        let (reply, keep) = exchange_on(&mut conn, &request).map_err(|no| no.why)?;
        if keep {
            self.open = Some(conn);
            self.renewals = renewals;
        }
        Ok(reply)
    }
}

/// The request bytes of a delivery of `body`.
fn request(url: &super::https_client::Endpoint, token: &str, body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
         User-Agent: {}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n",
        ingest_path(&url.target),
        url.host_header(),
        super::https_client::USER_AGENT,
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

/// Send `request` on `conn` and read the answer. Returns the reply and
/// whether the connection can carry the next request: the answer said how
/// long its body is, the body was read whole and the center did not close.
fn exchange_on(
    conn: &mut std::io::BufReader<Box<dyn super::https_client::Duplex>>,
    request: &[u8],
) -> Result<(Reply, bool), NoAnswer> {
    use std::io::{BufRead as _, Write as _};
    let failed = |what: &str, e: &std::io::Error| NoAnswer {
        why: if is_timeout(e) {
            format!("no answer within {} s ({what})", DELIVERY_TIMEOUT.as_secs())
        } else {
            format!("{what}: {}", crate::tls_files::describe(e))
        },
        timed_out: is_timeout(e),
    };
    let out = conn.get_mut();
    out.write_all(request)
        .and_then(|()| out.flush())
        .map_err(|e| failed("sending the delivery", &e))?;
    // The first byte of the answer, waited for here, so a center that does
    // not answer is named as such and not as the system's error number.
    match conn.fill_buf() {
        Ok([]) => {
            return Err(NoAnswer {
                why: "the center closed the connection without an answer".to_string(),
                timed_out: false,
            });
        }
        Ok(_) => {}
        Err(e) => return Err(failed("waiting for the answer", &e)),
    }
    let head = super::https_client::read_head(conn, MAX_ANSWER_BYTES, "the center's answer")
        .map_err(|why| NoAnswer {
            why,
            timed_out: false,
        })?;
    let status = super::https_client::status_of(&head).map_err(|why| NoAnswer {
        why,
        timed_out: false,
    })?;
    let retry_after = super::https_client::header_value(&head, "retry-after")
        .and_then(|v| super::https_client::retry_after(v, Utc::now()));
    let body = super::https_client::read_body_parts(conn, &head, MAX_ANSWER_BYTES);
    let closes = super::https_client::header_value(&head, "connection")
        .is_some_and(|v| v.eq_ignore_ascii_case("close"));
    let framed = super::https_client::header_value(&head, "content-length").is_some()
        && super::https_client::header_value(&head, "transfer-encoding").is_none();
    let keep = !closes && framed && body.short.is_none() && !body.more;
    let text: String = String::from_utf8_lossy(&body.bytes)
        .chars()
        .take(200)
        .collect();
    Ok((
        Reply {
            status,
            text,
            retry_after,
        },
        keep,
    ))
}

/// Whether `e` is a read or write that ran out of time: a socket timeout
/// reads as `WouldBlock` on Unix and `TimedOut` elsewhere.
fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// A heartbeat line is exactly what the center reads: the center's own
    /// parser takes it back field for field, so the two ends cannot drift.
    #[test]
    fn a_heartbeat_line_is_what_the_center_reads() -> Result<(), TestError> {
        let at = DateTime::parse_from_rfc3339("2026-11-07T12:00:00.5Z")?.with_timezone(&Utc);
        let inventory = serde_json::json!({"schema_version": 1, "node_name": "edge-a"});
        let line = heartbeat_line("s-0123", 7, at, 30, &inventory);
        assert!(line.ends_with('\n'), "one line: {line:?}");
        assert_eq!(line.matches('\n').count(), 1, "one line: {line:?}");
        let got = crate::app::fleet_center::parse_heartbeats(line.as_bytes())?;
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].stream, "s-0123", "{got:?}");
        assert_eq!(got[0].seq, 7, "{got:?}");
        assert_eq!(got[0].sent_at, at, "{got:?}");
        assert_eq!(got[0].heartbeat_secs, 30, "{got:?}");
        assert_eq!(got[0].inventory, inventory, "{got:?}");
        Ok(())
    }

    /// File names sort in position order, so the spool sends in order.
    #[test]
    fn file_names_sort_in_position_order() {
        let mut names: Vec<String> = [10, 9, 100, 1].iter().map(|n| file_name(*n)).collect();
        names.sort();
        assert_eq!(
            names,
            [file_name(1), file_name(9), file_name(10), file_name(100)],
            "name order is position order"
        );
        assert!(file_name(1).ends_with(".json"), "{}", file_name(1));
        assert!(
            !file_name(1).starts_with('.'),
            "a staged name is never sent"
        );
    }

    /// The stream id is chosen once per spool and kept; positions go up by
    /// one and survive a reopen, so a restarted member never reuses one.
    #[test]
    fn the_spool_keeps_its_stream_and_positions() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut first = SpoolStream::open(dir.path())?;
        assert!(
            crate::app::fleet_center::is_valid_id(&first.stream),
            "{first:?}"
        );
        assert_eq!(first.take(dir.path())?, 1, "the first position");
        assert_eq!(first.take(dir.path())?, 2, "the next");
        let mut again = SpoolStream::open(dir.path())?;
        assert_eq!(again.stream, first.stream, "the same stream after a reopen");
        assert_eq!(again.take(dir.path())?, 3, "positions survive a reopen");
        let other = tempfile::tempdir()?;
        assert_ne!(
            SpoolStream::open(other.path())?.stream,
            first.stream,
            "another spool, another stream"
        );
        Ok(())
    }

    /// Past the cap the oldest heartbeats go, and the count says how many.
    #[test]
    fn the_cap_drops_the_oldest() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        for n in 1..=5 {
            std::fs::write(dir.path().join(file_name(n)), "x\n")?;
        }
        std::fs::write(dir.path().join(".stream"), "kept")?;
        assert_eq!(enforce_cap(dir.path(), 3)?.total(), 2, "two over the cap");
        let left = crate::app::spool::pending(dir.path())?;
        assert_eq!(
            left,
            [file_name(3), file_name(4), file_name(5)],
            "the newest stay"
        );
        assert!(
            dir.path().join(".stream").exists(),
            "the spool's own files stay"
        );
        assert_eq!(
            enforce_cap(dir.path(), 3)?.total(),
            0,
            "at the cap, nothing goes"
        );
        Ok(())
    }

    /// The center's answers: taken, refused for good, a token refused, or
    /// try later; by the spool's one classification.
    #[test]
    fn each_answer_has_its_step() {
        for (status, want) in [
            (200, Step::Delivered),
            (204, Step::Delivered),
            (400, Step::Refused),
            (413, Step::Refused),
            (401, Step::Unauthorized),
            (403, Step::Unauthorized),
            (500, Step::Retry),
            (503, Step::Retry),
            (408, Step::Retry),
            (429, Step::Retry),
        ] {
            assert_eq!(step(status), want, "{status}");
        }
    }

    /// The flags and keys a member run is planned from, and the refusals.
    #[test]
    fn a_member_plan_is_resolved_and_checked() -> Result<(), TestError> {
        use clap::Parser as _;
        let dir = tempfile::tempdir()?;
        let token = dir.path().join("member.token");
        std::fs::write(&token, "s2.x.y\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
        }
        let spool = dir.path().join("spool");
        let cli = |extra: &[&str]| -> Result<crate::cli::Cli, TestError> {
            Ok(crate::cli::Cli::try_parse_from(
                ["sipnab", "-N"]
                    .iter()
                    .copied()
                    .chain(extra.iter().copied()),
            )?)
        };
        let config = crate::config::Config::default();
        assert_eq!(
            MemberPlan::resolve(&cli(&[])?, &config)?,
            None,
            "no URL, no member"
        );
        let t = token.to_str().ok_or("utf-8")?;
        let sp = spool.to_str().ok_or("utf-8")?;
        let plan = MemberPlan::resolve(
            &cli(&[
                "--fleet-report-url",
                "https://center.example.net:8444",
                "--fleet-report-token-file",
                t,
                "--fleet-spool-dir",
                sp,
            ])?,
            &config,
        )?
        .ok_or("a plan")?;
        assert_eq!(plan.url.host, "center.example.net", "{plan:?}");
        assert_eq!(plan.heartbeat_secs, DEFAULT_HEARTBEAT_SECS, "{plan:?}");
        assert_eq!(plan.spool_max_files, DEFAULT_SPOOL_MAX_FILES, "{plan:?}");
        assert_eq!(plan.spool, spool, "{plan:?}");

        // The keys alone plan the same, and a flag overrides its key.
        let mut keyed = crate::config::Config::default();
        keyed.fleet.report_url = Some("http://127.0.0.1:8444".into());
        keyed.fleet.allow_http = Some(true);
        keyed.fleet.report_token_file = Some(token.clone());
        keyed.fleet.spool_dir = Some(spool.clone());
        keyed.fleet.heartbeat_secs = Some(5);
        keyed.fleet.spool_max_files = Some(10);
        let plan = MemberPlan::resolve(&cli(&[])?, &keyed)?.ok_or("a plan")?;
        assert_eq!(
            (plan.heartbeat_secs, plan.spool_max_files),
            (5, 10),
            "{plan:?}"
        );
        assert_eq!(
            plan.url.host, "127.0.0.1",
            "plain HTTP to loopback: {plan:?}"
        );
        let plan = MemberPlan::resolve(
            &cli(&["--fleet-report-url", "https://center.example.net:8444"])?,
            &keyed,
        )?
        .ok_or("a plan")?;
        assert!(plan.url.tls, "the flag overrides the key: {plan:?}");

        let refused =
            |args: &[&str], config: &crate::config::Config, want: &str| -> Result<(), TestError> {
                let got = MemberPlan::resolve(&cli(args)?, config);
                let why = got.err().ok_or_else(|| format!("accepted {args:?}"))?;
                assert!(why.contains(want), "{args:?}: {why} does not say {want}");
                Ok(())
            };
        // Every flag overrides its key.
        keyed.fleet.report_ca_file = Some(dir.path().join("key-ca.pem"));
        keyed.fleet.report_client_cert_file = Some("key-client.pem".into());
        keyed.fleet.report_client_key_file = Some("key-client.key".into());
        let flag_token = dir.path().join("flag.token");
        let flag_spool = dir.path().join("flag.spool");
        let flag_ca = dir.path().join("flag-ca.pem");
        let plan = MemberPlan::resolve(
            &cli(&[
                "--fleet-report-token-file",
                flag_token.to_str().ok_or("utf-8")?,
                "--fleet-spool-dir",
                flag_spool.to_str().ok_or("utf-8")?,
                "--fleet-report-ca-file",
                flag_ca.to_str().ok_or("utf-8")?,
                "--fleet-report-client-cert-file",
                "flag-client.pem",
                "--fleet-report-client-key-file",
                "flag-client.key",
            ])?,
            &keyed,
        )?
        .ok_or("a plan")?;
        assert_eq!(plan.token_file, flag_token, "{plan:?}");
        assert_eq!(plan.spool, flag_spool, "{plan:?}");
        assert_eq!(plan.ca_file, Some(flag_ca), "{plan:?}");
        assert_eq!(
            plan.client_cert,
            (
                Some("flag-client.pem".into()),
                Some("flag-client.key".into())
            ),
            "{plan:?}"
        );
        let plan = MemberPlan::resolve(&cli(&[])?, &keyed)?.ok_or("a plan")?;
        assert_eq!(plan.token_file, token, "the keys alone: {plan:?}");
        assert_eq!(
            plan.ca_file,
            Some(dir.path().join("key-ca.pem")),
            "the keys alone: {plan:?}"
        );
        assert_eq!(
            plan.client_cert,
            (Some("key-client.pem".into()), Some("key-client.key".into())),
            "the keys alone: {plan:?}"
        );

        let base = ["--fleet-report-token-file", t, "--fleet-spool-dir", sp];
        let with = |url: &'static str| -> Vec<&str> {
            let mut v = vec!["--fleet-report-url", url];
            v.extend(base);
            v
        };
        refused(&with("http://192.0.2.10:8444"), &config, "plain HTTP")?;
        refused(&with("ftp://192.0.2.10"), &config, "--fleet-report-url")?;
        refused(
            &[
                "--fleet-report-url",
                "https://192.0.2.10:8444",
                "--fleet-spool-dir",
                sp,
            ],
            &config,
            "--fleet-report-token-file",
        )?;
        refused(
            &[
                "--fleet-report-url",
                "https://192.0.2.10:8444",
                "--fleet-report-token-file",
                t,
            ],
            &config,
            "--fleet-spool-dir",
        )?;
        let mut bad = crate::config::Config::default();
        bad.fleet.heartbeat_secs = Some(0);
        refused(&with("https://192.0.2.10:8444"), &bad, "heartbeat_secs")?;
        bad.fleet.heartbeat_secs = Some(3601);
        refused(&with("https://192.0.2.10:8444"), &bad, "heartbeat_secs")?;
        // An empty path, or a bad interval, is refused with no URL set too.
        let mut empty = crate::config::Config::default();
        empty.fleet.report_token_file = Some(PathBuf::new());
        refused(&[], &empty, "[fleet] report_token_file is empty")?;
        let mut bad = crate::config::Config::default();
        bad.fleet.heartbeat_secs = Some(0);
        refused(&[], &bad, "heartbeat_secs")?;
        let mut bad = crate::config::Config::default();
        bad.fleet.spool_max_files = Some(0);
        refused(&with("https://192.0.2.10:8444"), &bad, "spool_max_files")?;
        Ok(())
    }
}

/// One behavior each, by category: what a working member does (SUCCESS),
/// how it meets every way the center, the files or the settings can fail
/// (FAILURE), and the boundaries (EDGE). The delivery rules are driven
/// through [`deliver_spool`] with a scripted center, and the wire through
/// [`post`] against a one-shot local listener.
#[cfg(test)]
mod behavior_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// A spool in a fresh directory, holding heartbeats 1..=`n`.
    fn spool_with(n: u64) -> Result<tempfile::TempDir, TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir_all(dir.path().join(FAILED_DIR))?;
        for seq in 1..=n {
            std::fs::write(dir.path().join(file_name(seq)), format!("hb {seq}\n"))?;
        }
        Ok(dir)
    }

    /// The draw that keeps the retry spacing exact.
    fn middle() -> u32 {
        crate::app::spool::JITTER_MIDDLE
    }

    /// The token file the refusals in these tests name.
    const TOKEN_FILE: &str = "/run/example/member.token";

    /// [`deliver_spool`] with a token that does not say when it expires.
    fn deliver(
        spool: &Path,
        keys: Option<&sipnab_common::seal::Keys>,
        send: impl FnMut(&[u8]) -> Answer,
    ) -> Pass {
        deliver_spool(spool, keys, send, &|status, text| {
            token_refusal(Path::new(TOKEN_FILE), None, status, text, Utc::now())
        })
    }

    /// The bodies a scripted center received, in order.
    type Seen = std::rc::Rc<std::cell::RefCell<Vec<String>>>;

    /// What a center answers: a status and body, or why there was none.
    type Answer = Result<Reply, String>;

    /// A scripted center: answers `script` in order and records each body.
    fn scripted(script: Vec<Answer>) -> (impl FnMut(&[u8]) -> Answer, Seen) {
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let log = std::rc::Rc::clone(&seen);
        let mut answers = script.into_iter();
        let send = move |body: &[u8]| {
            log.borrow_mut()
                .push(String::from_utf8_lossy(body).trim().to_string());
            answers
                .next()
                .unwrap_or_else(|| Err("the script ran out".to_string()))
        };
        (send, seen)
    }

    fn ok(status: u16) -> Answer {
        Ok(Reply {
            status,
            text: String::new(),
            retry_after: None,
        })
    }

    /// An answer of `status` whose `Retry-After` asked for `secs` seconds.
    fn asking(status: u16, secs: u64) -> Answer {
        Ok(Reply {
            status,
            text: String::new(),
            retry_after: Some(Duration::from_secs(secs)),
        })
    }

    /// The wait a one-shot center's answer with header `Retry-After: value`
    /// asks for, as the wire reads it.
    fn wire_retry_after(status: u16, value: &str) -> Result<Option<Duration>, TestError> {
        let (url, h) = one_shot(
            format!(
                "HTTP/1.1 {status} X\r\nRetry-After: {value}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            )
            .into_bytes(),
        )?;
        let got = post(&url, None, "s2.x.y", b"hb\n")?;
        let _ = h.join();
        Ok(got.retry_after)
    }

    /// The wait the next try is scheduled for after one failed pass that
    /// asked for `asked`, with heartbeats `cap_secs` apart.
    fn first_wait(cap_secs: u64, asked: Option<Duration>) -> Duration {
        let mut d = Delivery::new(cap_secs, middle);
        let now = Instant::now();
        d.after(
            Pass::Wait("the center answered HTTP 503".into(), asked),
            now,
            now,
        );
        d.next_try - now
    }

    fn left(dir: &Path) -> Result<Vec<String>, TestError> {
        Ok(crate::app::spool::pending(dir)?)
    }

    fn failed(dir: &Path) -> Result<Vec<String>, TestError> {
        Ok(crate::app::spool::pending(&dir.join(FAILED_DIR))?)
    }

    fn cli(args: &[&str]) -> Result<crate::cli::Cli, TestError> {
        use clap::Parser as _;
        Ok(crate::cli::Cli::try_parse_from(
            ["sipnab", "-N"].iter().copied().chain(args.iter().copied()),
        )?)
    }

    /// A config whose `[fleet]` names `url`, a token file and a spool.
    fn fleet_config(url: &str) -> crate::config::Config {
        let mut c = crate::config::Config::default();
        c.fleet.report_url = Some(url.to_string());
        c.fleet.allow_http = Some(true);
        c.fleet.report_token_file = Some(PathBuf::from("/run/example/member.token"));
        c.fleet.spool_dir = Some(PathBuf::from("/run/example/spool"));
        c
    }

    fn private(dir: &Path, name: &str, text: &str, mode: u32) -> Result<PathBuf, TestError> {
        let path = dir.join(name);
        std::fs::write(&path, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(path)
    }

    /// A one-shot center on loopback that reads a request and answers
    /// `reply` raw, then closes.
    fn one_shot(
        reply: Vec<u8>,
    ) -> Result<
        (
            super::super::https_client::Endpoint,
            std::thread::JoinHandle<()>,
        ),
        TestError,
    > {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf);
                let _ = sock.write_all(&reply);
            }
        });
        let url = super::super::https_client::Endpoint::parse(
            &format!("http://127.0.0.1:{port}"),
            super::super::https_client::UrlUse::FLEET_REPORT,
            true,
        )?;
        Ok((url, handle))
    }

    // ── SUCCESS ─────────────────────────────────────────────────────────

    /// Every waiting heartbeat goes to the center in one delivery, oldest
    /// first.
    #[test]
    fn success_the_spool_is_sent_oldest_first() -> Result<(), TestError> {
        let dir = spool_with(3)?;
        let (send, seen) = scripted(vec![ok(200)]);
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Drained,
            "success the spool is sent oldest first"
        );
        assert_eq!(
            *seen.borrow(),
            ["hb 1\nhb 2\nhb 3"],
            "one delivery, in position order"
        );
        Ok(())
    }

    /// A spool that waited out an outage drains in deliveries as large as
    /// the center takes, not one request per file: 1001 heartbeats go in
    /// two (OPS-12).
    #[test]
    fn success_a_backlog_drains_in_full_deliveries() -> Result<(), TestError> {
        let dir = spool_with(1001)?;
        let (send, seen) = scripted(vec![ok(200), ok(200)]);
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Drained,
            "the backlog drains"
        );
        let records: Vec<usize> = seen
            .borrow()
            .iter()
            .map(|body| records_in(body.as_bytes()))
            .collect();
        assert_eq!(
            records,
            [crate::app::fleet_center::MAX_BATCH_RECORDS, 1],
            "two deliveries: one full, then the rest"
        );
        assert!(left(dir.path())?.is_empty(), "every file was taken");
        Ok(())
    }

    /// A heartbeat the center took leaves the spool.
    #[test]
    fn success_a_delivered_heartbeat_leaves_the_spool() -> Result<(), TestError> {
        let dir = spool_with(2)?;
        let (send, _) = scripted(vec![ok(200), ok(204)]);
        deliver(dir.path(), None, send);
        assert!(left(dir.path())?.is_empty(), "{:?}", left(dir.path())?);
        Ok(())
    }

    /// The defaults: a 30 s interval, a 2880-file spool, no CA of its own.
    #[test]
    fn success_a_plan_takes_the_defaults() -> Result<(), TestError> {
        let plan = MemberPlan::resolve(&cli(&[])?, &fleet_config("http://127.0.0.1:8444"))?
            .ok_or("a plan")?;
        assert_eq!(
            (
                plan.heartbeat_secs,
                plan.spool_max_files,
                plan.ca_file.clone()
            ),
            (30, 2880, None),
            "{plan:?}"
        );
        Ok(())
    }

    /// An `https://` center with no CA of its own plans against the host's
    /// bundle.
    #[test]
    fn success_https_without_a_ca_file_plans() -> Result<(), TestError> {
        let plan = MemberPlan::resolve(&cli(&[])?, &fleet_config("https://192.0.2.10:8444"))?
            .ok_or("a plan")?;
        assert!(plan.url.tls, "{plan:?}");
        Ok(())
    }

    /// `localhost` counts as loopback for plain HTTP.
    #[test]
    fn success_plain_http_to_localhost_plans() -> Result<(), TestError> {
        let plan = MemberPlan::resolve(&cli(&[])?, &fleet_config("http://localhost:8444"))?;
        assert!(plan.is_some_and(|p| !p.url.tls), "plain HTTP to localhost");
        Ok(())
    }

    /// A heartbeat written to the spool is one file, named by its position,
    /// holding the line the center reads.
    #[test]
    fn success_a_heartbeat_is_written_as_one_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut stream = SpoolStream::open(dir.path())?;
        let inv = serde_json::json!({"node_name": "edge-a"});
        let now = Utc::now();
        spool_heartbeat(
            dir.path(),
            &mut stream,
            &inv,
            now,
            30,
            10,
            Extras::default(),
        )?;
        assert_eq!(left(dir.path())?, [file_name(1)], "one file, position 1");
        let text = std::fs::read_to_string(dir.path().join(file_name(1)))?;
        assert_eq!(
            text,
            heartbeat_line(&stream.stream, 1, now, 30, &inv),
            "the line"
        );
        Ok(())
    }

    /// Each heartbeat takes the next position.
    #[test]
    fn success_heartbeats_take_successive_positions() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut stream = SpoolStream::open(dir.path())?;
        let inv = serde_json::json!({});
        for _ in 0..3 {
            spool_heartbeat(
                dir.path(),
                &mut stream,
                &inv,
                Utc::now(),
                30,
                10,
                Extras::default(),
            )?;
        }
        assert_eq!(
            left(dir.path())?,
            [file_name(1), file_name(2), file_name(3)],
            "success heartbeats take successive positions"
        );
        Ok(())
    }

    /// After a drained pass, the next one waits for the next heartbeat.
    #[test]
    fn success_a_drained_pass_waits_for_the_next_heartbeat() {
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        let beat = now + Duration::from_secs(30);
        d.after(Pass::Drained, now, beat);
        assert_eq!(d.next_try, beat, "the next try is the next heartbeat");
    }

    /// Delivery coming back after a wait is logged once, with the reason.
    #[test]
    fn success_delivery_coming_back_is_logged_with_the_reason() {
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        d.after(
            Pass::Wait("the center answered HTTP 503".into(), None),
            now,
            now,
        );
        let line = d.after(Pass::Drained, now, now);
        assert_eq!(
            line.as_deref(),
            Some("the center takes heartbeats again (was: the center answered HTTP 503)"),
            "success delivery coming back is logged with the reason"
        );
    }

    /// The ingest path goes under the URL's own path.
    #[test]
    fn success_the_ingest_path_sits_under_the_urls_path() {
        assert_eq!(
            ingest_path("/sipnab"),
            "/sipnab/v1/fleet/ingest",
            "success the ingest path sits under the urls path"
        );
    }

    /// A one-shot center's `200` and body come back through the wire.
    #[test]
    fn success_the_wire_returns_the_status_and_body() -> Result<(), TestError> {
        let (url, h) = one_shot(
            b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"accepted\":1"
                .to_vec(),
        )?;
        let got = post(&url, None, "s2.x.y", b"hb\n")?;
        let _ = h.join();
        assert_eq!(
            got,
            Reply {
                status: 200,
                text: "{\"accepted\":1".to_string(),
                retry_after: None,
            },
            "success the wire returns the status and body"
        );
        Ok(())
    }

    /// The wire reads `Retry-After` as delay-seconds.
    #[test]
    fn success_the_wire_reads_retry_after_seconds() -> Result<(), TestError> {
        assert_eq!(
            wire_retry_after(503, "5")?,
            Some(Duration::from_secs(5)),
            "success the wire reads Retry-After seconds"
        );
        Ok(())
    }

    /// The wire reads `Retry-After` as an HTTP-date: one an hour ahead of
    /// now asks for about an hour.
    #[test]
    fn success_the_wire_reads_retry_after_as_an_http_date() -> Result<(), TestError> {
        let at = Utc::now() + chrono::TimeDelta::hours(1);
        let value = at.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let got = wire_retry_after(503, &value)?.ok_or("a date is a wait")?;
        assert!(
            got > Duration::from_secs(3_500) && got <= Duration::from_secs(3_600),
            "success the wire reads an HTTP-date an hour ahead as about an hour: {got:?}"
        );
        Ok(())
    }

    /// A `503` with `Retry-After` ends the pass with the wait it asked for.
    #[test]
    fn success_a_503_carries_its_retry_after_into_the_pass() -> Result<(), TestError> {
        let dir = spool_with(2)?;
        let (send, seen) = scripted(vec![asking(503, 5)]);
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Wait(
                "the center answered HTTP 503".into(),
                Some(Duration::from_secs(5))
            ),
            "success a 503 carries its Retry-After into the pass"
        );
        assert_eq!(
            (left(dir.path())?.len(), seen.borrow().len()),
            (2, 1),
            "success both heartbeats kept, one sent"
        );
        Ok(())
    }

    /// A wait the center asked for that is longer than the backoff is the
    /// next try's wait.
    #[test]
    fn success_the_next_try_waits_what_the_center_asked() {
        assert_eq!(
            first_wait(30, Some(Duration::from_secs(5))),
            Duration::from_secs(5),
            "success the next try waits the 5 s asked for, not the first 1 s"
        );
    }

    /// A wait asked for past one heartbeat interval is still honored: the
    /// interval bounds the member's own backoff, not the center's ask.
    #[test]
    fn success_a_wait_longer_than_one_interval_is_honored() {
        assert_eq!(
            first_wait(5, Some(Duration::from_secs(60))),
            Duration::from_secs(60),
            "success 60 s asked with heartbeats 5 s apart waits 60 s"
        );
    }

    /// A token file holding one token is read, trimmed.
    #[test]
    fn success_a_private_token_file_is_read() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = private(dir.path(), "t", "s2.abc.def\n", 0o600)?;
        assert_eq!(
            read_token(&path)?,
            "s2.abc.def",
            "success a private token file is read"
        );
        Ok(())
    }

    // ── FAILURE ─────────────────────────────────────────────────────────

    /// A `5xx` keeps the heartbeat and stops the pass.
    #[test]
    fn failure_a_5xx_keeps_the_heartbeat_and_stops() -> Result<(), TestError> {
        let dir = spool_with(2)?;
        let (send, seen) = scripted(vec![ok(503)]);
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Wait("the center answered HTTP 503".into(), None),
            "failure a 5xx keeps the heartbeat and stops"
        );
        assert_eq!(left(dir.path())?.len(), 2, "both kept");
        assert_eq!(seen.borrow().len(), 1, "nothing sent after the 503");
        Ok(())
    }

    /// No answer at all (down, timeout) keeps the heartbeat and says why.
    #[test]
    fn failure_no_answer_keeps_the_heartbeat() -> Result<(), TestError> {
        let dir = spool_with(1)?;
        let (send, _) = scripted(vec![Err("connection timed out".into())]);
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Wait(
                "the center did not answer: connection timed out".into(),
                None
            ),
            "failure no answer keeps the heartbeat"
        );
        assert_eq!(
            left(dir.path())?.len(),
            1,
            "failure no answer keeps the heartbeat"
        );
        Ok(())
    }

    /// A `401` keeps every heartbeat and names the token.
    #[test]
    fn failure_a_401_waits_and_names_the_token() -> Result<(), TestError> {
        let dir = spool_with(2)?;
        let (send, seen) = scripted(vec![ok(401)]);
        let Pass::Wait(why, _) = deliver(dir.path(), None, send) else {
            return Err("a 401 must wait".into());
        };
        assert!(
            why.contains("refused this member's token (HTTP 401)"),
            "{why}"
        );
        assert_eq!(
            (left(dir.path())?.len(), seen.borrow().len()),
            (2, 1),
            "failure a 401 waits and names the token"
        );
        Ok(())
    }

    /// A `403` is a refused token too, not a refused heartbeat.
    #[test]
    fn failure_a_403_is_a_refused_token() -> Result<(), TestError> {
        let dir = spool_with(1)?;
        let (send, _) = scripted(vec![ok(403)]);
        let Pass::Wait(why, _) = deliver(dir.path(), None, send) else {
            return Err("a 403 must wait".into());
        };
        assert!(why.contains("HTTP 403"), "{why}");
        assert!(failed(dir.path())?.is_empty(), "nothing moved to failed/");
        Ok(())
    }

    /// A `400` for a delivery of many files sends them again one at a time;
    /// the file refused alone moves to `failed/` and the pass goes on.
    #[test]
    fn failure_a_400_moves_the_heartbeat_to_failed() -> Result<(), TestError> {
        let dir = spool_with(2)?;
        let (send, seen) = scripted(vec![ok(400), ok(400), ok(200)]);
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Drained,
            "failure a 400 moves the heartbeat to failed"
        );
        assert_eq!(
            failed(dir.path())?,
            [file_name(1)],
            "failure a 400 moves the heartbeat to failed"
        );
        assert!(left(dir.path())?.is_empty(), "the next one was delivered");
        assert_eq!(
            *seen.borrow(),
            ["hb 1\nhb 2", "hb 1", "hb 2"],
            "the refused delivery, then each file alone"
        );
        Ok(())
    }

    /// A `413` (too large) is a refusal for good as well.
    #[test]
    fn failure_a_413_moves_the_heartbeat_to_failed() -> Result<(), TestError> {
        let dir = spool_with(1)?;
        let (send, _) = scripted(vec![ok(413)]);
        deliver(dir.path(), None, send);
        assert_eq!(
            failed(dir.path())?,
            [file_name(1)],
            "failure a 413 moves the heartbeat to failed"
        );
        Ok(())
    }

    /// Plain HTTP is refused without `allow_http`.
    #[test]
    fn failure_plain_http_to_a_host_name_is_refused() -> Result<(), TestError> {
        let mut c = fleet_config("http://center.example.net:8444");
        c.fleet.allow_http = None;
        let got = MemberPlan::resolve(&cli(&[])?, &c);
        assert!(
            got.is_err_and(|e| e.contains("plain HTTP")),
            "failure plain http to a host name is refused"
        );
        Ok(())
    }

    /// Plain HTTP to an IPv6 address that is not loopback is refused.
    #[test]
    fn failure_plain_http_to_a_routable_ipv6_is_refused() -> Result<(), TestError> {
        let got = MemberPlan::resolve(&cli(&[])?, &fleet_config("http://[2001:db8::10]:8444"));
        assert!(
            got.is_err_and(|e| e.contains("plain HTTP")),
            "failure plain http to a routable ipv6 is refused"
        );
        Ok(())
    }

    /// A CA file that does not exist is refused at plan time, by its flag.
    #[test]
    fn failure_a_missing_ca_file_is_refused() -> Result<(), TestError> {
        let got = MemberPlan::resolve(
            &cli(&["--fleet-report-ca-file", "/nonexistent/fleet-ca.pem"])?,
            &fleet_config("https://192.0.2.10:8444"),
        );
        assert!(
            got.as_ref()
                .is_err_and(|e| e.contains("--fleet-report-ca-file")),
            "{got:?}"
        );
        Ok(())
    }

    /// A CA file that holds no certificate is refused.
    #[test]
    fn failure_a_ca_file_with_no_certificate_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let ca = private(dir.path(), "ca.pem", "not a certificate\n", 0o644)?;
        let got = MemberPlan::resolve(
            &cli(&["--fleet-report-ca-file", ca.to_str().ok_or("utf-8")?])?,
            &fleet_config("https://192.0.2.10:8444"),
        );
        assert!(got.is_err(), "a CA file with no certificate");
        Ok(())
    }

    /// An empty token file is refused, naming the file and not a token.
    #[test]
    fn failure_an_empty_token_file_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = private(dir.path(), "t", "\n", 0o600)?;
        assert!(
            read_token(&path).is_err_and(|e| e.contains("does not hold one token")),
            "failure an empty token file is refused"
        );
        Ok(())
    }

    /// Two tokens in one file are refused.
    #[test]
    fn failure_two_tokens_in_one_file_are_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = private(dir.path(), "t", "s2.a.b\ns2.c.d\n", 0o600)?;
        assert!(
            read_token(&path).is_err_and(|e| !e.contains("s2.a.b")),
            "failure two tokens in one file are refused"
        );
        Ok(())
    }

    /// A token file other users can read is refused, naming its mode.
    #[cfg(unix)]
    #[test]
    fn failure_a_token_file_others_can_read_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = private(dir.path(), "t", "s2.a.b\n", 0o640)?;
        assert!(
            read_token(&path).is_err_and(|e| e.contains("mode 0640")),
            "failure a token file others can read is refused"
        );
        Ok(())
    }

    /// A token file that is not there is refused, by its flag.
    #[test]
    fn failure_a_missing_token_file_is_refused() {
        let got = read_token(Path::new("/nonexistent/sipnab-member.token"));
        assert!(
            got.is_err_and(|e| e.starts_with("--fleet-report-token-file")),
            "failure a missing token file is refused"
        );
    }

    /// A spool path that is a file, not a directory, cannot be opened.
    #[test]
    fn failure_a_spool_that_is_a_file_cannot_be_opened() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("spool");
        std::fs::write(&path, "not a directory")?;
        assert!(
            SpoolStream::open(&path).is_err(),
            "failure a spool that is a file cannot be opened"
        );
        Ok(())
    }

    /// A spool whose stream file holds no stream id is refused, not reused.
    #[test]
    fn failure_a_corrupt_stream_file_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join(STREAM_FILE), "not a stream id!")?;
        let got = SpoolStream::open(dir.path());
        assert!(
            got.is_err_and(|e| e.kind() == std::io::ErrorKind::InvalidData),
            "failure a corrupt stream file is refused"
        );
        Ok(())
    }

    /// A spool whose position file holds no number is refused.
    #[test]
    fn failure_a_corrupt_position_file_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join(SEQ_FILE), "seven")?;
        assert!(
            SpoolStream::open(dir.path()).is_err(),
            "failure a corrupt position file is refused"
        );
        Ok(())
    }

    /// A heartbeat cannot be written into a spool that has gone.
    #[test]
    fn failure_a_heartbeat_into_a_removed_spool_is_an_error() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let spool = dir.path().join("spool");
        let mut stream = SpoolStream::open(&spool)?;
        std::fs::remove_dir_all(&spool)?;
        let got = spool_heartbeat(
            &spool,
            &mut stream,
            &serde_json::json!({}),
            Utc::now(),
            30,
            10,
            Extras::default(),
        );
        assert!(
            got.is_err(),
            "failure a heartbeat into a removed spool is an error"
        );
        Ok(())
    }

    /// A `Retry-After` that is neither delay-seconds nor an HTTP-date is no
    /// wait, and the member's own backoff applies.
    #[test]
    fn failure_a_bad_retry_after_is_no_wait() -> Result<(), TestError> {
        for bad in ["soon", "-5", "1.5", "5 s", "Tomorrow, 32 Foo 2026"] {
            let got = wire_retry_after(503, bad)?;
            assert_eq!(got, None, "failure Retry-After {bad:?} is no wait");
            assert_eq!(
                first_wait(30, got),
                Duration::from_secs(1),
                "failure Retry-After {bad:?} leaves the first backoff of 1 s"
            );
        }
        Ok(())
    }

    /// A `503` without `Retry-After` waits by the member's own backoff.
    #[test]
    fn failure_a_503_without_retry_after_backs_off_alone() -> Result<(), TestError> {
        let (url, h) = one_shot(
            b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        )?;
        let got = post(&url, None, "s2.x.y", b"hb\n")?;
        let _ = h.join();
        assert_eq!(
            (got.status, got.retry_after),
            (503, None),
            "failure a 503 without Retry-After asks for no wait"
        );
        assert_eq!(
            first_wait(30, got.retry_after),
            Duration::from_secs(1),
            "failure the first backoff of 1 s applies"
        );
        Ok(())
    }

    /// A refused token does not take the answer's `Retry-After`: the token
    /// is the problem, not the center's load.
    #[test]
    fn failure_a_refused_token_ignores_retry_after() -> Result<(), TestError> {
        let dir = spool_with(1)?;
        let (send, _) = scripted(vec![asking(401, 120)]);
        let Pass::Wait(_, asked) = deliver(dir.path(), None, send) else {
            return Err("a 401 must wait".into());
        };
        assert_eq!(asked, None, "failure a refused token ignores Retry-After");
        Ok(())
    }

    /// A reply that is not HTTP is no answer.
    #[test]
    fn failure_a_reply_that_is_not_http_is_no_answer() -> Result<(), TestError> {
        let (url, h) = one_shot(b"SSH-2.0-OpenSSH_9.6\r\n\r\n".to_vec())?;
        let got = post(&url, None, "s2.x.y", b"hb\n");
        let _ = h.join();
        assert!(
            got.is_err_and(|e| e.contains("not HTTP")),
            "failure a reply that is not http is no answer"
        );
        Ok(())
    }

    /// A center that closes without a word is no answer.
    #[test]
    fn failure_a_closed_connection_is_no_answer() -> Result<(), TestError> {
        let (url, h) = one_shot(Vec::new())?;
        let got = post(&url, None, "s2.x.y", b"hb\n");
        let _ = h.join();
        assert!(got.is_err(), "failure a closed connection is no answer");
        Ok(())
    }

    /// A port where nothing listens is no answer.
    #[test]
    fn failure_a_refused_connection_is_no_answer() -> Result<(), TestError> {
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        let url = super::super::https_client::Endpoint::parse(
            &format!("http://127.0.0.1:{port}"),
            super::super::https_client::UrlUse::FLEET_REPORT,
            true,
        )?;
        assert!(
            post(&url, None, "s2.x.y", b"hb\n").is_err(),
            "failure a refused connection is no answer"
        );
        Ok(())
    }

    // ── EDGE ────────────────────────────────────────────────────────────

    /// An empty spool asks the center nothing.
    #[test]
    fn edge_an_empty_spool_sends_nothing() -> Result<(), TestError> {
        let dir = spool_with(0)?;
        let (send, seen) = scripted(Vec::new());
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Drained,
            "edge an empty spool sends nothing"
        );
        assert!(
            seen.borrow().is_empty(),
            "edge an empty spool sends nothing"
        );
        Ok(())
    }

    /// A spool exactly at its cap keeps every heartbeat.
    #[test]
    fn edge_a_spool_at_its_cap_keeps_all() -> Result<(), TestError> {
        let dir = spool_with(3)?;
        assert_eq!(
            enforce_cap(dir.path(), 3)?.total(),
            0,
            "edge a spool at its cap keeps all"
        );
        Ok(())
    }

    /// A cap of one keeps only the newest heartbeat.
    #[test]
    fn edge_a_cap_of_one_keeps_the_newest() -> Result<(), TestError> {
        let dir = spool_with(4)?;
        enforce_cap(dir.path(), 1)?;
        assert_eq!(
            left(dir.path())?,
            [file_name(4)],
            "edge a cap of one keeps the newest"
        );
        Ok(())
    }

    /// The position saturates at the largest number rather than wrapping
    /// to an old one.
    #[test]
    fn edge_the_position_saturates() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut stream = SpoolStream::open(dir.path())?;
        stream.next_seq = u64::MAX;
        assert_eq!(
            stream.take(dir.path())?,
            u64::MAX,
            "edge the position saturates"
        );
        assert_eq!(stream.next_seq, u64::MAX, "no wrap to 0");
        Ok(())
    }

    /// A file that goes between the listing and the read (the cap removed
    /// it) is passed over, and the pass goes on to the next one.
    #[test]
    fn edge_a_vanished_heartbeat_is_passed_over() -> Result<(), TestError> {
        let dir = spool_with(3)?;
        // The first file fills a delivery alone, so it is sent when the
        // second is read, and the third is read only after that.
        let full = "hb\n".repeat(crate::app::fleet_center::MAX_BATCH_RECORDS);
        std::fs::write(dir.path().join(file_name(1)), &full)?;
        let third = dir.path().join(file_name(3));
        let mut seen = Vec::new();
        let send = |body: &[u8]| {
            seen.push(String::from_utf8_lossy(body).trim().to_string());
            // Removed after the pass listed it, before the pass reads it.
            let _ = std::fs::remove_file(&third);
            ok(200)
        };
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Drained,
            "edge a vanished heartbeat is passed over"
        );
        assert_eq!(
            seen,
            [full.trim().to_string(), "hb 2".to_string()],
            "the vanished one is passed over"
        );
        Ok(())
    }

    /// The spool's own dot-files and other names are never sent.
    #[test]
    fn edge_dot_files_and_other_names_are_not_sent() -> Result<(), TestError> {
        let dir = spool_with(1)?;
        std::fs::write(dir.path().join(STREAM_FILE), "abc")?;
        std::fs::write(dir.path().join("notes.txt"), "x")?;
        let (send, seen) = scripted(vec![ok(200)]);
        deliver(dir.path(), None, send);
        assert_eq!(
            *seen.borrow(),
            ["hb 1"],
            "edge dot files and other names are not sent"
        );
        Ok(())
    }

    /// A heartbeat moved to `failed/` is not sent again.
    #[test]
    fn edge_a_failed_heartbeat_is_not_sent_again() -> Result<(), TestError> {
        let dir = spool_with(1)?;
        let (send, _) = scripted(vec![ok(400)]);
        deliver(dir.path(), None, send);
        let (send, seen) = scripted(Vec::new());
        assert_eq!(
            deliver(dir.path(), None, send),
            Pass::Drained,
            "edge a failed heartbeat is not sent again"
        );
        assert!(
            seen.borrow().is_empty(),
            "edge a failed heartbeat is not sent again"
        );
        Ok(())
    }

    /// The interval's bounds, 1 and 3600 seconds, are accepted.
    #[test]
    fn edge_the_interval_bounds_are_accepted() -> Result<(), TestError> {
        for secs in [1, 3600] {
            let mut c = fleet_config("http://127.0.0.1:8444");
            c.fleet.heartbeat_secs = Some(secs);
            let plan = MemberPlan::resolve(&cli(&[])?, &c)?.ok_or("a plan")?;
            assert_eq!(
                plan.heartbeat_secs, secs,
                "edge the interval bounds are accepted"
            );
        }
        Ok(())
    }

    /// Unicode in the inventory reaches the center unchanged.
    #[test]
    fn edge_unicode_in_the_inventory_round_trips() -> Result<(), TestError> {
        let inv = serde_json::json!({"node_name": "edge-zürich-東京"});
        let line = heartbeat_line("s", 1, Utc::now(), 30, &inv);
        let got = crate::app::fleet_center::parse_heartbeats(line.as_bytes())?;
        assert_eq!(
            got[0].inventory, inv,
            "edge unicode in the inventory round trips"
        );
        Ok(())
    }

    /// An empty inventory object is still a heartbeat the center reads.
    #[test]
    fn edge_an_empty_inventory_is_a_heartbeat() -> Result<(), TestError> {
        let line = heartbeat_line("s", 1, Utc::now(), 30, &serde_json::json!({}));
        assert_eq!(
            crate::app::fleet_center::parse_heartbeats(line.as_bytes())?.len(),
            1,
            "edge an empty inventory is a heartbeat"
        );
        Ok(())
    }

    /// The send time keeps its nanoseconds.
    #[test]
    fn edge_the_send_time_keeps_nanoseconds() -> Result<(), TestError> {
        let at =
            DateTime::parse_from_rfc3339("2026-11-07T12:00:00.123456789Z")?.with_timezone(&Utc);
        let line = heartbeat_line("s", 1, at, 30, &serde_json::json!({}));
        assert_eq!(
            crate::app::fleet_center::parse_heartbeats(line.as_bytes())?[0].sent_at,
            at,
            "edge the send time keeps nanoseconds"
        );
        Ok(())
    }

    /// Plain HTTP to the IPv6 loopback address plans.
    #[test]
    fn edge_plain_http_to_ipv6_loopback_plans() -> Result<(), TestError> {
        let plan = MemberPlan::resolve(&cli(&[])?, &fleet_config("http://[::1]:8444"))?;
        assert!(
            plan.is_some_and(|p| p.url.host == "::1"),
            "edge plain http to ipv6 loopback plans"
        );
        Ok(())
    }

    /// A URL ending in `/` gets no double slash before the ingest path.
    #[test]
    fn edge_a_trailing_slash_gives_no_double_slash() {
        assert_eq!(
            ingest_path("/"),
            "/v1/fleet/ingest",
            "edge a trailing slash gives no double slash"
        );
    }

    /// A wait asked for that is shorter than the backoff does not shorten
    /// it: `Retry-After` is the least the next try waits.
    #[test]
    fn edge_a_short_retry_after_does_not_shorten_the_backoff() {
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        for _ in 0..3 {
            d.after(Pass::Wait("x".into(), Some(Duration::ZERO)), now, now);
        }
        assert_eq!(
            d.next_try,
            now + Duration::from_secs(4),
            "edge Retry-After 0 on the third failure still waits the 4 s backoff"
        );
    }

    /// A wait asked for past [`MAX_RETRY_AFTER`] is cut to it, at the cap
    /// and past it alike, the largest value too.
    #[test]
    fn edge_retry_after_is_capped() {
        for secs in [300, 301, 86_400] {
            assert_eq!(
                first_wait(30, Some(Duration::from_secs(secs))),
                MAX_RETRY_AFTER,
                "edge Retry-After {secs} s waits {MAX_RETRY_AFTER:?}"
            );
        }
        assert_eq!(
            first_wait(30, Some(Duration::MAX)),
            MAX_RETRY_AFTER,
            "edge a Retry-After too large to count waits the cap"
        );
        assert_eq!(
            first_wait(30, Some(Duration::from_secs(299))),
            Duration::from_secs(299),
            "edge just under the cap is honored"
        );
    }

    /// A date in the past asks for no wait: the backoff applies.
    #[test]
    fn edge_a_past_http_date_is_no_wait() -> Result<(), TestError> {
        let got = wire_retry_after(503, "Sun, 06 Nov 1994 08:49:37 GMT")?;
        assert_eq!(
            got,
            Some(Duration::ZERO),
            "edge a past date is a wait of zero"
        );
        assert_eq!(
            first_wait(30, got),
            Duration::from_secs(1),
            "edge the first backoff of 1 s applies"
        );
        Ok(())
    }

    /// The same reason with a different wait is still logged once.
    #[test]
    fn edge_a_new_wait_for_the_same_reason_is_not_logged_again() {
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        let why = || "the center answered HTTP 503".to_string();
        d.after(Pass::Wait(why(), Some(Duration::from_secs(5))), now, now);
        assert_eq!(
            d.after(Pass::Wait(why(), Some(Duration::from_secs(7))), now, now),
            None,
            "edge a new wait for the same reason is not logged again"
        );
    }

    /// After a wait the center asked for, a drained pass goes back to the
    /// heartbeat schedule and the backoff starts over.
    #[test]
    fn edge_a_drained_pass_after_an_asked_wait_starts_over() {
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        d.after(
            Pass::Wait("x".into(), Some(Duration::from_secs(5))),
            now,
            now,
        );
        d.after(Pass::Drained, now, now);
        d.after(Pass::Wait("x".into(), None), now, now);
        assert_eq!(
            d.next_try,
            now + Duration::from_secs(1),
            "edge the backoff starts over at 1 s"
        );
    }

    /// The first retry after a failure comes one second later.
    #[test]
    fn edge_the_first_retry_is_one_second_later() {
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        d.after(Pass::Wait("x".into(), None), now, now);
        assert_eq!(
            d.next_try,
            now + Duration::from_secs(1),
            "edge the first retry is one second later"
        );
    }

    /// Retries double, and never wait longer than one interval.
    #[test]
    fn edge_retries_never_wait_past_one_interval() {
        let mut d = Delivery::new(5, middle);
        let now = Instant::now();
        for _ in 0..20 {
            d.after(Pass::Wait("x".into(), None), now, now);
        }
        assert_eq!(
            d.next_try,
            now + Duration::from_secs(5),
            "edge retries never wait past one interval"
        );
    }

    /// One reason heartbeats wait is logged once, however many passes.
    #[test]
    fn edge_the_same_reason_is_logged_once() {
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        assert!(
            d.after(Pass::Wait("down".into(), None), now, now).is_some(),
            "edge the same reason is logged once"
        );
        assert_eq!(
            d.after(Pass::Wait("down".into(), None), now, now),
            None,
            "edge the same reason is logged once"
        );
    }

    /// A new reason is logged again.
    #[test]
    fn edge_a_new_reason_is_logged_again() {
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        d.after(Pass::Wait("down".into(), None), now, now);
        let line = d.after(Pass::Wait("HTTP 401".into(), None), now, now);
        assert_eq!(
            line.as_deref(),
            Some("heartbeats wait in the spool: HTTP 401"),
            "edge a new reason is logged again"
        );
    }

    /// A member restarted mid-batch continues after the last position it
    /// took, delivered or not.
    #[test]
    fn edge_a_restart_mid_batch_continues_the_positions() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut stream = SpoolStream::open(dir.path())?;
        for _ in 0..3 {
            spool_heartbeat(
                dir.path(),
                &mut stream,
                &serde_json::json!({}),
                Utc::now(),
                30,
                10,
                Extras::default(),
            )?;
        }
        let (send, _) = scripted(vec![ok(200), ok(200), Err("stopped".into())]);
        deliver(dir.path(), None, send);
        let mut again = SpoolStream::open(dir.path())?;
        assert_eq!(
            again.take(dir.path())?,
            4,
            "edge a restart mid batch continues the positions"
        );
        Ok(())
    }

    /// A long answer is kept to its first 200 characters.
    #[test]
    fn edge_a_long_answer_is_cut_to_200_characters() -> Result<(), TestError> {
        let body = "x".repeat(5000);
        let reply = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let (url, h) = one_shot(reply.into_bytes())?;
        let Reply { status, text, .. } = post(&url, None, "s2.x.y", b"hb\n")?;
        let _ = h.join();
        assert_eq!(
            (status, text.chars().count()),
            (400, 200),
            "edge a long answer is cut to 200 characters"
        );
        Ok(())
    }

    /// End to end: a member delivering to a center that is still rebuilding
    /// at start gets the center's `503`, keeps its spool, and waits the
    /// center's `Retry-After` before it tries again, not its own first 1 s.
    #[test]
    fn success_a_member_waits_the_retry_after_of_a_center_that_rebuilds() -> Result<(), TestError> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let center = std::thread::spawn(move || -> std::io::Result<()> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                // A center whose store is not open yet: its slot is empty.
                let front = crate::app::fleet_center::front_router(std::sync::Arc::new(
                    std::sync::OnceLock::new(),
                ));
                axum::serve(tokio::net::TcpListener::from_std(listener)?, front)
                    .with_graceful_shutdown(async move {
                        let _ = stopped.await;
                    })
                    .await
            })
        });
        let url = super::super::https_client::Endpoint::parse(
            &format!("http://127.0.0.1:{port}"),
            super::super::https_client::UrlUse::FLEET_REPORT,
            true,
        )?;
        let dir = spool_with(2)?;
        let pass = deliver(dir.path(), None, |body| post(&url, None, "s2.x.y", body));
        let _ = stop.send(());
        center.join().map_err(|_| "the center thread panicked")??;
        let asked = Duration::from_secs(crate::app::fleet_center::RETRY_DURING_REBUILD_SECS);
        assert_eq!(
            pass,
            Pass::Wait(
                format!(
                    "the center answered HTTP 503: {}",
                    crate::app::fleet_center::REBUILDING
                ),
                Some(asked)
            ),
            "success the rebuilding center's 503, its detail and Retry-After reach the member"
        );
        assert_eq!(left(dir.path())?.len(), 2, "success the spool is kept");
        let mut d = Delivery::new(30, middle);
        let now = Instant::now();
        d.after(pass, now, now);
        assert_eq!(
            d.next_try,
            now + asked,
            "success the next try waits the center's Retry-After"
        );
        Ok(())
    }

    // ── CALL RECORDS ────────────────────────────────────────────────────

    use crate::app::fleet_calls::{CallCounts, CallPush, Selected};
    use sipnab_common::seal::{Keys, MasterKey};

    /// `[fleet]` with `set` applied.
    fn fleet_keys(set: impl Fn(&mut crate::config::FleetConfig)) -> crate::config::FleetConfig {
        let mut keys = crate::config::FleetConfig::default();
        set(&mut keys);
        keys
    }

    /// A spool key path, for a plan that is not started.
    fn key_path() -> PathBuf {
        PathBuf::from("/run/example/spool.key")
    }

    #[test]
    fn success_a_member_with_no_call_settings_pushes_no_calls() -> Result<(), TestError> {
        assert_eq!(
            call_plan(&fleet_keys(|_| {}))?,
            None,
            "success a member with no call settings pushes no calls"
        );
        let plan = MemberPlan::resolve(&cli(&[])?, &fleet_config("http://127.0.0.1:8444"))?
            .ok_or("a plan")?;
        assert_eq!(
            plan.calls, None,
            "a member set up before call records runs as it did"
        );
        Ok(())
    }

    #[test]
    fn success_a_spool_key_alone_pushes_exceptions_at_the_default_cap() -> Result<(), TestError> {
        let got = call_plan(&fleet_keys(|k| k.spool_key_file = Some(key_path())))?;
        let want = CallPlan {
            rule: CallPush::Exceptions,
            max_per_sec: 10,
            key_file: key_path(),
        };
        assert_eq!(
            got,
            Some(want),
            "success a spool key alone pushes exceptions at the default cap"
        );
        Ok(())
    }

    #[test]
    fn success_call_push_all_with_a_key_and_a_cap_is_planned_as_written() -> Result<(), TestError> {
        let mut c = fleet_config("http://127.0.0.1:8444");
        c.fleet.spool_key_file = Some(key_path());
        c.fleet.call_push = Some("all".to_string());
        c.fleet.exception_max_per_sec = Some(250);
        let plan = MemberPlan::resolve(&cli(&[])?, &c)?.ok_or("a plan")?;
        let want = CallPlan {
            rule: CallPush::All,
            max_per_sec: 250,
            key_file: key_path(),
        };
        assert_eq!(
            plan.calls,
            Some(want),
            "success call push all with a key and a cap is planned as written"
        );
        Ok(())
    }

    #[test]
    fn failure_call_push_without_a_spool_key_is_refused_with_the_fix() {
        for rule in ["exceptions", "all"] {
            let e = call_plan(&fleet_keys(|k| k.call_push = Some(rule.to_string())))
                .err()
                .unwrap_or_default();
            assert_eq!(
                e,
                format!(
                    "[fleet] call_push \"{rule}\" needs [fleet] spool_key_file: call records wait \
                     on disk only in sealed files. Create a key with `sipnab fleet keygen --out FILE`"
                ),
                "failure call push without a spool key is refused with the fix"
            );
        }
    }

    #[test]
    fn failure_an_unknown_call_push_is_refused_even_with_no_center_named() -> Result<(), TestError>
    {
        let mut c = crate::config::Config::default();
        c.fleet.call_push = Some("some".to_string());
        let e = MemberPlan::resolve(&cli(&[])?, &c)
            .err()
            .unwrap_or_default();
        assert!(
            e.starts_with("[fleet] call_push \"some\" is not one of"),
            "{e}"
        );
        Ok(())
    }

    #[test]
    fn failure_an_exception_cap_out_of_range_is_refused() {
        for cap in [0, 10_001, u32::MAX] {
            let e = call_plan(&fleet_keys(|k| {
                k.spool_key_file = Some(key_path());
                k.exception_max_per_sec = Some(cap);
            }))
            .err()
            .unwrap_or_default();
            assert_eq!(
                e,
                format!("[fleet] exception_max_per_sec {cap} is outside 1 to 10000"),
                "failure an exception cap out of range is refused"
            );
        }
        let unused = call_plan(&fleet_keys(|k| k.exception_max_per_sec = Some(0))).err();
        assert!(
            unused.is_some(),
            "refused when it is written, key or no key"
        );
    }

    #[test]
    fn failure_an_empty_spool_key_path_is_refused() -> Result<(), TestError> {
        let mut c = crate::config::Config::default();
        c.fleet.spool_key_file = Some(PathBuf::new());
        let e = MemberPlan::resolve(&cli(&[])?, &c)
            .err()
            .unwrap_or_default();
        assert_eq!(
            e, "[fleet] spool_key_file is empty; give a path",
            "failure an empty spool key path is refused"
        );
        Ok(())
    }

    #[test]
    fn edge_call_push_none_with_a_key_pushes_no_calls() -> Result<(), TestError> {
        let got = call_plan(&fleet_keys(|k| {
            k.spool_key_file = Some(key_path());
            k.call_push = Some("none".to_string());
        }))?;
        assert_eq!(got, None, "edge call push none with a key pushes no calls");
        Ok(())
    }

    #[test]
    fn edge_the_exception_cap_bounds_are_accepted() -> Result<(), TestError> {
        for cap in [1, 10_000] {
            let got = call_plan(&fleet_keys(|k| {
                k.spool_key_file = Some(key_path());
                k.exception_max_per_sec = Some(cap);
            }))?;
            assert_eq!(
                got.map(|plan| plan.max_per_sec),
                Some(cap),
                "edge the exception cap bounds are accepted"
            );
        }
        Ok(())
    }

    #[test]
    fn success_positions_taken_together_are_successive_and_recorded() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut stream = SpoolStream::open(dir.path())?;
        assert_eq!(
            stream.take_n(dir.path(), 3)?,
            1,
            "success positions taken together are successive and recorded"
        );
        assert_eq!(
            stream.take(dir.path())?,
            4,
            "the next position is past the three"
        );
        assert_eq!(
            SpoolStream::open(dir.path())?.next_seq,
            5,
            "and a restart continues"
        );
        Ok(())
    }

    #[test]
    fn edge_taking_no_position_takes_none() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut stream = SpoolStream::open(dir.path())?;
        stream.take_n(dir.path(), 0)?;
        assert_eq!(
            stream.take(dir.path())?,
            1,
            "edge taking no position takes none"
        );
        Ok(())
    }

    /// Every file name in the spool's failed directory.
    fn failed_names(dir: &Path) -> Result<Vec<String>, TestError> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir.join(FAILED_DIR))? {
            names.push(entry?.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    /// The spool key the tests seal under, alone.
    fn spool_keys() -> Keys {
        Keys::new(MasterKey::from_bytes([7; 32]), Vec::new())
    }

    /// `n` selected calls that name a number and a host.
    fn selected(n: usize) -> Vec<Selected> {
        (0..n)
            .map(|i| Selected {
                selected_by: "failed",
                call: serde_json::json!({
                    "call_id": format!("call-{i}@example.com"),
                    "from": "sip:+12025550101@example.com",
                }),
                keys: crate::app::fleet_correlate::CallKeys::bare(chrono::DateTime::UNIX_EPOCH),
            })
            .collect()
    }

    /// `n` calls sealed into the spool at `dir` as the stream's next records.
    fn spool_n(dir: &Path, n: usize) -> Result<(u64, u64), TestError> {
        let mut stream = SpoolStream::open(dir)?;
        let now = DateTime::parse_from_rfc3339("2026-11-07T12:00:00Z")?.with_timezone(&Utc);
        Ok(spool_calls(
            dir,
            &mut stream,
            &selected(n),
            now,
            spool_keys().current(),
            &sipnab_common::seal::system_draw,
        )?)
    }

    #[test]
    fn success_calls_are_sealed_as_one_delivery_named_by_its_first_position()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        SpoolStream::open(dir.path())?.take(dir.path())?;
        assert_eq!(
            spool_n(dir.path(), 3)?,
            (3, 0),
            "success calls are sealed as one delivery named by its first position"
        );
        assert_eq!(
            waiting(dir.path())?,
            vec!["00000000000000000002.sealed"],
            "success calls are sealed as one delivery named by its first position"
        );
        let bytes = std::fs::read(dir.path().join("00000000000000000002.sealed"))?;
        let body = crate::app::fleet_calls::open_batch(&bytes, &spool_keys())
            .map_err(|e| e.to_string())?;
        let records = crate::app::fleet_center::parse_batch(&body)?;
        let seqs: Vec<u64> = records
            .iter()
            .filter_map(|r| r.call().map(|c| c.seq))
            .collect();
        assert_eq!(seqs, vec![2, 3, 4], "each call has its own position");
        assert_eq!(
            SpoolStream::open(dir.path())?.next_seq,
            5,
            "success calls are sealed as one delivery named by its first position"
        );
        Ok(())
    }

    #[test]
    fn success_no_file_of_the_spool_holds_a_call_in_clear() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        spool_n(dir.path(), 3)?;
        let mut files = 0;
        for entry in std::fs::read_dir(dir.path())? {
            let path = entry?.path();
            if !path.is_file() {
                continue;
            }
            files += 1;
            let bytes = std::fs::read(&path)?;
            for clear in ["2025550101", "example.com", "call_id"] {
                assert!(
                    !bytes.windows(clear.len()).any(|w| w == clear.as_bytes()),
                    "{clear} is in {}",
                    path.display()
                );
            }
        }
        assert_eq!(files, 3, "the delivery, the stream id and the position");
        Ok(())
    }

    #[test]
    fn edge_no_calls_write_no_file_and_take_no_position() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        assert_eq!(
            spool_n(dir.path(), 0)?,
            (0, 0),
            "edge no calls write no file and take no position"
        );
        assert_eq!(
            waiting(dir.path())?,
            Vec::<String>::new(),
            "edge no calls write no file and take no position"
        );
        assert_eq!(
            SpoolStream::open(dir.path())?.next_seq,
            1,
            "edge no calls write no file and take no position"
        );
        Ok(())
    }

    #[test]
    fn edge_a_call_over_the_size_of_a_delivery_is_left_out_and_the_rest_written()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut calls = selected(2);
        calls[0].call["note"] =
            serde_json::json!("x".repeat(crate::app::fleet_calls::MAX_DELIVERY_BYTES));
        let mut stream = SpoolStream::open(dir.path())?;
        let got = spool_calls(
            dir.path(),
            &mut stream,
            &calls,
            Utc::now(),
            spool_keys().current(),
            &sipnab_common::seal::system_draw,
        )?;
        assert_eq!(
            got,
            (1, 1),
            "edge a call over the size of a delivery is left out and the rest written"
        );
        assert_eq!(
            waiting(dir.path())?.len(),
            1,
            "edge a call over the size of a delivery is left out and the rest written"
        );
        Ok(())
    }

    /// A call past the center's bound on one call is left out, so it does
    /// not make the center refuse the delivery it would be in.
    #[test]
    fn edge_a_call_past_the_centers_bound_is_left_out_and_the_rest_written() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let mut calls = selected(2);
        calls[0].call["note"] =
            serde_json::json!("x".repeat(crate::app::fleet_center::MAX_CALL_BYTES));
        let mut stream = SpoolStream::open(dir.path())?;
        let got = spool_calls(
            dir.path(),
            &mut stream,
            &calls,
            Utc::now(),
            spool_keys().current(),
            &sipnab_common::seal::system_draw,
        )?;
        assert_eq!(got, (1, 1), "one call written and one left out");
        Ok(())
    }

    #[test]
    fn failure_a_random_source_that_fails_leaves_no_delivery() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut stream = SpoolStream::open(dir.path())?;
        let failing = |_: usize| Err("no entropy".to_string());
        let e = spool_calls(
            dir.path(),
            &mut stream,
            &selected(1),
            Utc::now(),
            spool_keys().current(),
            &failing,
        )
        .err()
        .unwrap_or_default();
        assert_eq!(
            e, "no entropy",
            "failure a random source that fails leaves no delivery"
        );
        assert_eq!(
            waiting(dir.path())?,
            Vec::<String>::new(),
            "failure a random source that fails leaves no delivery"
        );
        Ok(())
    }

    #[test]
    fn success_a_sealed_delivery_is_sent_as_its_lines_and_removed_when_taken()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir_all(dir.path().join(FAILED_DIR))?;
        spool_n(dir.path(), 2)?;
        let (send, seen) = scripted(vec![ok(200)]);
        assert_eq!(
            deliver(dir.path(), Some(&spool_keys()), send),
            Pass::Drained,
            "success a sealed delivery is sent as its lines and removed when taken"
        );
        let bodies = seen.borrow();
        assert_eq!(
            bodies.len(),
            1,
            "success a sealed delivery is sent as its lines and removed when taken"
        );
        let records = crate::app::fleet_center::parse_batch(bodies[0].as_bytes())?;
        assert_eq!(
            records.len(),
            2,
            "the center reads what was sent: {}",
            bodies[0]
        );
        assert_eq!(
            waiting(dir.path())?,
            Vec::<String>::new(),
            "deleted on acknowledgment"
        );
        Ok(())
    }

    #[test]
    fn failure_no_answer_keeps_the_sealed_delivery_sealed() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        spool_n(dir.path(), 2)?;
        let before = std::fs::read(dir.path().join("00000000000000000001.sealed"))?;
        let (send, _) = scripted(vec![Err("refused".to_string())]);
        let pass = deliver(dir.path(), Some(&spool_keys()), send);
        assert_eq!(
            pass,
            Pass::Wait("the center did not answer: refused".to_string(), None),
            "failure no answer keeps the sealed delivery sealed"
        );
        assert_eq!(
            std::fs::read(dir.path().join("00000000000000000001.sealed"))?,
            before,
            "failure no answer keeps the sealed delivery sealed"
        );
        Ok(())
    }

    /// A center that cannot take call records now still takes the
    /// heartbeats that waited with them, sent alone.
    #[test]
    fn failure_a_503_to_call_records_still_delivers_the_heartbeats() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir_all(dir.path().join(FAILED_DIR))?;
        spool_n(dir.path(), 2)?;
        std::fs::write(
            dir.path().join(file_name(3)),
            "{\"kind\":\"heartbeat\",\"seq\":3}\n",
        )?;
        let (send, seen) = scripted(vec![ok(503), ok(200)]);
        assert_eq!(
            deliver(dir.path(), Some(&spool_keys()), send),
            Pass::Wait("the center answered HTTP 503".into(), None),
            "failure the call records wait out the 503"
        );
        let bodies = seen.borrow();
        assert_eq!(
            bodies.get(1).map(String::as_str),
            Some("{\"kind\":\"heartbeat\",\"seq\":3}"),
            "failure the heartbeat is sent again alone: {bodies:?}"
        );
        assert_eq!(
            waiting(dir.path())?,
            ["00000000000000000001.sealed".to_string()],
            "failure the taken heartbeat goes; the call records stay"
        );
        Ok(())
    }

    /// A refusal names what the file held.
    #[test]
    fn success_each_spool_file_is_named_by_its_kind() {
        for (name, body, want) in [
            ("00000000000000000001.sealed", "x", "call records"),
            (
                "00000000000000000002.json",
                "{\"kind\":\"rollup\"}\n",
                "rollup",
            ),
            (
                "00000000000000000003.json",
                "{\"kind\":\"heartbeat\"}\n",
                "heartbeat",
            ),
            ("00000000000000000004.json", "hb 4\n", "heartbeat"),
        ] {
            assert_eq!(kind_of(name, body.as_bytes()), want, "{name}: {body}");
        }
    }

    /// `failed/` keeps the newest files up to its cap.
    #[test]
    fn edge_failed_keeps_at_most_its_cap() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let failed_dir = dir.path().join(FAILED_DIR);
        std::fs::create_dir_all(&failed_dir)?;
        for seq in 1..=(MAX_FAILED_FILES as u64 + 2) {
            std::fs::write(failed_dir.join(file_name(seq)), "x\n")?;
        }
        cap_failed(dir.path());
        let kept = failed(dir.path())?;
        assert_eq!(
            kept.len(),
            MAX_FAILED_FILES,
            "edge failed/ is held to its cap"
        );
        assert_eq!(
            kept.first(),
            Some(&file_name(3)),
            "edge the two oldest went"
        );
        Ok(())
    }

    #[test]
    fn failure_a_delivery_that_does_not_open_goes_to_failed_and_is_never_sent()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir_all(dir.path().join(FAILED_DIR))?;
        spool_n(dir.path(), 1)?;
        let path = dir.path().join("00000000000000000001.sealed");
        let mut bytes = std::fs::read(&path)?;
        let last = bytes.len() - 30;
        bytes[last] ^= 1;
        std::fs::write(&path, &bytes)?;
        let (send, seen) = scripted(Vec::new());
        assert_eq!(
            deliver(dir.path(), Some(&spool_keys()), send),
            Pass::Drained,
            "failure a delivery that does not open goes to failed and is never sent"
        );
        assert!(seen.borrow().is_empty(), "nothing of it reaches the center");
        assert_eq!(
            failed_names(dir.path())?,
            vec!["00000000000000000001.sealed"],
            "failure a delivery that does not open goes to failed and is never sent"
        );
        Ok(())
    }

    #[test]
    fn failure_a_delivery_under_another_key_or_with_no_key_goes_to_failed() -> Result<(), TestError>
    {
        let other = Keys::new(MasterKey::from_bytes([8; 32]), Vec::new());
        for keys in [Some(&other), None] {
            let dir = tempfile::tempdir()?;
            std::fs::create_dir_all(dir.path().join(FAILED_DIR))?;
            spool_n(dir.path(), 1)?;
            let (send, seen) = scripted(Vec::new());
            assert_eq!(
                deliver(dir.path(), keys, send),
                Pass::Drained,
                "failure a delivery under another key or with no key goes to failed"
            );
            assert!(
                seen.borrow().is_empty(),
                "failure a delivery under another key or with no key goes to failed"
            );
            assert_eq!(
                failed_names(dir.path())?.len(),
                1,
                "failure a delivery under another key or with no key goes to failed"
            );
        }
        Ok(())
    }

    #[test]
    fn edge_heartbeats_and_deliveries_are_sent_in_position_order() -> Result<(), TestError> {
        let dir = spool_with(1)?;
        SpoolStream::open(dir.path())?.take_n(dir.path(), 1)?;
        spool_n(dir.path(), 2)?;
        let mut stream = SpoolStream::open(dir.path())?;
        let inventory = serde_json::json!({});
        spool_heartbeat(
            dir.path(),
            &mut stream,
            &inventory,
            Utc::now(),
            30,
            100,
            Extras::default(),
        )?;
        let (send, seen) = scripted(vec![ok(200)]);
        assert_eq!(
            deliver(dir.path(), Some(&spool_keys()), send),
            Pass::Drained,
            "edge heartbeats and deliveries are sent in position order"
        );
        let bodies = seen.borrow();
        assert_eq!(bodies.len(), 1, "one delivery carries them all");
        let kinds: Vec<&str> = bodies[0]
            .lines()
            .map(|line| {
                if line.contains("\"kind\":\"call\"") {
                    "call"
                } else {
                    "heartbeat"
                }
            })
            .collect();
        assert_eq!(
            kinds,
            vec!["heartbeat", "call", "call", "heartbeat"],
            "edge heartbeats and deliveries are sent in position order"
        );
        Ok(())
    }

    #[test]
    fn edge_the_spool_cap_counts_deliveries_with_heartbeats() -> Result<(), TestError> {
        let dir = spool_with(2)?;
        SpoolStream::open(dir.path())?.take_n(dir.path(), 2)?;
        spool_n(dir.path(), 1)?;
        assert_eq!(
            enforce_cap(dir.path(), 2)?.total(),
            1,
            "edge the spool cap counts deliveries with heartbeats"
        );
        let left = waiting(dir.path())?;
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(
            left[1].ends_with(".sealed"),
            "the oldest heartbeat went: {left:?}"
        );
        Ok(())
    }

    #[test]
    fn failure_the_cap_drops_heartbeats_and_rollups_before_call_records() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        spool_n(dir.path(), 2)?;
        std::fs::write(
            dir.path().join(file_name(10)),
            "{\"kind\":\"rollup\",\"seq\":10}\n",
        )?;
        for seq in 11..=13 {
            std::fs::write(dir.path().join(file_name(seq)), format!("hb {seq}\n"))?;
        }
        assert_eq!(
            enforce_cap(dir.path(), 2)?,
            Dropped {
                heartbeats: 3,
                rollups: 0,
                call_batches: 0
            },
            "failure the three heartbeats go before the older rollup and call records"
        );
        let kept = waiting(dir.path())?;
        assert!(
            kept.len() == 2 && kept[0].ends_with(".sealed") && kept[1] == file_name(10),
            "failure the call records and the rollup stay: {kept:?}"
        );
        assert_eq!(
            enforce_cap(dir.path(), 1)?.rollups,
            1,
            "failure the rollup goes before the call records"
        );
        assert_eq!(
            enforce_cap(dir.path(), 0)?.call_batches,
            1,
            "edge call records go only when nothing else is left, and are counted"
        );
        Ok(())
    }

    #[test]
    fn success_a_heartbeat_carries_the_call_counts_the_center_reads() -> Result<(), TestError> {
        let at = DateTime::parse_from_rfc3339("2026-11-07T12:00:00Z")?.with_timezone(&Utc);
        let counts = CallCounts {
            selected: 5,
            dropped_by_cap: 2,
            left_out: 1,
            spooled: 4,
        };
        let line =
            heartbeat_line_with("s-1", 7, at, 30, &serde_json::json!({}), Some(counts), None);
        let got = crate::app::fleet_center::parse_heartbeats(line.as_bytes())?;
        assert_eq!(
            got[0].calls,
            Some(counts),
            "success a heartbeat carries the call counts the center reads"
        );
        Ok(())
    }

    #[test]
    fn edge_a_heartbeat_of_a_member_that_pushes_no_calls_has_no_calls_field()
    -> Result<(), TestError> {
        let at = DateTime::parse_from_rfc3339("2026-11-07T12:00:00Z")?.with_timezone(&Utc);
        let line = heartbeat_line("s-1", 7, at, 30, &serde_json::json!({}));
        assert!(!line.contains("calls"), "{line}");
        Ok(())
    }

    /// A key file's text for the key whose every byte is 7.
    fn key_text() -> String {
        MasterKey::from_bytes([7; 32]).encode().to_string()
    }

    #[test]
    fn success_a_private_spool_key_file_is_read() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = private(dir.path(), "spool.key", &key_text(), 0o600)?;
        assert_eq!(
            read_spool_key(&path)?.id(),
            spool_keys().current().id(),
            "success a private spool key file is read"
        );
        Ok(())
    }

    #[test]
    fn failure_a_spool_key_file_others_can_read_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = private(dir.path(), "spool.key", &key_text(), 0o640)?;
        let e = read_spool_key(&path).err().unwrap_or_default();
        assert!(e.starts_with("[fleet] spool_key_file '"), "{e}");
        assert!(
            e.ends_with("can be read or written by other users (mode 0640); chmod 600 it"),
            "{e}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_spool_key_file_that_is_not_a_key_is_refused_without_its_contents()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = private(dir.path(), "spool.key", "hunter2-not-a-key", 0o600)?;
        let e = read_spool_key(&path).err().unwrap_or_default();
        assert!(e.contains("is not a key"), "{e}");
        assert!(!e.contains("hunter2"), "the contents are not shown: {e}");
        Ok(())
    }

    #[test]
    fn failure_a_missing_spool_key_file_names_the_key_and_the_fix() {
        let e = read_spool_key(Path::new("/nonexistent/example/spool.key"))
            .err()
            .unwrap_or_default();
        assert!(
            e.starts_with("[fleet] spool_key_file '/nonexistent/example/spool.key'"),
            "{e}"
        );
        assert!(
            e.ends_with("create a key with `sipnab fleet keygen --out FILE`"),
            "{e}"
        );
    }

    #[test]
    fn edge_more_calls_than_one_delivery_holds_make_files_named_by_their_first_positions()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let n = crate::app::fleet_calls::MAX_DELIVERY_RECORDS + 1;
        assert_eq!(
            spool_n(dir.path(), n)?,
            (n as u64, 0),
            "every call is written"
        );
        assert_eq!(
            waiting(dir.path())?,
            vec!["00000000000000000001.sealed", "00000000000000000501.sealed"],
            "the second delivery starts where the first ended"
        );
        let last = std::fs::read(dir.path().join("00000000000000000501.sealed"))?;
        let body =
            crate::app::fleet_calls::open_batch(&last, &spool_keys()).map_err(|e| e.to_string())?;
        let records = crate::app::fleet_center::parse_batch(&body)?;
        let seqs: Vec<u64> = records
            .iter()
            .filter_map(|r| r.call().map(|c| c.seq))
            .collect();
        assert_eq!(
            seqs,
            vec![501],
            "and holds the one record past the first 500"
        );
        Ok(())
    }
}

/// The member's operation: its token renewed in place and its expiry
/// warned of, a private spool, spread retries, a kept connection and the
/// state it publishes (FleetOps OPS-01, OPS-11, OPS-12, OPS-15, OPS-16).
#[cfg(test)]
mod operation_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// A signed member token for `id` that expires at `exp`.
    fn token_until(id: &str, exp: DateTime<Utc>) -> String {
        crate::auth::mint(
            crate::test_material::key_bytes("fleet-member-token"),
            id,
            exp.timestamp(),
            crate::auth::AUDIENCE_API,
            crate::auth::SCOPE_FLEET_REPORT,
        )
    }

    /// Write `text` to `path` with `mode`.
    fn write_mode(path: &Path, text: &str, mode: u32) -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, text)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    /// The permission bits of `path`.
    fn mode_of(path: &Path) -> Result<u32, TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
    }

    /// A token written over the token file is used from the next delivery
    /// on, with no restart (OPS-01).
    #[test]
    fn a_token_written_over_the_file_is_used_without_a_restart() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("member.token");
        let soon = token_until("edge-a", Utc::now() + chrono::TimeDelta::hours(1));
        write_mode(&path, &soon, 0o600)?;
        let mut token = MemberToken::new(path.clone(), read_token(&path)?);
        assert_eq!(token.reread(), None, "an unchanged file is not read again");
        let later = token_until("edge-a", Utc::now() + chrono::TimeDelta::days(90));
        write_mode(&path, &format!("{later}\n\n"), 0o600)?;
        let line = token.reread().ok_or("the changed file is read again")?;
        assert!(line.contains("changed; its token is used"), "{line}");
        assert_eq!(token.current(), later, "the new token is the one in use");
        Ok(())
    }

    /// A token file that changes into one the member refuses keeps the
    /// token in use, and says so once.
    #[test]
    fn a_changed_token_file_that_is_refused_keeps_the_token() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("member.token");
        let first = token_until("edge-a", Utc::now() + chrono::TimeDelta::hours(1));
        write_mode(&path, &first, 0o600)?;
        let mut token = MemberToken::new(path.clone(), read_token(&path)?);
        write_mode(&path, "two tokens\n", 0o644)?;
        let line = token.reread().ok_or("the refusal is logged")?;
        assert!(
            line.contains("was not read again") && line.contains("chmod 600"),
            "the refusal says why and what to do: {line}"
        );
        assert_eq!(token.reread(), None, "the same refusal is logged once");
        assert_eq!(token.current(), first, "the token in use stays");
        Ok(())
    }

    /// A token that expires within a week is warned of, once a day; one
    /// with longer left is not (OPS-01).
    #[test]
    fn a_token_near_its_expiry_is_warned_of_once_a_day() -> Result<(), TestError> {
        // Noon, so the five minutes later below are the same UTC day
        // whenever the test runs.
        let now = Utc::now()
            .date_naive()
            .and_hms_opt(12, 0, 0)
            .ok_or("noon")?
            .and_utc();
        let path = PathBuf::from("/run/example/member.token");
        let mut far = MemberToken::new(
            path.clone(),
            token_until("edge-a", now + chrono::TimeDelta::days(30)),
        );
        assert_eq!(far.warn_if_expiring(now), None, "30 days left: no warning");
        let mut near = MemberToken::new(
            path,
            token_until("edge-a", now + chrono::TimeDelta::days(3)),
        );
        let line = near.warn_if_expiring(now).ok_or("3 days left: a warning")?;
        assert!(
            line.contains("expires at") && (line.contains("in 2 d") || line.contains("in 3 d")),
            "the warning says when: {line}"
        );
        assert!(
            line.contains("/run/example/member.token"),
            "and names the file to write: {line}"
        );
        assert_eq!(
            near.warn_if_expiring(now + chrono::TimeDelta::minutes(5)),
            None,
            "once a day"
        );
        assert!(
            near.warn_if_expiring(now + chrono::TimeDelta::days(1))
                .is_some(),
            "and again the next day"
        );
        Ok(())
    }

    /// A refused token that has expired says so, with the time, rather
    /// than the generic refusal (OPS-01, OPS-15).
    #[test]
    fn a_refused_expired_token_says_it_expired() {
        let now = Utc::now();
        let token = MemberToken::new(
            PathBuf::from("/run/example/member.token"),
            token_until("edge-a", now - chrono::TimeDelta::hours(1)),
        );
        let why = token.refusal(401, "", now);
        assert!(why.contains("the token expired at"), "{why}");
        assert!(why.contains("with no restart"), "{why}");
        let fresh = MemberToken::new(
            PathBuf::from("/run/example/member.token"),
            token_until("edge-a", now + chrono::TimeDelta::days(1)),
        );
        let why = fresh.refusal(403, "{\"detail\":\"scope\"}", now);
        assert!(
            !why.contains("expired") && why.contains("HTTP 403"),
            "a live token is not called expired: {why}"
        );
    }

    /// The spool directory is the member's alone and its files are `0600`,
    /// whatever the umask; a spool an earlier release created open is
    /// narrowed (OPS-16).
    #[test]
    fn the_spool_is_private_whatever_the_umask() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir()?;
        let spool = dir.path().join("spool");
        std::fs::create_dir(&spool)?;
        std::fs::set_permissions(&spool, std::fs::Permissions::from_mode(0o775))?;
        let mut stream = SpoolStream::open(&spool)?;
        assert_eq!(mode_of(&spool)?, 0o700, "the spool directory is narrowed");
        spool_heartbeat(
            &spool,
            &mut stream,
            &serde_json::json!({}),
            Utc::now(),
            30,
            10,
            Extras::default(),
        )?;
        for name in [file_name(1).as_str(), STREAM_FILE, SEQ_FILE] {
            assert_eq!(
                mode_of(&spool.join(name))? & 0o077,
                0,
                "{name} is readable by its owner alone"
            );
        }
        let fresh = dir.path().join("new/spool");
        SpoolStream::open(&fresh)?;
        assert_eq!(mode_of(&fresh)?, 0o700, "a new spool directory is 0700");
        Ok(())
    }

    /// Retries are spread by up to a fifth either way, and the middle draw
    /// keeps the spacing exact (OPS-12).
    #[test]
    fn retries_are_spread_by_a_fifth() {
        use crate::app::spool::{JITTER_MIDDLE, jittered};
        let ten = Duration::from_secs(10);
        assert_eq!(jittered(ten, 0), Duration::from_secs(8), "the low end");
        assert_eq!(jittered(ten, 400), Duration::from_secs(12), "the high end");
        assert_eq!(jittered(ten, JITTER_MIDDLE), ten, "the middle");
        let spread: std::collections::BTreeSet<Duration> =
            (0..1000).map(|_| jittered(ten, system_draw())).collect();
        assert!(spread.len() > 10, "random draws spread: {}", spread.len());
        assert!(
            spread
                .iter()
                .all(|d| (Duration::from_secs(8)..=Duration::from_secs(12)).contains(d)),
            "and stay within a fifth"
        );
    }

    /// A reason whose numbers change from one try to the next (a
    /// certificate valid "in N seconds") is logged once (OPS-15).
    #[test]
    fn a_reason_whose_numbers_change_is_logged_once() {
        let mut d = Delivery::new(30, || crate::app::spool::JITTER_MIDDLE);
        let now = Instant::now();
        let why = |n: u32| format!("the certificate is valid only in {n} seconds");
        assert!(
            d.after(Pass::Wait(why(7193), None), now, now).is_some(),
            "the first try is logged"
        );
        assert_eq!(
            d.after(Pass::Wait(why(7188), None), now, now),
            None,
            "the same reason with another number is not logged again"
        );
        assert_eq!(
            d.waiting.as_deref(),
            Some(why(7188).as_str()),
            "the state shows the newest text"
        );
    }

    /// A center that does not answer is named as such, with the time it was
    /// given, not as the system's error number (OPS-15).
    #[test]
    fn a_center_that_does_not_answer_is_named_as_such() -> Result<(), TestError> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let client = std::net::TcpStream::connect(addr)?;
        let (_held, _) = listener.accept()?;
        client.set_read_timeout(Some(Duration::from_millis(50)))?;
        let stream: Box<dyn super::super::https_client::Duplex> = Box::new(client);
        let mut conn = std::io::BufReader::new(stream);
        let Err(no) = exchange_on(&mut conn, b"POST / HTTP/1.1\r\n\r\n") else {
            return Err("a silent center is no answer".into());
        };
        assert!(no.timed_out, "the time ran out: {}", no.why);
        assert!(
            no.why.starts_with("no answer within 10 s") && !no.why.contains("os error"),
            "{}",
            no.why
        );
        Ok(())
    }

    /// A center that keeps the connection open is sent every delivery on
    /// that one connection (OPS-12).
    #[test]
    fn deliveries_share_one_kept_connection() -> Result<(), TestError> {
        use std::io::{BufRead as _, Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let center = std::thread::spawn(move || -> std::io::Result<usize> {
            let (sock, _) = listener.accept()?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut reader = std::io::BufReader::new(sock.try_clone()?);
            let mut writer = sock;
            let mut answered = 0;
            while answered < 3 {
                let mut length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line)? == 0 {
                        return Ok(answered);
                    }
                    let line = line.trim_end();
                    if line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; length];
                reader.read_exact(&mut body)?;
                writer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")?;
                answered += 1;
            }
            Ok(answered)
        });
        let url = super::super::https_client::Endpoint::parse(
            &format!("http://127.0.0.1:{port}"),
            super::super::https_client::UrlUse::FLEET_REPORT,
            true,
        )?;
        let mut link = Link::default();
        for n in 0..3 {
            let reply = link.post(&url, None, "s2.x.y", format!("hb {n}\n").as_bytes())?;
            assert_eq!(reply.status, 200, "delivery {n} was taken");
        }
        drop(link);
        let answered = center.join().map_err(|_| "the center thread panicked")??;
        assert_eq!(answered, 3, "one connection carried all three deliveries");
        Ok(())
    }

    /// A refused token's wait carries the center's detail; a `503` carries
    /// its detail too (OPS-15).
    #[test]
    fn a_retry_names_the_centers_detail() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir_all(dir.path().join(FAILED_DIR))?;
        std::fs::write(dir.path().join(file_name(1)), "hb 1\n")?;
        let pass = deliver_spool(
            dir.path(),
            None,
            |_| {
                Ok(Reply {
                    status: 503,
                    text: "{\"detail\":\"the store is full\"}".to_string(),
                    retry_after: None,
                })
            },
            &|_, _| String::new(),
        );
        assert_eq!(
            pass,
            Pass::Wait(
                "the center answered HTTP 503: the store is full".into(),
                None
            ),
            "the detail is in the reason"
        );
        Ok(())
    }

    /// The census counts what waits, the call batches among it, the oldest
    /// file's time and the failed files (OPS-11).
    #[test]
    fn the_census_counts_the_spool() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let failed = dir.path().join(FAILED_DIR);
        std::fs::create_dir_all(&failed)?;
        std::fs::write(dir.path().join(file_name(1)), "hb 1\n")?;
        std::fs::write(
            dir.path().join(crate::app::fleet_calls::batch_file_name(2)),
            "sealed",
        )?;
        std::fs::write(failed.join(file_name(0)), "hb 0\n")?;
        let census = Census::of(dir.path());
        assert_eq!(
            (census.files, census.call_batches, census.failed),
            (2, 1, 1),
            "{census:?}"
        );
        assert!(census.oldest.is_some(), "the oldest file has a time");
        assert_eq!(
            Census::of(&dir.path().join("absent")),
            Census::default(),
            "a spool that cannot be read counts nothing"
        );
        Ok(())
    }
}
