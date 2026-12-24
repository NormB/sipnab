// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A fleet center's drill-down into its members: `GET /v1/fleet/dialogs`
//! and `sipnab fleet dialogs`.
//!
//! The center holds the call records its members pushed; a call it does
//! not hold it asks the members for ([`super::fleet_drill`] answers on the
//! member). This module holds the center's side: what a heartbeat says
//! about drill-downs ([`DrillReport`]), how the center last reached each
//! member ([`Reach`]), the pull from one member ([`pull`]), the answer that
//! lists every member asked ([`assemble`]), and the sealed audit record of
//! every drill-down ([`Audit`]).
//!
//! # Who is asked, and how
//!
//! A member whose `fleet-drill` token and URL the operator put in
//! `--drill-token-dir`, as `<member>.token` and `<member>.url`, is pulled
//! directly: the center calls `GET /v1/fleet/drill` at that URL with that
//! token. The URL is the operator's, never the member's own claim: a member
//! that advertises another URL in its heartbeat (`[fleet] advertise_url`) is
//! not pulled until the operator agrees. The center refuses a URL that
//! resolves to a link-local, unspecified or multicast address or to a cloud
//! metadata service, and to loopback unless `--drill-allow-loopback`, and
//! connects only to an address it checked; it sends only a token that
//! claims scope `fleet-drill` and expires within
//! [`MAX_DRILL_TOKEN_DAYS`] days. A member with no URL or no token file is
//! `unreachable`, and says why.
//!
//! A member the center cannot pull is asked through the relay
//! ([`super::fleet_asks`]) when it checks in for asks: the center queues
//! the question, the member takes it on its own connection and answers it.
//! A relayed member not answered when the drill-down returns is `pending`,
//! and the asker collects its answer later by the drill-down's `drill_id`;
//! an ask past `--ask-ttl-secs` is `timed_out`.
//!
//! # Bounds
//!
//! At most [`MAX_DRILLS_AT_ONCE`] drill-downs run at once, one per token;
//! one drill-down pulls at most [`MAX_PULLS_AT_ONCE`] members at once. A
//! drill-down keeps its place until its last pull has ended, also when its
//! asker hung up, so all of them pull at most [`MAX_PULLS_IN_ALL`] at once.
//! It answers within `--drill-timeout-secs`: a member not reached by then is
//! `unreachable`.
//!
//! # A partial answer is never silent
//!
//! Every member asked is listed with its own status: `answered`,
//! `unreachable`, `aged_out`, `pending` or `timed_out`. The answer is
//! `partial` when a member is not `answered` or `aged_out`, or answered
//! with `complete: false`, and `sipnab fleet dialogs` exits 1 on it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::fleet_drill::{DrillQuery, Holds};
use super::fleet_log::AppendLog;
use sipnab_common::seal::{Keys, Kind};

/// Wire-format version of a drill-down answer.
pub const DIALOGS_SCHEMA_VERSION: u32 = 1;

/// `--drill-timeout-secs` when unset: the member's own read deadline and
/// time to answer.
pub const DEFAULT_DRILL_TIMEOUT_SECS: u64 = 20;

/// `--drill-max-members` when unset.
pub const DEFAULT_MAX_MEMBERS: usize = 50;

/// `--audit-retention-days` when unset: 12 months, PCI DSS 10.5.1's audit
/// history.
pub const DEFAULT_AUDIT_RETENTION_DAYS: u32 = 365;

/// The most bytes of a member's drill answer the center reads: the
/// member's own cap and room for the headers' worth of slack.
const MAX_PULL_BYTES: usize = super::fleet_drill::MAX_ANSWER_BYTES + 64 * 1024;

/// The most bytes of the members' answers one drill-down answer carries,
/// below what `sipnab fleet dialogs` reads.
pub const MAX_DIALOGS_BYTES: usize = 7 * 1024 * 1024;

/// The most bytes of a member's answer head the center reads.
const MAX_HEAD_BYTES: usize = 16 * 1024;

/// The longest error text kept for a member.
const MAX_ERROR_CHARS: usize = 300;

/// The most audit rows one `GET /v1/fleet/audit` lists.
pub const MAX_AUDIT_ROWS: usize = 1000;

/// The most drill-downs the center runs at once, of all askers.
pub const MAX_DRILLS_AT_ONCE: usize = 4;

/// The most members one drill-down pulls at once.
pub const MAX_PULLS_AT_ONCE: usize = 8;

/// The most pulls that run at once, of all drill-downs.
pub const MAX_PULLS_IN_ALL: usize = MAX_DRILLS_AT_ONCE * MAX_PULLS_AT_ONCE;

/// The cloud metadata services that are not at a link-local address: AWS
/// over IPv6, Alibaba Cloud, Azure's wire server and Oracle Cloud. Each
/// answers any local process with the host's credentials or configuration.
const METADATA_ADDRESSES: [std::net::IpAddr; 4] = [
    std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(100, 100, 100, 200)),
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(168, 63, 129, 16)),
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 0, 192)),
];

/// The longest life left on a drill token the center sends, in days: a
/// stolen center's tokens stop working within a month.
pub const MAX_DRILL_TOKEN_DAYS: i64 = 31;

/// The most bytes of a `<member>.url` file the center reads.
const MAX_URL_FILE_BYTES: u64 = 4096;

/// What a member's heartbeat says about drill-downs: where it serves its
/// drill route and what it holds. Self-reported, and shown as such.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillReport {
    /// `[fleet] advertise_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_url: Option<String>,
    /// What the member holds, and since when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holds: Option<Holds>,
}

impl DrillReport {
    /// Check what a member sent.
    ///
    /// # Errors
    ///
    /// The URL is too long or does not parse. Its host is not looked up: a
    /// member could make the center ask DNS for any name, and the center
    /// pulls only at the URL its operator pinned.
    pub fn check(&self) -> Result<(), String> {
        use super::https_client::{Endpoint, UrlUse};
        if let Some(url) = &self.advertise_url {
            super::fleet_member::advertise_url_length(url)?;
            Endpoint::parse_text(url, UrlUse::FLEET_REPORT, true)
                .map_err(|e| format!("[fleet] advertise_url {e}"))?;
        }
        Ok(())
    }
}

/// How the center last reached a member for a drill-down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// The last pull answered.
    Direct,
    /// The center cannot pull it, and it checks in for asks.
    Relayed,
    /// The member is silent, names no URL, has no token file, or the last
    /// pull failed.
    Unreachable,
    /// No drill-down has asked it yet, and nothing rules a pull out.
    Untried,
}

/// What the center knows of one member's reach.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReachState {
    /// When the last pull answered.
    pub last_ok_at: Option<DateTime<Utc>>,
    /// When the last pull failed.
    pub last_failed_at: Option<DateTime<Utc>>,
    /// Why it failed.
    pub last_error: Option<String>,
}

impl ReachState {
    /// The reach this state, the member's silence, its path and whether it
    /// checks in for asks give.
    #[must_use]
    pub fn reach(&self, silent: bool, path: Result<(), &str>, checks_in: bool) -> Reach {
        if silent {
            return Reach::Unreachable;
        }
        if path.is_err() {
            return if checks_in {
                Reach::Relayed
            } else {
                Reach::Unreachable
            };
        }
        match (self.last_ok_at, self.last_failed_at) {
            (Some(ok), Some(failed)) if failed > ok => Reach::Unreachable,
            (None, Some(_)) => Reach::Unreachable,
            (Some(_), _) => Reach::Direct,
            (None, None) => Reach::Untried,
        }
    }
}

/// The center's drill-down settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillSettings {
    /// `--drill-token-dir`: `<member>.token` per member.
    pub token_dir: Option<PathBuf>,
    /// `--drill-ca-file`: the CA of the members' API certificates.
    pub ca_file: Option<PathBuf>,
    /// `--drill-timeout-secs`.
    pub timeout: Duration,
    /// `--drill-max-members`.
    pub max_members: usize,
    /// `--drill-allow-loopback`: pull members whose URL resolves to
    /// loopback, as on one host.
    pub allow_loopback: bool,
    /// `--allow-http`: pull members at an `http://` URL, on loopback only.
    pub allow_http: bool,
    /// `--ask-ttl-secs`: how long a relayed ask waits for its answer.
    pub ask_ttl: Duration,
}

/// What the center holds for drill-downs while it runs: the settings, what
/// each member's newest heartbeat said, and each member's reach.
#[derive(Debug)]
pub struct DrillCenter {
    /// The settings.
    pub settings: DrillSettings,
    /// By member.
    members: parking_lot::Mutex<std::collections::HashMap<String, Known>>,
    /// The token ids whose drill-down runs now.
    running: parking_lot::Mutex<std::collections::BTreeSet<String>>,
    /// The relayed asks.
    pub relay: super::fleet_asks::Relay,
}

/// What the center knows of one member for drill-downs.
#[derive(Debug, Default)]
struct Known {
    /// When its newest heartbeat was sent and what it said.
    report: Option<(DateTime<Utc>, DrillReport)>,
    /// How it was last reached.
    reach: ReachState,
}

/// A running drill-down's place among the [`MAX_DRILLS_AT_ONCE`]; dropping
/// it frees the place.
#[derive(Debug)]
pub struct DrillSlot {
    /// The center whose place it holds.
    center: Arc<DrillCenter>,
    /// The asker's token id.
    asker: String,
}

impl Drop for DrillSlot {
    fn drop(&mut self) {
        self.center.running.lock().remove(&self.asker);
    }
}

impl DrillCenter {
    /// A center that knows no member yet.
    #[must_use]
    pub fn new(settings: DrillSettings) -> Self {
        Self {
            relay: super::fleet_asks::Relay::new(settings.ask_ttl),
            settings,
            members: parking_lot::Mutex::default(),
            running: parking_lot::Mutex::default(),
        }
    }

    /// Take a place for a drill-down by the token `asker`.
    ///
    /// # Errors
    ///
    /// [`MAX_DRILLS_AT_ONCE`] drill-downs run now, or one by `asker` does.
    pub fn begin(self: &Arc<Self>, asker: &str) -> Result<DrillSlot, String> {
        let mut running = self.running.lock();
        if running.contains(asker) {
            return Err(
                "a drill-down by this token runs now; ask again once it has answered".to_string(),
            );
        }
        if running.len() >= MAX_DRILLS_AT_ONCE {
            return Err(format!(
                "{MAX_DRILLS_AT_ONCE} drill-downs run now, the most the center runs at once; ask \
                 again shortly"
            ));
        }
        running.insert(asker.to_string());
        Ok(DrillSlot {
            center: Arc::clone(self),
            asker: asker.to_string(),
        })
    }

    /// Keep `report`, sent at `sent_at`, as `member`'s, unless a heartbeat
    /// sent later said otherwise.
    pub fn note_report(&self, member: &str, sent_at: DateTime<Utc>, report: DrillReport) {
        let mut members = self.members.lock();
        let known = members.entry(member.to_string()).or_default();
        if known.report.as_ref().is_none_or(|(at, _)| *at <= sent_at) {
            known.report = Some((sent_at, report));
        }
    }

    /// What `member`'s newest heartbeat said, if it said anything.
    #[must_use]
    pub fn report(&self, member: &str) -> Option<DrillReport> {
        let members = self.members.lock();
        let (_, report) = members.get(member)?.report.as_ref()?;
        Some(report.clone())
    }

    /// Forget the members not in `kept`: those retention removed.
    pub fn retain(&self, kept: &std::collections::BTreeSet<String>) {
        self.members.lock().retain(|m, _| kept.contains(m));
    }

    /// The token file of `member`, when there is a token directory.
    #[must_use]
    pub fn token_file(&self, member: &str) -> Option<PathBuf> {
        self.settings
            .token_dir
            .as_ref()
            .map(|dir| dir.join(format!("{member}.token")))
    }

    /// Whether the center has a path to pull from `member`, or why not: the
    /// URL the operator pinned for it.
    ///
    /// # Errors
    ///
    /// There is no token directory, no token file or no URL file for the
    /// member, the URL file is unreadable or refused, or the member
    /// advertises another URL.
    pub fn path(&self, member: &str) -> Result<String, String> {
        let dir = self.settings.token_dir.as_ref().ok_or_else(|| {
            "the center has no --drill-token-dir to hold its fleet-drill token".to_string()
        })?;
        let token = dir.join(format!("{member}.token"));
        if !token.is_file() {
            return Err(format!(
                "the center holds no fleet-drill token for it: {} is missing",
                token.display()
            ));
        }
        let url = pinned_url(&dir.join(format!("{member}.url")), self.settings.allow_http)?;
        if let Some(advertised) = self.report(member).and_then(|r| r.advertise_url)
            && advertised != url
        {
            return Err(format!(
                "it advertises {advertised}, not the {url} the center pins for it in {}; the \
                 center pulls only the pinned URL",
                dir.join(format!("{member}.url")).display()
            ));
        }
        Ok(url)
    }

    /// The members' reach as the members answer shows it.
    #[must_use]
    pub fn reach_json(&self, member: &str, silent: bool) -> serde_json::Value {
        let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let state = self
            .members
            .lock()
            .get(member)
            .map(|known| known.reach.clone())
            .unwrap_or_default();
        let path = self.path(member);
        let checks_in = self.relay.checks_in(member, std::time::Instant::now());
        serde_json::json!({
            "state": state.reach(
                silent,
                path.as_ref().map(|_| ()).map_err(String::as_str),
                checks_in,
            ),
            "checks_in": checks_in,
            "path": path.as_ref().err(),
            "last_ok_at": state.last_ok_at.map(secs),
            "last_failed_at": state.last_failed_at.map(secs),
            "last_error": state.last_error,
        })
    }

    /// Pull `member`'s answer to `query`, within `timeout`, and note how the
    /// pull ended.
    fn pull_one(&self, member: &str, query: &DrillQuery, timeout: Duration) -> Asked {
        let token = self.token_file(member).unwrap_or_default();
        let pulled = self
            .path(member)
            .and_then(|url| pull(&self.settings, member, &url, &token, query, timeout))
            .and_then(|pulled| match pulled {
                Pulled::Answer(answer) => Asked::answered(member, answer),
                Pulled::Refused(status, detail) => {
                    Err(format!("its drill route answered {status}: {detail}"))
                }
            });
        let asked = pulled.unwrap_or_else(|why| Asked::unreachable(member, &why));
        self.note_pull(
            member,
            Utc::now(),
            asked.error.as_deref().map_or(Ok(()), Err),
        );
        asked
    }

    /// Note how a pull from `member` ended at `now`.
    pub fn note_pull(&self, member: &str, now: DateTime<Utc>, outcome: Result<(), &str>) {
        let mut members = self.members.lock();
        let state = &mut members.entry(member.to_string()).or_default().reach;
        match outcome {
            Ok(()) => state.last_ok_at = Some(now),
            Err(why) => {
                state.last_failed_at = Some(now);
                state.last_error = Some(cut(why));
            }
        }
    }
}

/// The URL in the operator's `<member>.url` file: one line, checked by the
/// rule a member's own `advertise_url` follows.
///
/// # Errors
///
/// The file is missing, unreadable, writable by other users, over
/// [`MAX_URL_FILE_BYTES`], or its URL is refused.
fn pinned_url(file: &Path, allow_http: bool) -> Result<String, String> {
    use std::io::Read as _;
    let opened = std::fs::File::open(file).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "the center pins no URL for it: {} is missing",
                file.display()
            )
        } else {
            format!("{}: {e}", file.display())
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let mode = opened
            .metadata()
            .map_err(|e| format!("{}: {e}", file.display()))?
            .mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "{} is writable by other users; the center pulls from no URL another user can \
                 change",
                file.display()
            ));
        }
    }
    let mut text = String::new();
    opened
        .take(MAX_URL_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    if text.len() as u64 > MAX_URL_FILE_BYTES {
        return Err(format!(
            "{} is over {MAX_URL_FILE_BYTES} bytes; it holds one URL",
            file.display()
        ));
    }
    let url = text.trim();
    super::fleet_member::advertise_url_length(url)
        .and_then(|()| {
            super::https_client::Endpoint::parse(
                url,
                super::https_client::UrlUse::FLEET_DRILL,
                allow_http,
            )
        })
        .map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(url.to_string())
}

/// Check every address `endpoint` resolves to.
///
/// # Errors
///
/// The name does not resolve, or an address is link-local, unspecified,
/// multicast, broadcast or a metadata service's, or loopback without
/// `allow_loopback`.
fn check_addresses(
    endpoint: &super::https_client::Endpoint,
    allow_loopback: bool,
) -> Result<Vec<std::net::SocketAddr>, String> {
    use std::net::IpAddr;
    let addrs = super::https_client::resolve(endpoint)?;
    for addr in addrs.as_slice() {
        let ip = addr.ip().to_canonical();
        let never = match ip {
            IpAddr::V4(v4) => {
                v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
            }
            IpAddr::V6(v6) => {
                v6.is_unicast_link_local() || v6.is_unspecified() || v6.is_multicast()
            }
        };
        if never {
            return Err(format!(
                "'{}' resolves to {ip}, a link-local, unspecified or multicast address, which the \
                 center never pulls from",
                endpoint.host
            ));
        }
        if METADATA_ADDRESSES.contains(&ip) {
            return Err(format!(
                "'{}' resolves to {ip}, a cloud metadata service, which the center never pulls \
                 from",
                endpoint.host
            ));
        }
        if ip.is_loopback() && !allow_loopback {
            return Err(format!(
                "'{}' resolves to {ip}, a loopback address; the center pulls there only with \
                 --drill-allow-loopback",
                endpoint.host
            ));
        }
    }
    Ok(addrs.collect())
}

/// Check the token the center is about to send: it claims scope
/// `fleet-drill` and expires in the future, within
/// [`MAX_DRILL_TOKEN_DAYS`] days of `now`.
///
/// # Errors
///
/// It is not an `s2` token, claims another scope, has expired, or lives
/// too long.
fn check_drill_token(token: &str, now: DateTime<Utc>) -> Result<(), String> {
    let Some((scope, exp)) = crate::auth::claimed_scope_and_expiry(token) else {
        return Err("its token file does not hold a signed sipnab token".to_string());
    };
    if scope != crate::auth::SCOPE_FLEET_DRILL {
        return Err(format!(
            "its token file holds a token of scope {scope}; the center sends a member only a \
             fleet-drill token"
        ));
    }
    let left = exp - now.timestamp();
    if left <= 0 {
        return Err("its fleet-drill token has expired; mint a new one".to_string());
    }
    if left > MAX_DRILL_TOKEN_DAYS * 86_400 {
        return Err(format!(
            "its fleet-drill token expires in {} days, past the {MAX_DRILL_TOKEN_DAYS} the center \
             accepts; mint one with --api-token-ttl {} or less",
            left / 86_400,
            MAX_DRILL_TOKEN_DAYS * 86_400
        ));
    }
    Ok(())
}

/// At most [`MAX_ERROR_CHARS`] of `text`, with no control character.
fn cut(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR_CHARS)
        .collect()
}

/// A member's place in a drill-down answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberStatus {
    /// It answered.
    Answered,
    /// It could not be asked or did not answer.
    Unreachable,
    /// It answered that it no longer holds the window.
    AgedOut,
    /// It was asked through the relay and has not answered yet; collect
    /// the answer by the drill-down's id.
    Pending,
    /// It was asked through the relay and did not answer within
    /// `--ask-ttl-secs`.
    TimedOut,
}

/// One member asked by a drill-down.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Asked {
    /// The member.
    pub member: String,
    /// What came of asking it.
    pub status: MemberStatus,
    /// Why it was not answered, when it was not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Its answer ([`super::fleet_drill::DrillAnswer`]), when it answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<serde_json::Value>,
    /// The id of its relayed ask, while the ask waits for an answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ask: Option<String>,
}

impl Asked {
    /// A member that was not asked, or did not answer, and why.
    #[must_use]
    pub fn unreachable(member: &str, why: &str) -> Self {
        Self {
            member: member.to_string(),
            status: MemberStatus::Unreachable,
            error: Some(cut(why)),
            answer: None,
            ask: None,
        }
    }

    /// A member asked through the relay, by ask `id`, not answered yet.
    #[must_use]
    pub fn pending(member: &str, id: &str) -> Self {
        Self {
            member: member.to_string(),
            status: MemberStatus::Pending,
            error: None,
            answer: None,
            ask: Some(id.to_string()),
        }
    }

    /// A member whose relayed ask passed its life unanswered.
    #[must_use]
    pub fn timed_out(member: &str) -> Self {
        Self {
            member: member.to_string(),
            status: MemberStatus::TimedOut,
            error: Some("it did not answer its ask within --ask-ttl-secs".to_string()),
            answer: None,
            ask: None,
        }
    }

    /// A member the center has not reached before the drill-down's end.
    #[must_use]
    pub fn late(member: &str) -> Self {
        Self::unreachable(
            member,
            "the drill-down's --drill-timeout-secs passed before it answered",
        )
    }

    /// Whether this member may still answer.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.status == MemberStatus::Pending
    }

    /// A member's answer, by the status it says.
    ///
    /// # Errors
    ///
    /// The answer is not a drill answer of this schema version.
    pub fn answered(member: &str, answer: serde_json::Value) -> Result<Self, String> {
        if answer["schema_version"].as_u64()
            != Some(u64::from(super::fleet_drill::DRILL_SCHEMA_VERSION))
        {
            return Err(format!(
                "the member answered schema_version {}; this center reads {}",
                answer["schema_version"],
                super::fleet_drill::DRILL_SCHEMA_VERSION
            ));
        }
        let status = match answer["status"].as_str() {
            Some("answered") => MemberStatus::Answered,
            Some("aged_out") => MemberStatus::AgedOut,
            _ => return Err("the member's answer has no status this center reads".to_string()),
        };
        if !answer["dialogs"].is_array() || !answer["complete"].is_boolean() {
            return Err("the member's answer has no dialogs or complete".to_string());
        }
        Ok(Self {
            member: member.to_string(),
            status,
            error: None,
            answer: Some(answer),
            ask: None,
        })
    }

    /// Whether this member leaves the answer whole.
    fn whole(&self) -> bool {
        match self.status {
            MemberStatus::Answered => self
                .answer
                .as_ref()
                .is_some_and(|a| a["complete"].as_bool() == Some(true)),
            MemberStatus::AgedOut => true,
            MemberStatus::Unreachable | MemberStatus::Pending | MemberStatus::TimedOut => false,
        }
    }
}

/// How a pull from one member ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Pulled {
    /// A drill answer.
    Answer(serde_json::Value),
    /// An HTTP status other than 200, with the start of its body.
    Refused(u16, String),
}

/// Pull `query` from `member` at `url` with its token file and the CA of
/// `settings`, all of it within `timeout`.
///
/// # Errors
///
/// The URL is refused (plain HTTP off loopback included), the token or CA
/// file is refused, or the member could not be reached, did not answer
/// in time, or answered something that is not HTTP, not JSON, or larger
/// than [`super::fleet_drill::MAX_ANSWER_BYTES`]. No message quotes the
/// token.
pub fn pull(
    settings: &DrillSettings,
    member: &str,
    url: &str,
    token_file: &Path,
    query: &DrillQuery,
    timeout: Duration,
) -> Result<Pulled, String> {
    let endpoint = super::https_client::Endpoint::parse(
        url,
        super::https_client::UrlUse::FLEET_DRILL,
        settings.allow_http,
    )?;
    let deadline = std::time::Instant::now() + timeout;
    let addrs = check_addresses(&endpoint, settings.allow_loopback)?;
    let files = super::fleet::read_files(&super::fleet::HostEntry {
        name: member.to_string(),
        url: url.to_string(),
        token_file: token_file.to_path_buf(),
        ca_file: settings.ca_file.clone(),
        allow_http: settings.allow_http,
    })?;
    check_drill_token(files.token(), Utc::now())?;
    super::fleet::get_at(&files, &query.target(), &addrs, deadline, &mut |reader| {
        read_pulled(reader)
    })
}

/// A member's answer to a pull, read from `reader`.
fn read_pulled(reader: &mut dyn std::io::BufRead) -> Result<Pulled, String> {
    use super::https_client::{read_body, read_head, read_quoted_body, status_of};
    let head = read_head(reader, MAX_HEAD_BYTES, "the member's answer")?;
    let status = status_of(&head)?;
    if status != 200 {
        let (body, _) = read_quoted_body(reader, &head, 512);
        return Ok(Pulled::Refused(
            status,
            cut(String::from_utf8_lossy(&body).trim()),
        ));
    }
    let (body, more) = read_body(reader, &head, MAX_PULL_BYTES)?;
    if more || body.len() > super::fleet_drill::MAX_ANSWER_BYTES {
        return Err(format!(
            "its answer is larger than the {} bytes a drill answer may be; it was refused",
            super::fleet_drill::MAX_ANSWER_BYTES
        ));
    }
    serde_json::from_slice(&body)
        .map(Pulled::Answer)
        .map_err(|e| format!("its answer is not JSON: {e}"))
}

/// The pulls of one drill-down, shared by the threads that make them.
struct Pulls {
    /// The center.
    center: Arc<DrillCenter>,
    /// The question.
    query: DrillQuery,
    /// Every member asked with what is known of it so far.
    asked: parking_lot::Mutex<Vec<Asked>>,
    /// The places in `asked` of the members to pull.
    due: Vec<usize>,
    /// The next of `due` to pull.
    next: std::sync::atomic::AtomicUsize,
    /// When the drill-down ends.
    deadline: std::time::Instant,
    /// The drill-down's place, held until its last pull has ended.
    _slot: Arc<DrillSlot>,
}

impl Pulls {
    /// Pull one member after another until none is due or the deadline
    /// passed.
    fn work(&self) {
        use std::sync::atomic::Ordering;
        while let Some(&place) = self.due.get(self.next.fetch_add(1, Ordering::Relaxed)) {
            let left = self
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return;
            }
            let member = self.asked.lock().get(place).map(|a| a.member.clone());
            let Some(member) = member else {
                return;
            };
            let got = self.center.pull_one(&member, &self.query, left);
            // Gone when the drill-down was answered without it.
            if let Some(asked) = self.asked.lock().get_mut(place) {
                *asked = got;
            }
        }
    }
}

/// Pulls `slot`'s drill-down is done waiting for; dropping it lets no
/// further pull start, which an asker that hangs up does.
struct Waiting(Arc<Pulls>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0
            .next
            .store(self.0.due.len(), std::sync::atomic::Ordering::Relaxed);
    }
}

/// Pull `query` from the members at the places `due` of `asked`, at most
/// [`MAX_PULLS_AT_ONCE`] at once, until the drill timeout after now, and
/// return `asked` with what they answered. A member not reached by then
/// stays as `asked` has it.
pub async fn pull_all(
    slot: Arc<DrillSlot>,
    query: DrillQuery,
    asked: Vec<Asked>,
    due: Vec<usize>,
) -> Vec<Asked> {
    let deadline = std::time::Instant::now() + slot.center.settings.timeout;
    let workers = due.len().min(MAX_PULLS_AT_ONCE);
    let waiting = Waiting(Arc::new(Pulls {
        center: Arc::clone(&slot.center),
        query,
        asked: parking_lot::Mutex::new(asked),
        due,
        next: std::sync::atomic::AtomicUsize::new(0),
        deadline,
        _slot: slot,
    }));
    let working: Vec<_> = (0..workers)
        .map(|_| {
            let pulls = Arc::clone(&waiting.0);
            let work: crate::output::api::JsonWork = Box::new(move || {
                pulls.work();
                Ok(Vec::new())
            });
            tokio::task::spawn_blocking(work)
        })
        .collect();
    for worker in working {
        // A lookup of a name can outlast the deadline; its thread ends on
        // its own.
        let _ = tokio::time::timeout_at(deadline.into(), worker).await;
    }
    std::mem::take(&mut *waiting.0.asked.lock())
}

/// The members a drill-down asks: `named` when given, else every member
/// the center holds, at most `max`.
///
/// # Errors
///
/// A named member is not a valid id or named twice, or more members than
/// `max` would be asked.
pub fn members_to_ask(
    named: Option<&str>,
    known: &[String],
    max: usize,
) -> Result<Vec<String>, String> {
    let members: Vec<String> = match named {
        Some(list) => {
            let mut seen = std::collections::BTreeSet::new();
            let mut out = Vec::new();
            for member in list.split(',').map(str::trim) {
                if !super::fleet_center::is_valid_id(member) {
                    return Err(format!(
                        "member must be a comma-separated list of member ids; {:?} is not one",
                        member.chars().take(64).collect::<String>()
                    ));
                }
                if !seen.insert(member) {
                    return Err(format!("member {member} is named twice"));
                }
                out.push(member.to_string());
            }
            out
        }
        None => known.to_vec(),
    };
    if members.len() > max {
        return Err(format!(
            "{} members would be asked and one drill-down asks at most {max} \
             (--drill-max-members); name them with member=",
            members.len()
        ));
    }
    Ok(members)
}

/// The drill-down answer: the question, every member asked with its
/// status, and `partial` when one is not whole. Members' dialogs past
/// [`MAX_DIALOGS_BYTES`] are left out of the answer, which says so.
#[must_use]
pub fn assemble(query: &DrillQuery, mut asked: Vec<Asked>) -> serde_json::Value {
    let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut budget = MAX_DIALOGS_BYTES;
    let mut cut_members = Vec::new();
    for one in &mut asked {
        let Some(answer) = one.answer.as_mut() else {
            continue;
        };
        let bytes = serde_json::to_vec(&answer["dialogs"]).map_or(usize::MAX, |b| b.len());
        if bytes <= budget {
            budget -= bytes;
            continue;
        }
        answer["dialogs"] = serde_json::json!([]);
        answer["complete"] = serde_json::json!(false);
        if let Some(reasons) = answer["incomplete"].as_array_mut() {
            reasons.push(serde_json::json!(format!(
                "the center left this member's dialogs out: the drill-down answer holds at most \
                 {MAX_DIALOGS_BYTES} bytes of them; ask this member alone"
            )));
        } else {
            answer["incomplete"] = serde_json::json!([format!(
                "the center left this member's dialogs out: the drill-down answer holds at most \
                 {MAX_DIALOGS_BYTES} bytes of them; ask this member alone"
            )]);
        }
        cut_members.push(one.member.clone());
    }
    let count = |status: MemberStatus| asked.iter().filter(|a| a.status == status).count();
    let found: usize = asked
        .iter()
        .filter_map(|a| a.answer.as_ref()?["dialogs"].as_array().map(Vec::len))
        .sum();
    let partial = asked.iter().any(|a| !a.whole());
    serde_json::json!({
        "schema_version": DIALOGS_SCHEMA_VERSION,
        "from": secs(query.after),
        "to": secs(query.before),
        "call_id": query.call_id,
        "filter": query.filter,
        "limit": query.limit,
        "asked": asked.len(),
        "answered": count(MemberStatus::Answered),
        "aged_out": count(MemberStatus::AgedOut),
        "unreachable": count(MemberStatus::Unreachable),
        "pending": count(MemberStatus::Pending),
        "timed_out": count(MemberStatus::TimedOut),
        "dialogs_found": found,
        "partial": partial,
        "members": asked,
    })
}

/// One drill-down, as the audit record keeps it: who asked for what, of
/// whom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    /// When the center received the question.
    pub at: DateTime<Utc>,
    /// The id of the asker's token, when it has one.
    pub asker: Option<String>,
    /// The address the question came from.
    pub peer: String,
    /// The Call-ID asked for.
    pub call_id: Option<String>,
    /// The filter asked with.
    pub filter: Option<String>,
    /// The window's start.
    pub after: DateTime<Utc>,
    /// The window's end.
    pub before: DateTime<Utc>,
    /// The members asked.
    pub members: Vec<String>,
}

/// The audit file of the store at `store`.
#[must_use]
pub fn audit_path_for(store: &Path) -> PathBuf {
    let mut name = store.as_os_str().to_os_string();
    name.push(".audit");
    PathBuf::from(name)
}

/// The center's sealed audit record of drill-downs, appended before the
/// members are asked and kept `--audit-retention-days`.
pub struct Audit {
    /// The file.
    log: AppendLog,
    /// When each record held was written, oldest first.
    held: Vec<DateTime<Utc>>,
}

impl std::fmt::Debug for Audit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Audit")
            .field("path", &self.log.path())
            .field("records", &self.held.len())
            .finish_non_exhaustive()
    }
}

impl Audit {
    /// Open the audit file at `path`, creating it when absent, written again
    /// under a new data key without the records older than `days` at
    /// `now`.
    ///
    /// # Errors
    ///
    /// The file cannot be read or written, other users can read it, or the
    /// sealed layer refuses it. The message names the file and the layer.
    pub fn open(
        path: &Path,
        keys: Arc<Keys>,
        now: DateTime<Utc>,
        days: u32,
    ) -> Result<Self, String> {
        let shown = path.display();
        let lines = match std::fs::read(path) {
            Ok(bytes) => {
                check_private(path)?;
                let log =
                    sipnab_common::seal::open_log(&bytes, &keys, Kind::Audit).map_err(|e| {
                        let hint = match e {
                            sipnab_common::seal::SealError::KeyNotLoaded(_) => {
                                "; give that key's file with --store-old-key-file"
                            }
                            _ => "",
                        };
                        format!("the audit record '{shown}': sealed layer: the file {e}{hint}")
                    })?;
                log.records
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("the audit record '{shown}': {e}")),
        };
        let records = parse(&shown.to_string(), &lines)?;
        let cutoff = now - chrono::Duration::days(i64::from(days));
        let first = records.partition_point(|(at, _)| *at < cutoff);
        let log = AppendLog::create(
            path,
            keys,
            Kind::Audit,
            lines[first..].iter().cloned().map(Ok),
        )
        .map_err(|e| format!("the audit record '{shown}': {e}"))?;
        Ok(Self {
            log,
            held: records[first..].iter().map(|(at, _)| *at).collect(),
        })
    }

    /// Append `record` and wait until it is on disk.
    ///
    /// # Errors
    ///
    /// The record cannot be sealed, or the file cannot be written or
    /// synced.
    pub fn append(&mut self, record: &AuditRecord) -> std::io::Result<()> {
        let line = serde_json::to_vec(record).map_err(std::io::Error::other)?;
        self.log.append(&[line])?;
        self.held.push(record.at);
        Ok(())
    }

    /// Remove the records older than `days` at `now`, when there are any.
    /// Returns how many went.
    ///
    /// # Errors
    ///
    /// The file cannot be read or rewritten.
    pub fn trim(&mut self, now: DateTime<Utc>, days: u32) -> Result<usize, String> {
        let cutoff = now - chrono::Duration::days(i64::from(days));
        let gone = self.held.partition_point(|at| *at < cutoff);
        if gone == 0 {
            return Ok(0);
        }
        let mut lines = self
            .log
            .held_lines()
            .map_err(|e| format!("the audit record '{}': {e}", self.log.path().display()))?;
        lines.drain(..gone);
        self.log
            .rewrite(lines.into_iter().map(Ok))
            .map_err(|e| format!("the audit record '{}': {e}", self.log.path().display()))?;
        self.held.drain(..gone);
        Ok(gone)
    }

    /// The records written from `from` (included) to `to` (not included),
    /// newest first, at most `limit`, and whether more were left out.
    ///
    /// # Errors
    ///
    /// The file cannot be read or a record does not parse.
    pub fn rows(
        &self,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        readable: &crate::auth::MemberScope,
        limit: usize,
    ) -> Result<(Vec<serde_json::Value>, bool), String> {
        let shown = self.log.path().display().to_string();
        let lines = self
            .log
            .held_lines()
            .map_err(|e| format!("the audit record '{shown}': {e}"))?;
        let mut rows: Vec<serde_json::Value> = parse(&shown, &lines)?
            .into_iter()
            .filter(|(at, _)| from.is_none_or(|f| *at >= f) && to.is_none_or(|t| *at < t))
            .filter_map(|(_, record)| in_reach(record, readable))
            .collect();
        rows.reverse();
        let more = rows.len() > limit;
        rows.truncate(limit);
        Ok((rows, more))
    }

    /// How many records the file holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Whether the file holds no record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

/// `record` with the members `readable` reaches only, or `None` when it
/// reaches none of them.
fn in_reach(
    mut record: serde_json::Value,
    readable: &crate::auth::MemberScope,
) -> Option<serde_json::Value> {
    if !readable.is_every()
        && let Some(members) = record["members"].as_array_mut()
    {
        members.retain(|m| m.as_str().is_some_and(|m| readable.admits(m)));
        if members.is_empty() {
            return None;
        }
    }
    Some(record)
}

/// The files the system's name lookup reads, for a sandbox that must let a
/// pull resolve a member's host. `resolv_conf` is often a link to a file
/// that its owner replaces whenever the network changes, so when it leads
/// out of its directory the directory it leads to is listed too.
#[must_use]
pub fn resolver_paths(resolv_conf: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = ["hosts", "nsswitch.conf", "host.conf", "gai.conf"]
        .iter()
        .map(|name| resolv_conf.with_file_name(name))
        .collect();
    paths.push(resolv_conf.to_path_buf());
    let real = std::fs::canonicalize(resolv_conf).ok();
    let real_dir = real.as_deref().and_then(Path::parent);
    let own_dir = resolv_conf
        .parent()
        .and_then(|dir| std::fs::canonicalize(dir).ok());
    if let Some(dir) = real_dir
        && own_dir.as_deref() != Some(dir)
    {
        paths.push(dir.to_path_buf());
    }
    paths
}

/// The audit records the lines `lines` of the file shown as `shown` spell,
/// each with when it was written. A record is passed on as it was sealed.
fn parse(
    shown: &str,
    lines: &[Vec<u8>],
) -> Result<Vec<(DateTime<Utc>, serde_json::Value)>, String> {
    let mut records = Vec::with_capacity(lines.len());
    for (index, line) in lines.iter().enumerate() {
        let read = serde_json::from_slice(line)
            .map_err(|e| e.to_string())
            .and_then(|record: serde_json::Value| {
                let at = record["at"].as_str().ok_or("it has no time")?;
                let at = DateTime::parse_from_rfc3339(at).map_err(|e| e.to_string())?;
                Ok((at.with_timezone(&Utc), record))
            });
        records.push(read.map_err(|e: String| {
            format!(
                "the audit record '{shown}': sealed layer: record {} is not an audit record: {e}",
                index + 1
            )
        })?);
    }
    Ok(records)
}

/// Refuse an audit file another user can read or write.
fn check_private(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("the audit record '{}': {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "the audit record '{}' can be read or written by other users (mode {:04o}); \
                 chmod 600 it",
                path.display(),
                mode & 0o7777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn at(text: &str) -> Result<DateTime<Utc>, Box<dyn std::error::Error>> {
        Ok(DateTime::parse_from_rfc3339(text)?.with_timezone(&Utc))
    }

    fn query() -> Result<DrillQuery, String> {
        DrillQuery::new(
            Some("c@x"),
            None,
            Some("2026-12-19T10:00:00Z"),
            Some("2026-12-19T11:00:00Z"),
            None,
        )
    }

    fn drill_answer(status: &str, complete: bool, dialogs: usize) -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "status": status,
            "holds": {"memory_since": "2026-12-19T00:00:00Z"},
            "dialogs": (0..dialogs).map(|n| serde_json::json!({"call_id": format!("c{n}")})).collect::<Vec<_>>(),
            "matched": dialogs,
            "complete": complete,
        })
    }

    fn settings(dir: Option<&Path>) -> DrillSettings {
        DrillSettings {
            token_dir: dir.map(Path::to_path_buf),
            ca_file: None,
            timeout: Duration::from_secs(1),
            max_members: DEFAULT_MAX_MEMBERS,
            allow_loopback: true,
            allow_http: true,
            ask_ttl: Duration::from_secs(super::super::fleet_asks::DEFAULT_ASK_TTL_SECS),
        }
    }

    #[test]
    fn success_an_answer_lists_every_member_and_is_whole_when_each_is() -> TestResult {
        let asked = vec![
            Asked::answered("a", drill_answer("answered", true, 1))?,
            Asked::answered("b", drill_answer("aged_out", true, 0))?,
        ];
        let got = assemble(&query()?, asked);
        assert_eq!(got["partial"], false, "{got}");
        assert_eq!(
            (
                got["answered"].as_u64(),
                got["aged_out"].as_u64(),
                got["dialogs_found"].as_u64()
            ),
            (Some(1), Some(1), Some(1)),
            "{got}"
        );
        Ok(())
    }

    #[test]
    fn failure_an_unreachable_member_makes_the_answer_partial() -> TestResult {
        let asked = vec![
            Asked::answered("a", drill_answer("answered", true, 1))?,
            Asked::unreachable("b", "silent"),
        ];
        let got = assemble(&query()?, asked);
        assert_eq!(got["partial"], true, "{got}");
        assert_eq!(got["members"][1]["status"], "unreachable", "{got}");
        assert_eq!(got["members"][1]["error"], "silent", "{got}");
        Ok(())
    }

    #[test]
    fn failure_an_incomplete_member_answer_makes_the_answer_partial() -> TestResult {
        let got = assemble(
            &query()?,
            vec![Asked::answered("a", drill_answer("answered", false, 0))?],
        );
        assert_eq!(got["partial"], true, "{got}");
        Ok(())
    }

    #[test]
    fn failure_an_answer_of_another_schema_or_status_is_refused() {
        let mut other = drill_answer("answered", true, 0);
        other["schema_version"] = serde_json::json!(2);
        assert!(Asked::answered("a", other).is_err(), "schema 2");
        assert!(
            Asked::answered("a", drill_answer("pending", true, 0)).is_err(),
            "a status the member never sends"
        );
        assert!(
            Asked::answered(
                "a",
                serde_json::json!({"schema_version": 1, "status": "answered"})
            )
            .is_err(),
            "no dialogs"
        );
    }

    #[test]
    fn edge_dialogs_past_the_budget_are_left_out_and_said() -> TestResult {
        let big = "x".repeat(MAX_DIALOGS_BYTES / 2 + 1);
        let mut first = drill_answer("answered", true, 0);
        first["dialogs"] = serde_json::json!([{ "pad": big }]);
        let second = first.clone();
        let got = assemble(
            &query()?,
            vec![Asked::answered("a", first)?, Asked::answered("b", second)?],
        );
        assert_eq!(
            got["members"][0]["answer"]["dialogs"]
                .as_array()
                .map(Vec::len),
            Some(1),
            "the first member's one dialog fits the budget"
        );
        assert_eq!(
            got["members"][1]["answer"]["dialogs"]
                .as_array()
                .map(Vec::len),
            Some(0),
            "the second member's dialog is past the budget and left out"
        );
        assert_eq!(
            got["partial"], true,
            "and the answer says it is partial: {got}"
        );
        Ok(())
    }

    #[test]
    fn success_members_are_named_or_all_and_bounded() -> TestResult {
        let known = vec!["a".to_string(), "b".to_string()];
        assert_eq!(members_to_ask(None, &known, 5)?, known, "all");
        assert_eq!(members_to_ask(Some("b"), &known, 5)?, ["b"], "named");
        assert!(
            members_to_ask(None, &known, 1).is_err_and(|e| e.contains("at most 1")),
            "past the fan-out cap"
        );
        assert!(members_to_ask(Some("a,a"), &known, 5).is_err(), "twice");
        assert!(
            members_to_ask(Some("a,../x"), &known, 5).is_err(),
            "not an id"
        );
        assert!(members_to_ask(Some(""), &known, 5).is_err(), "empty");
        Ok(())
    }

    #[test]
    fn success_reach_follows_the_last_pull() -> TestResult {
        let center = DrillCenter::new(settings(None));
        let t1 = at("2026-12-19T10:00:00Z")?;
        let t2 = at("2026-12-19T10:01:00Z")?;
        let state = |c: &DrillCenter| {
            let members = c.members.lock();
            members
                .get("a")
                .map(|known| known.reach.clone())
                .unwrap_or_default()
        };
        assert_eq!(
            state(&center).reach(false, Ok(()), false),
            Reach::Untried,
            "never asked"
        );
        center.note_pull("a", t1, Ok(()));
        assert_eq!(
            state(&center).reach(false, Ok(()), false),
            Reach::Direct,
            "answered"
        );
        center.note_pull("a", t2, Err("connection refused"));
        assert_eq!(
            state(&center).reach(false, Ok(()), false),
            Reach::Unreachable,
            "then failed"
        );
        assert_eq!(
            state(&center).reach(true, Ok(()), false),
            Reach::Unreachable,
            "silent"
        );
        assert_eq!(
            state(&center).reach(false, Err("no url"), false),
            Reach::Unreachable,
            "no path"
        );
        assert_eq!(
            state(&center).reach(false, Err("no url"), true),
            Reach::Relayed,
            "no path, but it checks in for asks"
        );
        assert_eq!(
            state(&center).reach(true, Err("no url"), true),
            Reach::Unreachable,
            "silent, whatever it did before"
        );
        Ok(())
    }

    #[test]
    fn edge_an_older_heartbeat_does_not_replace_a_newer_report() -> TestResult {
        let center = DrillCenter::new(settings(None));
        let report = |url: &str| DrillReport {
            advertise_url: Some(url.to_string()),
            holds: None,
        };
        center.note_report("a", at("2026-12-19T10:01:00Z")?, report("https://new:1"));
        center.note_report("a", at("2026-12-19T10:00:00Z")?, report("https://old:1"));
        assert_eq!(
            center.report("a").and_then(|r| r.advertise_url).as_deref(),
            Some("https://new:1"),
            "a replayed heartbeat names an old URL"
        );
        Ok(())
    }

    /// Write `text` to `path` with mode 0600.
    fn private(path: &Path, text: &str) -> TestResult {
        std::fs::write(path, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    #[test]
    fn failure_a_member_without_a_token_or_pinned_url_has_no_path() -> TestResult {
        let dir = tempfile::tempdir()?;
        let center = DrillCenter::new(settings(Some(dir.path())));
        assert!(
            center
                .path("a")
                .is_err_and(|e| e.contains("a.token is missing")),
            "no token file"
        );
        private(&dir.path().join("a.token"), "t")?;
        assert!(
            center.path("a").is_err_and(|e| e.contains("pins no URL")),
            "no URL file: an advertised URL alone is never pulled"
        );
        center.note_report(
            "a",
            at("2026-12-19T10:00:00Z")?,
            DrillReport {
                advertise_url: Some("https://edge-a:8443".to_string()),
                holds: None,
            },
        );
        assert!(
            center.path("a").is_err_and(|e| e.contains("pins no URL")),
            "still no URL file after the member advertised one"
        );
        private(&dir.path().join("a.url"), "https://edge-a:8443\n")?;
        assert_eq!(
            center.path("a")?,
            "https://edge-a:8443",
            "pinned and advertised agree"
        );
        center.note_report(
            "a",
            at("2026-12-19T10:01:00Z")?,
            DrillReport {
                advertise_url: Some("https://attacker.example:8443".to_string()),
                holds: None,
            },
        );
        assert!(
            center
                .path("a")
                .is_err_and(|e| e.contains("pulls only the pinned URL")),
            "a member that advertises another URL is not pulled"
        );
        center.note_report(
            "a",
            at("2026-12-19T10:02:00Z")?,
            DrillReport {
                advertise_url: None,
                holds: None,
            },
        );
        assert_eq!(
            center.path("a")?,
            "https://edge-a:8443",
            "pinned, nothing advertised"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                dir.path().join("a.url"),
                std::fs::Permissions::from_mode(0o666),
            )?;
            assert!(
                center
                    .path("a")
                    .is_err_and(|e| e.contains("writable by other users")),
                "a URL file another user can change is refused"
            );
        }
        let none = DrillCenter::new(settings(None));
        none.note_report(
            "a",
            at("2026-12-19T10:00:00Z")?,
            DrillReport {
                advertise_url: Some("https://edge-a:8443".to_string()),
                holds: None,
            },
        );
        assert!(
            none.path("a")
                .is_err_and(|e| e.contains("--drill-token-dir")),
            "no token directory"
        );
        Ok(())
    }

    #[test]
    fn failure_a_pull_sends_no_token_over_plain_http_off_loopback() -> TestResult {
        let dir = tempfile::tempdir()?;
        let token = dir.path().join("a.token");
        let got = pull(
            &settings(Some(dir.path())),
            "a",
            "http://192.0.2.10:8080",
            &token,
            &query()?,
            Duration::from_secs(1),
        );
        assert!(
            got.is_err_and(|e| e.contains("not loopback")),
            "refused before any read"
        );
        Ok(())
    }

    #[test]
    fn failure_a_pull_refuses_link_local_and_unallowed_loopback_addresses() -> TestResult {
        let dir = tempfile::tempdir()?;
        let token = dir.path().join("a.token");
        let strict = DrillSettings {
            allow_loopback: false,
            ..settings(Some(dir.path()))
        };
        for (url, why) in [
            ("https://169.254.169.254:443", "link-local"),
            ("https://[fe80::1]:443", "link-local"),
            ("https://0.0.0.0:443", "link-local"),
            ("https://[::ffff:169.254.1.1]:443", "link-local"),
            ("https://127.0.0.1:443", "--drill-allow-loopback"),
            ("http://127.0.0.1:8080", "--drill-allow-loopback"),
        ] {
            let got = pull(&strict, "a", url, &token, &query()?, Duration::from_secs(1));
            assert!(
                got.as_ref().is_err_and(|e| e.contains(why)),
                "{url} is refused before any token is read: {got:?}"
            );
        }
        for (url, why) in [
            ("https://169.254.169.254:443", "link-local"),
            ("https://[fd00:ec2::254]:443", "metadata service"),
            ("https://100.100.100.200:443", "metadata service"),
            ("https://[::ffff:168.63.129.16]:443", "metadata service"),
            ("https://192.0.0.192:443", "metadata service"),
        ] {
            let got = pull(
                &settings(Some(dir.path())),
                "a",
                url,
                &token,
                &query()?,
                Duration::from_secs(1),
            );
            assert!(
                got.as_ref().is_err_and(|e| e.contains(why)),
                "--drill-allow-loopback does not allow {url}: {got:?}"
            );
        }
        Ok(())
    }

    /// A member that sends its answer a byte at a time, each well within
    /// the timeout, does not hold a pull past it.
    #[test]
    fn failure_a_member_that_drips_its_answer_is_cut_at_the_timeout() -> TestResult {
        use std::io::Write as _;
        let dir = tempfile::tempdir()?;
        let token = dir.path().join("a.token");
        let key: Vec<u8> = "fleet-drill-unit".bytes().cycle().take(32).collect();
        private(
            &token,
            &crate::auth::mint(
                &key,
                "center",
                Utc::now().timestamp() + 3600,
                "api",
                crate::auth::SCOPE_FLEET_DRILL,
            ),
        )?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}", listener.local_addr()?);
        let drip = std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            // A minute of it, unless the center hangs up first.
            for _ in 0..600 {
                if sock.write_all(b"x").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let began = std::time::Instant::now();
        let got = pull(
            &settings(Some(dir.path())),
            "a",
            &url,
            &token,
            &query()?,
            Duration::from_secs(1),
        );
        let took = began.elapsed();
        assert!(
            got.as_ref().is_err_and(|e| e.contains("time allowed")),
            "the pull says it ran out of time: {got:?}"
        );
        assert!(
            took < Duration::from_secs(30),
            "the pull ends by its timeout of 1 s, not when the member stops: {took:?}"
        );
        drip.join().map_err(|_| "the member's thread")?;
        Ok(())
    }

    #[test]
    fn failure_the_center_sends_only_a_short_lived_fleet_drill_token() {
        let now = Utc::now();
        let key: Vec<u8> = "fleet-drill-unit".bytes().cycle().take(32).collect();
        let mint = |scope: &str, secs: i64| {
            crate::auth::mint(&key, "center", now.timestamp() + secs, "api", scope)
        };
        assert!(
            check_drill_token(&mint(crate::auth::SCOPE_FLEET_DRILL, 86_400), now).is_ok(),
            "a day-long fleet-drill token is sent"
        );
        for (token, why) in [
            (mint(crate::auth::SCOPE_FULL, 86_400), "scope full"),
            (mint(crate::auth::SCOPE_ADMIN, 86_400), "scope admin"),
            (mint(crate::auth::SCOPE_FLEET_DRILL, -1), "expired"),
            (
                mint(crate::auth::SCOPE_FLEET_DRILL, 32 * 86_400),
                "past the 31",
            ),
            ("not-a-token".to_string(), "signed sipnab token"),
        ] {
            assert!(
                check_drill_token(&token, now).is_err_and(|e| e.contains(why)),
                "refused: {why}"
            );
        }
    }

    #[test]
    fn edge_drill_downs_are_bounded_at_once_and_one_per_token() -> TestResult {
        let center = Arc::new(DrillCenter::new(settings(None)));
        let first = center.begin("reader-0")?;
        assert!(
            center
                .begin("reader-0")
                .is_err_and(|e| e.contains("by this token")),
            "one at a time per token"
        );
        let mut held = Vec::new();
        for i in 1..MAX_DRILLS_AT_ONCE {
            held.push(center.begin(&format!("reader-{i}"))?);
        }
        assert!(
            center
                .begin("reader-x")
                .is_err_and(|e| e.contains("at once")),
            "no more than MAX_DRILLS_AT_ONCE"
        );
        drop(first);
        assert!(
            center.begin("reader-x").is_ok(),
            "a finished drill-down frees its place"
        );
        drop(held);
        Ok(())
    }

    #[test]
    fn failure_a_report_with_a_bad_url_is_refused() {
        for url in ["ftp://x", "http://192.0.2.10:8080", "https://u:p@x"] {
            let report = DrillReport {
                advertise_url: Some(url.to_string()),
                holds: None,
            };
            assert!(report.check().is_err(), "{url}");
        }
    }

    #[test]
    fn success_a_pulled_answer_is_read_and_a_large_one_refused() -> TestResult {
        let body = serde_json::to_vec(&drill_answer("answered", true, 0))?;
        let mut wire =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        wire.extend(&body);
        let got = read_pulled(&mut std::io::BufReader::new(&wire[..]))?;
        assert!(matches!(got, Pulled::Answer(_)), "{got:?}");
        let refused = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nnope";
        assert_eq!(
            read_pulled(&mut std::io::BufReader::new(&refused[..]))?,
            Pulled::Refused(401, "nope".to_string()),
            "a status"
        );
        let n = super::super::fleet_drill::MAX_ANSWER_BYTES + 1;
        let mut big = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes();
        big.extend(std::iter::repeat_n(b' ', n));
        assert!(
            read_pulled(&mut std::io::BufReader::new(&big[..]))
                .is_err_and(|e| e.contains("larger than")),
            "past the body limit"
        );
        Ok(())
    }

    fn keys(byte: u8) -> Arc<Keys> {
        Arc::new(Keys::new(
            sipnab_common::seal::MasterKey::from_bytes([byte; 32]),
            Vec::new(),
        ))
    }

    fn record(when: DateTime<Utc>) -> AuditRecord {
        AuditRecord {
            at: when,
            asker: Some("ops".to_string()),
            peer: "127.0.0.1".to_string(),
            call_id: Some("c@x".to_string()),
            filter: None,
            after: when,
            before: when,
            members: vec!["a".to_string()],
        }
    }

    #[test]
    fn success_the_audit_keeps_records_sealed_across_a_restart() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = audit_path_for(&dir.path().join("center.store"));
        let now = Utc::now();
        let mut audit = Audit::open(&path, keys(1), now, 365)?;
        audit.append(&record(now))?;
        audit.append(&record(now + chrono::Duration::seconds(1)))?;
        drop(audit);
        let bytes = std::fs::read(&path)?;
        assert!(
            !bytes.windows(3).any(|w| w == b"c@x") && !bytes.windows(3).any(|w| w == b"ops"),
            "no Call-ID or asker in clear"
        );
        let again = Audit::open(&path, keys(1), now, 365)?;
        let (rows, more) = again.rows(None, None, &every(), 10)?;
        assert_eq!(rows.len(), 2, "both kept");
        assert!(!more, "none left out");
        assert_eq!(
            rows,
            [
                serde_json::json!(record(now + chrono::Duration::seconds(1))),
                serde_json::json!(record(now))
            ],
            "newest first, each as it was written"
        );
        Ok(())
    }

    /// The reach of a token without a `members` claim.
    fn every() -> crate::auth::MemberScope {
        crate::auth::MemberScope::default()
    }

    /// A reader sees the members in its reach only: a record that names
    /// others too without them, and none of a drill-down that asked no
    /// member in reach. The limit counts what it sees.
    #[test]
    fn failure_audit_rows_name_no_member_out_of_reach() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = audit_path_for(&dir.path().join("center.store"));
        let now = Utc::now();
        let mut audit = Audit::open(&path, keys(1), now, 365)?;
        for members in [vec!["edge-a", "west-a"], vec!["west-a"], vec!["west-b"]] {
            audit.append(&AuditRecord {
                members: members.into_iter().map(str::to_string).collect(),
                ..record(now)
            })?;
        }
        let east = crate::auth::MemberScope::of(vec!["edge-*".to_string()]);
        let (rows, more) = audit.rows(None, None, &east, 1)?;
        assert!(!more, "the two records out of reach are not counted");
        assert_eq!(rows.len(), 1, "one drill-down asked a member in reach");
        assert_eq!(
            rows[0]["members"],
            serde_json::json!(["edge-a"]),
            "without the member out of reach"
        );
        Ok(())
    }

    /// The resolver's files are listed, and the directory a linked
    /// `resolv.conf` leads to, not the one a plain file is in.
    #[cfg(unix)]
    #[test]
    fn success_the_resolver_paths_follow_a_linked_resolv_conf() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (etc, run) = (dir.path().join("etc"), dir.path().join("run"));
        std::fs::create_dir(&etc)?;
        std::fs::create_dir(&run)?;
        let conf = etc.join("resolv.conf");
        std::fs::write(&conf, "")?;
        let plain = resolver_paths(&conf);
        assert!(
            plain.contains(&conf) && plain.contains(&etc.join("hosts")),
            "the files themselves: {plain:?}"
        );
        assert!(!plain.contains(&etc), "never all of its directory");
        std::fs::remove_file(&conf)?;
        std::fs::write(run.join("stub.conf"), "")?;
        std::os::unix::fs::symlink(run.join("stub.conf"), &conf)?;
        let linked = resolver_paths(&conf);
        let run = std::fs::canonicalize(&run)?;
        assert!(
            linked.contains(&run) && !linked.contains(&etc),
            "the directory the link leads to: {linked:?}"
        );
        Ok(())
    }

    #[test]
    fn failure_an_audit_under_another_key_is_refused() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = audit_path_for(&dir.path().join("center.store"));
        let now = Utc::now();
        Audit::open(&path, keys(1), now, 365)?.append(&record(now))?;
        assert!(
            Audit::open(&path, keys(2), now, 365)
                .is_err_and(|e| e.contains("sealed layer") && e.contains("--store-old-key-file")),
            "a wrong key names the layer and the flag for the old key"
        );
        Ok(())
    }

    #[test]
    fn edge_retention_removes_only_records_past_it() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = audit_path_for(&dir.path().join("center.store"));
        let now = Utc::now();
        let mut audit = Audit::open(&path, keys(1), now, 365)?;
        audit.append(&record(now - chrono::Duration::days(400)))?;
        audit.append(&record(now - chrono::Duration::days(10)))?;
        assert_eq!(audit.trim(now, 365)?, 1, "the one past a year");
        assert_eq!(audit.trim(now, 365)?, 0, "nothing more");
        assert_eq!(audit.len(), 1, "one left");
        let reopened = Audit::open(&path, keys(1), now, 7)?;
        assert!(
            reopened.is_empty(),
            "a shorter retention at start removes the rest"
        );
        Ok(())
    }

    #[test]
    fn edge_audit_rows_honor_the_window_and_the_limit() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = audit_path_for(&dir.path().join("center.store"));
        let now = Utc::now();
        let mut audit = Audit::open(&path, keys(1), now, 365)?;
        for n in 0..5 {
            audit.append(&record(now - chrono::Duration::minutes(n)))?;
        }
        let (rows, more) = audit.rows(None, None, &every(), 2)?;
        assert!(rows.len() == 2 && more, "cut at the limit and said");
        let (rows, _) = audit.rows(
            Some(now - chrono::Duration::seconds(90)),
            None,
            &every(),
            10,
        )?;
        assert_eq!(rows.len(), 2, "the two in the last 90 s");
        Ok(())
    }
}
