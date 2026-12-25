// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Relayed asks: a drill-down to a member the center cannot reach.
//!
//! A member behind NAT, or one that serves no REST API, cannot be pulled
//! ([`super::fleet_dialogs::pull`]). With `[fleet] answer_asks = true` it
//! holds `GET /v1/fleet/asks?wait=<s>` open at the center with its
//! `fleet-report` token. The center answers at once when an ask waits for
//! the member, and with no ask when `wait` runs out; the member answers
//! each ask with `POST /v1/fleet/answers`. The connection is the member's,
//! so nothing has to reach it.
//!
//! # Wire shape
//!
//! `GET /v1/fleet/asks` answers a JSON object, `{"asks":[...]}`, each ask
//! `{"id", "kind": "drill", "question", "expires_at"}`. A member reads the
//! asks of a kind it knows and ignores every other field and kind, so the
//! object can carry more (signed commands, in a later release) without a
//! new route. `POST /v1/fleet/answers` takes one answer,
//! `{"kind": "drill", "id", "answer"}`, or `{"kind": "drill", "id",
//! "refused"}` for a question the member would not answer.
//!
//! # Bounds
//!
//! A member's queue holds at most [`MAX_ASKS_PER_MEMBER`] asks; an ask
//! lives `--ask-ttl-secs` (default [`DEFAULT_ASK_TTL_SECS`]) and is then
//! `timed_out`. The center keeps at most [`MAX_KEPT_DRILLS`] drill-downs
//! with relayed asks for collection by `drill_id`, each until its asks'
//! life has passed twice.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::fleet_dialogs::Asked;
use super::fleet_drill::DrillQuery;

/// The route a member long-polls for its asks.
pub const ASKS_ROUTE: &str = "/v1/fleet/asks";

/// The route a member answers an ask on.
pub const ANSWERS_ROUTE: &str = "/v1/fleet/answers";

/// The kind of a drill-down ask and of its answer.
pub const KIND_DRILL: &str = "drill";

/// `--ask-ttl-secs` when unset: how long an ask waits for its answer.
pub const DEFAULT_ASK_TTL_SECS: u64 = 120;

/// The most `--ask-ttl-secs` accepts.
pub const MAX_ASK_TTL_SECS: u64 = 600;

/// The most asks that wait for one member.
pub const MAX_ASKS_PER_MEMBER: usize = 8;

/// The `wait` a member holds `GET /v1/fleet/asks` open for.
pub const DEFAULT_ASK_WAIT_SECS: u64 = 25;

/// The most `wait` the center holds a check-in open for.
pub const MAX_ASK_WAIT_SECS: u64 = 60;

/// The drill-downs with relayed asks the center keeps for collection.
pub const MAX_KEPT_DRILLS: usize = 64;

/// The most check-ins one member holds open at once: one, and one more
/// while a restarted member's old connection ends.
pub const MAX_CHECK_INS_PER_MEMBER: usize = 2;

/// How long after its last check-in a member still counts as checking in:
/// the longest wait and time to come back.
const CHECK_IN_GRACE: Duration = Duration::from_secs(MAX_ASK_WAIT_SECS + 15);

/// One ask, as `GET /v1/fleet/asks` lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ask {
    /// The ask's id, which its answer names.
    pub id: String,
    /// [`KIND_DRILL`].
    pub kind: String,
    /// The question.
    pub question: DrillQuery,
    /// When the center stops waiting for the answer.
    pub expires_at: DateTime<Utc>,
}

/// One answer, as `POST /v1/fleet/answers` takes it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Answer {
    /// [`KIND_DRILL`].
    pub kind: String,
    /// The id of the ask answered.
    pub id: String,
    /// The member's drill answer ([`super::fleet_drill::DrillAnswer`]).
    #[serde(default)]
    pub answer: Option<serde_json::Value>,
    /// Why the member did not answer the question.
    #[serde(default)]
    pub refused: Option<String>,
}

/// An ask that waits for its member to check in.
#[derive(Debug)]
struct Queued {
    /// The ask.
    ask: Ask,
    /// The drill-down it belongs to.
    drill: String,
    /// When it is past its life.
    expires: Instant,
}

/// One member's asks and check-ins.
#[derive(Debug, Default)]
struct MemberSlot {
    /// Asks not yet handed to a check-in, oldest first.
    queue: VecDeque<Queued>,
    /// Wakes a check-in when an ask arrives.
    wake: Arc<tokio::sync::Notify>,
    /// Check-ins open now.
    open: usize,
    /// When the last check-in ended.
    last: Option<Instant>,
}

/// An ask handed out or waiting, until it is answered or past its life.
#[derive(Debug)]
struct Outstanding {
    /// The ask's id.
    id: String,
    /// The member asked.
    member: String,
    /// The drill-down it belongs to.
    drill: String,
    /// When it is past its life.
    expires: Instant,
}

/// A drill-down with relayed asks, kept for collection by its id.
#[derive(Debug)]
struct KeptDrill {
    /// Its id.
    id: String,
    /// The token id of the asker, which alone may collect it.
    asker: String,
    /// The question.
    query: DrillQuery,
    /// The members pulled directly, once their pulls ended.
    direct: Vec<Asked>,
    /// The members asked through the relay.
    relayed: Vec<Asked>,
    /// When the center forgets it.
    forget: Instant,
    /// Wakes a collector when an answer arrives.
    wake: Arc<tokio::sync::Notify>,
}

impl KeptDrill {
    /// Keep `asked` as what is known of its member, and wake a collector.
    fn note(&mut self, asked: Asked) {
        match self.relayed.iter_mut().find(|a| a.member == asked.member) {
            Some(known) => *known = asked,
            None => self.relayed.push(asked),
        }
        self.wake.notify_waiters();
    }
}

/// What the relay holds.
#[derive(Debug, Default)]
struct Inner {
    /// By member.
    members: HashMap<String, MemberSlot>,
    /// The asks out, in the order they were made.
    outstanding: Vec<Outstanding>,
    /// The drill-downs kept, oldest first, at most [`MAX_KEPT_DRILLS`].
    drills: Vec<KeptDrill>,
}

impl Inner {
    /// Drill-down `id`, when it is kept.
    fn drill(&mut self, id: &str) -> Option<&mut KeptDrill> {
        self.drills.iter_mut().find(|d| d.id == id)
    }
}

/// A drill-down's state as a collector sees it.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// The question.
    pub query: DrillQuery,
    /// Every member asked: those pulled directly, then those relayed.
    pub asked: Vec<Asked>,
    /// Whether a relayed member may still answer.
    pub pending: bool,
    /// Wakes when an answer arrives.
    pub wake: Arc<tokio::sync::Notify>,
}

/// Why an answer was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotTaken {
    /// No ask of that id waits for an answer from this member: it was
    /// never sent to it, was answered, or is past its life.
    Unknown,
}

/// The center's relay: each member's asks, the asks out, and the
/// drill-downs kept for collection.
#[derive(Debug)]
pub struct Relay {
    /// `--ask-ttl-secs`.
    ttl: Duration,
    /// Everything else, under one lock: no step awaits while holding it.
    inner: parking_lot::Mutex<Inner>,
}

/// A check-in's place: dropping it notes when the member last checked in.
#[derive(Debug)]
pub struct HeldCheckIn<'a> {
    /// The relay.
    relay: &'a Relay,
    /// The member.
    member: String,
    /// Wakes the check-in when an ask arrives.
    pub wake: Arc<tokio::sync::Notify>,
}

impl Drop for HeldCheckIn<'_> {
    fn drop(&mut self) {
        let mut inner = self.relay.inner.lock();
        if let Some(slot) = inner.members.get_mut(&self.member) {
            slot.open = slot.open.saturating_sub(1);
            slot.last = Some(Instant::now());
        }
    }
}

/// A fresh random id: 16 bytes in lowercase hex.
fn new_id() -> Result<String, String> {
    use std::fmt::Write as _;
    let bytes: [u8; 16] =
        crate::crypto::random().map_err(|_| "no random bytes for an ask id".to_string())?;
    Ok(bytes.iter().fold(String::with_capacity(32), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    }))
}

impl Relay {
    /// A relay whose asks live `ttl`.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: parking_lot::Mutex::default(),
        }
    }

    /// `--ask-ttl-secs`.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Whether `member` holds a check-in open now, or ended one within the
    /// longest wait and the time to come back.
    #[must_use]
    pub fn checks_in(&self, member: &str, now: Instant) -> bool {
        self.inner.lock().members.get(member).is_some_and(|slot| {
            slot.open > 0
                || slot
                    .last
                    .is_some_and(|last| now.saturating_duration_since(last) <= CHECK_IN_GRACE)
        })
    }

    /// Open a check-in for `member`.
    ///
    /// # Errors
    ///
    /// The member holds [`MAX_CHECK_INS_PER_MEMBER`] check-ins open.
    pub fn check_in(&self, member: &str) -> Result<HeldCheckIn<'_>, String> {
        let mut inner = self.inner.lock();
        let slot = inner.members.entry(member.to_string()).or_default();
        if slot.open >= MAX_CHECK_INS_PER_MEMBER {
            return Err(format!(
                "this member holds {MAX_CHECK_INS_PER_MEMBER} check-ins open already, the most \
                 the center keeps for one member"
            ));
        }
        slot.open += 1;
        Ok(HeldCheckIn {
            relay: self,
            member: member.to_string(),
            wake: Arc::clone(&slot.wake),
        })
    }

    /// The asks waiting for `member`, oldest first, handed out: each stays
    /// out until it is answered or past its life.
    #[must_use]
    pub fn take(&self, member: &str, now: Instant) -> Vec<Ask> {
        let mut inner = self.inner.lock();
        sweep(&mut inner, now);
        inner.members.get_mut(member).map_or_else(Vec::new, |slot| {
            slot.queue
                .drain(..)
                .filter(|q| q.expires > now)
                .map(|q| q.ask)
                .collect()
        })
    }

    /// Open a drill-down for relayed asks by `asker`; returns its id. Past
    /// [`MAX_KEPT_DRILLS`], the oldest kept is forgotten.
    ///
    /// # Errors
    ///
    /// The system gives no random bytes for the id.
    pub fn open(&self, asker: &str, query: &DrillQuery, now: Instant) -> Result<String, String> {
        let id = new_id()?;
        let mut inner = self.inner.lock();
        sweep(&mut inner, now);
        while inner.drills.len() >= MAX_KEPT_DRILLS {
            forget_drill(&mut inner, 0);
        }
        inner.drills.push(KeptDrill {
            id: id.clone(),
            asker: asker.to_string(),
            query: query.clone(),
            direct: Vec::new(),
            relayed: Vec::new(),
            forget: now + self.ttl * 2,
            wake: Arc::new(tokio::sync::Notify::new()),
        });
        Ok(id)
    }

    /// Queue an ask of drill-down `drill` for `member`; its pending place
    /// in the answer.
    ///
    /// # Errors
    ///
    /// The member's queue holds [`MAX_ASKS_PER_MEMBER`] asks, the
    /// drill-down is no longer kept, or there are no random bytes for the
    /// ask's id.
    pub fn ask(
        &self,
        drill: &str,
        member: &str,
        now: Instant,
        wall: DateTime<Utc>,
    ) -> Result<Asked, String> {
        let id = new_id()?;
        let mut inner = self.inner.lock();
        sweep(&mut inner, now);
        let query = inner
            .drill(drill)
            .map(|d| d.query.clone())
            .ok_or_else(|| "the center no longer keeps this drill-down".to_string())?;
        let slot = inner.members.entry(member.to_string()).or_default();
        if slot.queue.len() >= MAX_ASKS_PER_MEMBER {
            return Err(format!(
                "{MAX_ASKS_PER_MEMBER} asks wait for it already, the most the center queues for \
                 one member"
            ));
        }
        let expires = now + self.ttl;
        let expires_at =
            wall + chrono::Duration::from_std(self.ttl).unwrap_or(chrono::TimeDelta::zero());
        slot.queue.push_back(Queued {
            ask: Ask {
                id: id.clone(),
                kind: KIND_DRILL.to_string(),
                question: query,
                expires_at,
            },
            drill: drill.to_string(),
            expires,
        });
        slot.wake.notify_waiters();
        let pending = Asked::pending(member, &id);
        inner.outstanding.push(Outstanding {
            id,
            member: member.to_string(),
            drill: drill.to_string(),
            expires,
        });
        if let Some(kept) = inner.drill(drill) {
            kept.note(pending.clone());
        }
        Ok(pending)
    }

    /// Keep the members drill-down `drill` pulled directly.
    pub fn set_direct(&self, drill: &str, direct: Vec<Asked>) {
        if let Some(kept) = self.inner.lock().drill(drill) {
            kept.direct = direct;
        }
    }

    /// Whether an ask waits for an answer from `member`.
    #[must_use]
    pub fn waits_for(&self, member: &str, now: Instant) -> bool {
        let mut inner = self.inner.lock();
        sweep(&mut inner, now);
        inner.outstanding.iter().any(|out| out.member == member)
    }

    /// Take `member`'s answer to ask `id`: its drill answer, or why it
    /// refused the question. Returns the member's place in the answer.
    ///
    /// # Errors
    ///
    /// No ask of that id waits for an answer from `member`.
    pub fn answer(
        &self,
        member: &str,
        id: &str,
        got: Result<serde_json::Value, String>,
        now: Instant,
    ) -> Result<Asked, NotTaken> {
        let mut inner = self.inner.lock();
        sweep(&mut inner, now);
        let place = inner
            .outstanding
            .iter()
            .position(|out| out.id == id && out.member == member)
            .ok_or(NotTaken::Unknown)?;
        let out = inner.outstanding.remove(place);
        let asked = match got {
            Ok(answer) => Asked::answered(member, answer)
                .unwrap_or_else(|why| Asked::unreachable(member, &why)),
            Err(why) => Asked::unreachable(member, &format!("it refused the ask: {why}")),
        };
        if let Some(kept) = inner.drill(&out.drill) {
            kept.note(asked.clone());
        }
        Ok(asked)
    }

    /// Drill-down `drill` as `asker` may collect it, with each relayed ask
    /// past its life marked `timed_out`; `None` when the center does not
    /// keep it for this asker.
    #[must_use]
    pub fn snapshot(&self, drill: &str, asker: &str, now: Instant) -> Option<Snapshot> {
        let mut inner = self.inner.lock();
        sweep(&mut inner, now);
        let kept = inner.drill(drill).filter(|d| d.asker == asker)?;
        let mut asked = kept.direct.clone();
        asked.extend_from_slice(&kept.relayed);
        Some(Snapshot {
            query: kept.query.clone(),
            pending: kept.relayed.iter().any(Asked::is_pending),
            asked,
            wake: Arc::clone(&kept.wake),
        })
    }
}

/// Drop what is past its life: asks out past it become `timed_out` in
/// their drill-down, and drill-downs past their keep are forgotten.
fn sweep(inner: &mut Inner, now: Instant) {
    let mut at = 0;
    while let Some(out) = inner.outstanding.get(at) {
        if out.expires > now {
            at += 1;
            continue;
        }
        let out = inner.outstanding.remove(at);
        if let Some(kept) = inner.drill(&out.drill) {
            kept.note(Asked::timed_out(&out.member));
        }
    }
    for slot in inner.members.values_mut() {
        slot.queue.retain(|q| q.expires > now);
    }
    inner
        .members
        .retain(|_, slot| slot.open > 0 || !slot.queue.is_empty() || slot.last.is_some());
    while inner.drills.first().is_some_and(|d| d.forget <= now) {
        forget_drill(inner, 0);
    }
}

/// Forget the drill-down at `place` and its asks.
fn forget_drill(inner: &mut Inner, place: usize) {
    let gone = inner.drills.remove(place);
    inner.outstanding.retain(|out| out.drill != gone.id);
    for slot in inner.members.values_mut() {
        slot.queue.retain(|q| q.drill != gone.id);
    }
}

/// The most bytes of a check-in answer a member reads: the asks of a full
/// queue, each with a filter of the longest.
const MAX_ASKS_BYTES: usize = 256 * 1024;

/// The most bytes of the center's answer head, and of a refusal's body, a
/// member reads.
const MAX_HEAD_BYTES: usize = 16 * 1024;

/// How long a member gives the center to take one answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// A member's check-in for asks, on a thread of its own: it holds
/// `GET /v1/fleet/asks` open, answers each drill ask it is handed from the
/// dialogs it holds, and checks in again.
pub struct Asker {
    /// The center.
    pub url: super::https_client::Endpoint,
    /// The TLS configuration for the center, when its URL is `https://`.
    pub tls: Option<Arc<super::https_client::TlsClient>>,
    /// The member's `fleet-report` token, read again when its file changes.
    pub token: super::fleet_member::TokenCopy,
    /// The capture files a drill-down reads, with `[fleet] drill_history`.
    pub history: Option<super::fleet_drill::HistoryPlan>,
    /// The run's dialogs and streams.
    pub sources: super::fleet_member::Sources,
    /// The wait after a check-in that failed.
    pub backoff: Duration,
}

impl Asker {
    /// Start the check-in on a thread of its own.
    ///
    /// # Errors
    ///
    /// The thread cannot be started.
    pub fn spawn(self) -> std::io::Result<std::thread::JoinHandle<()>> {
        std::thread::Builder::new()
            .name("fleet-asks".to_string())
            .spawn(move || self.run())
    }

    /// Check in, answer, and check in again, for as long as the run lasts.
    /// A failure is logged once until the check-in works again.
    fn run(mut self) {
        let started = Utc::now()
            - chrono::Duration::from_std(self.sources.started.elapsed()).unwrap_or_default();
        let mut failing: Option<String> = None;
        loop {
            let token = self.token.current().to_string();
            match self.check_in(&token) {
                Ok(asks) => {
                    if failing.take().is_some() {
                        tracing::info!("fleet member: the check-in for asks works again");
                    }
                    for ask in asks {
                        self.answer_one(&ask, started, &token);
                    }
                }
                Err(why) => {
                    if failing.as_deref() != Some(why.as_str()) {
                        tracing::warn!(
                            "fleet member: the check-in for asks failed: {why}; it is tried \
                             again every {} s",
                            self.backoff.as_secs()
                        );
                        failing = Some(why);
                    }
                    std::thread::sleep(self.backoff);
                }
            }
        }
    }

    /// One check-in: the drill asks the center hands out.
    fn check_in(&self, token: &str) -> Result<Vec<Ask>, String> {
        // The center holds the check-in open for the wait: the read waits
        // that long and the time to answer.
        let timeout = Duration::from_secs(DEFAULT_ASK_WAIT_SECS + 15);
        let route = format!("{ASKS_ROUTE}?wait={DEFAULT_ASK_WAIT_SECS}");
        drill_asks(&self.request("GET", &route, token, &[], timeout)?)
    }

    /// Send the center `method` on `route` with `body`, and return the body
    /// of its `200`.
    ///
    /// # Errors
    ///
    /// The center could not be reached, answered another status, or
    /// answered more than [`MAX_ASKS_BYTES`]. No message quotes the token.
    fn request(
        &self,
        method: &str,
        route: &str,
        token: &str,
        body: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        use super::https_client::{read_body, read_head, read_quoted_body, status_of};
        let mut request = format!(
            "{method} {}{route} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
             User-Agent: {}\r\nAccept: application/json\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.url.target.trim_end_matches('/'),
            self.url.host_header(),
            super::https_client::USER_AGENT,
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        super::https_client::exchange(&self.url, timeout, self.tls.as_ref(), &request, |reader| {
            let head = read_head(reader, MAX_HEAD_BYTES, "the center's answer")?;
            let status = status_of(&head)?;
            if status != 200 {
                let (body, _) = read_quoted_body(reader, &head, MAX_HEAD_BYTES);
                let text: String = String::from_utf8_lossy(&body).chars().take(200).collect();
                return Err(format!(
                    "the center answered HTTP {status}: {}",
                    text.trim()
                ));
            }
            let (body, more) = read_body(reader, &head, MAX_ASKS_BYTES)?;
            if more {
                return Err(format!(
                    "the center's asks are larger than {MAX_ASKS_BYTES} bytes"
                ));
            }
            Ok(body)
        })
    }

    /// Answer `ask` from the dialogs the run holds and, with the fleet
    /// history, the capture files, and send the answer.
    fn answer_one(&self, ask: &Ask, started: DateTime<Utc>, token: &str) {
        let left = (ask.expires_at - Utc::now())
            .to_std()
            .unwrap_or(Duration::ZERO);
        let deadline = Instant::now() + left.min(super::fleet_drill::READ_DEADLINE);
        let got = ask.question.check().and_then(|()| {
            super::fleet_drill::answer(
                &ask.question,
                &super::fleet_drill::Memory {
                    dialogs: &self.sources.dialogs,
                    streams: &self.sources.streams,
                    started,
                },
                self.history.as_ref(),
                deadline,
            )
        });
        let body = answer_body(
            &ask.id,
            got.and_then(|answer| serde_json::to_vec(&answer).map_err(|e| e.to_string())),
        );
        if let Err(e) = self.request("POST", ANSWERS_ROUTE, token, &body, ANSWER_TIMEOUT) {
            tracing::warn!(
                "fleet member: the answer to ask {} did not reach the center: {e}",
                ask.id
            );
        }
    }
}

/// The body that answers ask `id` ([`Answer`]) with `answer`, JSON text put
/// in as it is, or with why the member refused the question.
fn answer_body(id: &str, answer: Result<Vec<u8>, String>) -> Vec<u8> {
    let id = serde_json::Value::from(id);
    let (key, value) = match answer {
        Ok(answer) => ("answer", answer),
        Err(why) => (
            "refused",
            serde_json::Value::from(why).to_string().into_bytes(),
        ),
    };
    let mut body = format!("{{\"kind\":\"{KIND_DRILL}\",\"id\":{id},\"{key}\":").into_bytes();
    body.extend_from_slice(&value);
    body.push(b'}');
    body
}

/// The drill asks of a `GET /v1/fleet/asks` answer body: every ask of kind
/// [`KIND_DRILL`]; other kinds and other fields are left alone.
///
/// # Errors
///
/// The body is not a JSON object, or a drill ask does not parse.
pub fn drill_asks(body: &[u8]) -> Result<Vec<Ask>, String> {
    let mut got: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(body)
        .map_err(|e| format!("the center's asks are not a JSON object: {e}"))?;
    // The other fields are left alone: a later center may add them.
    let asks = match got.remove("asks") {
        None => Vec::new(),
        Some(serde_json::Value::Array(asks)) => asks,
        Some(_) => return Err("the center's asks are not a JSON list".to_string()),
    };
    asks.into_iter()
        .filter(|ask| ask["kind"].as_str() == Some(KIND_DRILL))
        .map(|ask| {
            serde_json::from_value(ask)
                .map_err(|e| crate::json_error::problem(&e))
                .map_err(|e| format!("a drill ask: {e}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::fleet_dialogs::MemberStatus;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn query() -> Result<DrillQuery, String> {
        DrillQuery::new(
            Some("a@b"),
            None,
            Some("2026-12-19T10:00:00Z"),
            Some("2026-12-19T11:00:00Z"),
            None,
        )
    }

    fn drill_answer() -> serde_json::Value {
        serde_json::json!({
            "schema_version": crate::app::fleet_drill::DRILL_SCHEMA_VERSION,
            "status": "answered",
            "holds": {},
            "dialogs": [],
            "matched": 0,
            "complete": true,
        })
    }

    /// An ask reaches its member's check-in once, its answer lands in its
    /// drill-down, and the drill-down is no longer pending.
    #[test]
    fn success_an_ask_is_taken_once_and_its_answer_is_collected() -> TestResult {
        let relay = Relay::new(Duration::from_secs(120));
        let now = Instant::now();
        let drill = relay.open("ops", &query()?, now)?;
        let pending = relay.ask(&drill, "edge-a", now, Utc::now())?;
        assert_eq!(pending.status, MemberStatus::Pending, "{pending:?}");
        let asks = relay.take("edge-a", now);
        assert_eq!(asks.len(), 1, "the ask is handed out: {asks:?}");
        assert_eq!(asks[0].question, query()?, "the question travels whole");
        assert!(relay.take("edge-a", now).is_empty(), "handed out once");
        assert!(
            relay.take("edge-b", now).is_empty(),
            "another member sees none"
        );
        let snap = relay.snapshot(&drill, "ops", now).ok_or("kept")?;
        assert!(snap.pending, "unanswered: {snap:?}");
        let got = relay.answer("edge-a", &asks[0].id, Ok(drill_answer()), now);
        assert_eq!(
            got.map(|a| a.status),
            Ok(MemberStatus::Answered),
            "the answer is taken"
        );
        let snap = relay.snapshot(&drill, "ops", now).ok_or("kept")?;
        assert!(!snap.pending, "answered: {snap:?}");
        assert_eq!(snap.asked.len(), 1, "{snap:?}");
        assert_eq!(snap.asked[0].status, MemberStatus::Answered, "{snap:?}");
        Ok(())
    }

    /// An answer from another member, to an unknown id, or a second time
    /// is not taken; a drill-down is collected only by its asker.
    #[test]
    fn failure_an_answer_must_be_the_asked_members_and_once() -> TestResult {
        let relay = Relay::new(Duration::from_secs(120));
        let now = Instant::now();
        let drill = relay.open("ops", &query()?, now)?;
        let _ = relay.ask(&drill, "edge-a", now, Utc::now())?;
        let id = relay.take("edge-a", now).pop().ok_or("an ask")?.id;
        assert_eq!(
            relay.answer("edge-b", &id, Ok(drill_answer()), now),
            Err(NotTaken::Unknown),
            "another member cannot answer edge-a's ask"
        );
        assert_eq!(
            relay.answer("edge-a", "nope", Ok(drill_answer()), now),
            Err(NotTaken::Unknown),
            "an unknown id"
        );
        assert!(
            relay.answer("edge-a", &id, Err("busy".into()), now).is_ok(),
            "a refusal is an answer"
        );
        assert_eq!(
            relay.answer("edge-a", &id, Ok(drill_answer()), now),
            Err(NotTaken::Unknown),
            "answered once"
        );
        let snap = relay.snapshot(&drill, "ops", now).ok_or("kept")?;
        assert_eq!(snap.asked[0].status, MemberStatus::Unreachable, "{snap:?}");
        assert!(
            snap.asked[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("busy")),
            "the refusal says why: {snap:?}"
        );
        assert!(
            relay.snapshot(&drill, "someone-else", now).is_none(),
            "only the asker collects"
        );
        Ok(())
    }

    /// An ask past its life is `timed_out` and its late answer refused;
    /// a member's queue holds at most the cap.
    #[test]
    fn edge_an_ask_past_its_life_times_out_and_the_queue_is_bounded() -> TestResult {
        let ttl = Duration::from_secs(120);
        let relay = Relay::new(ttl);
        let now = Instant::now();
        let drill = relay.open("ops", &query()?, now)?;
        for n in 0..MAX_ASKS_PER_MEMBER {
            assert!(
                relay.ask(&drill, "edge-a", now, Utc::now()).is_ok(),
                "ask {n} fits"
            );
        }
        let full = relay.ask(&drill, "edge-a", now, Utc::now());
        assert!(
            full.as_ref().is_err_and(|e| e.contains("8 asks")),
            "past the cap: {full:?}"
        );
        let later = now + ttl;
        assert!(relay.take("edge-a", later).is_empty(), "past its life");
        let snap = relay.snapshot(&drill, "ops", later).ok_or("kept")?;
        assert!(!snap.pending, "{snap:?}");
        assert!(
            snap.asked
                .iter()
                .all(|a| a.status == MemberStatus::TimedOut),
            "{snap:?}"
        );
        assert!(
            relay.snapshot(&drill, "ops", now + ttl * 2).is_none(),
            "forgotten once its keep has passed"
        );
        Ok(())
    }

    /// Past the cap of kept drill-downs the oldest is forgotten, with its
    /// asks.
    #[test]
    fn edge_the_oldest_kept_drill_down_is_forgotten_past_the_cap() -> TestResult {
        let relay = Relay::new(Duration::from_secs(120));
        let now = Instant::now();
        let first = relay.open("ops", &query()?, now)?;
        let _ = relay.ask(&first, "edge-a", now, Utc::now())?;
        for n in 1..=MAX_KEPT_DRILLS {
            let _ = relay.open(
                "ops",
                &query()?,
                now + Duration::from_millis(u64::try_from(n)?),
            )?;
        }
        assert!(
            relay.snapshot(&first, "ops", now).is_none(),
            "the oldest is gone"
        );
        assert!(
            relay.take("edge-a", now).is_empty(),
            "its ask is gone with it"
        );
        Ok(())
    }

    /// A member checks in while a check-in is open and for a grace after,
    /// not before its first or long after its last.
    #[test]
    fn edge_a_member_checks_in_while_open_and_for_a_grace_after() {
        let relay = Relay::new(Duration::from_secs(120));
        let now = Instant::now();
        assert!(!relay.checks_in("edge-a", now), "never checked in");
        let open = relay.check_in("edge-a");
        assert!(relay.checks_in("edge-a", now), "open now");
        let second = relay.check_in("edge-a");
        assert!(second.is_ok(), "a second while the first ends");
        assert!(
            relay.check_in("edge-a").is_err(),
            "no third: one member holds at most {MAX_CHECK_INS_PER_MEMBER}"
        );
        drop((open, second));
        let ended = Instant::now();
        assert!(relay.checks_in("edge-a", ended), "just ended");
        assert!(
            !relay.checks_in("edge-a", ended + CHECK_IN_GRACE + Duration::from_secs(1)),
            "long ago"
        );
    }

    /// The wire shape a member reads: an object whose unknown fields and
    /// unknown ask kinds are left alone.
    #[test]
    fn success_the_check_in_answer_is_an_object_that_can_grow() -> TestResult {
        let relay = Relay::new(Duration::from_secs(120));
        let now = Instant::now();
        let drill = relay.open("ops", &query()?, now)?;
        let _ = relay.ask(&drill, "edge-a", now, Utc::now())?;
        let mut body = serde_json::json!({ "asks": relay.take("edge-a", now) });
        body["commands"] = serde_json::json!([{"anything": 1}]);
        body["asks"]
            .as_array_mut()
            .ok_or("asks")?
            .push(serde_json::json!({"id": "x", "kind": "later"}));
        let asks = drill_asks(&serde_json::to_vec(&body)?)?;
        assert_eq!(asks.len(), 1, "the drill ask only: {asks:?}");
        assert_eq!(asks[0].question.call_id.as_deref(), Some("a@b"), "{asks:?}");
        assert!(drill_asks(b"[]").is_err(), "a list is not the object");
        Ok(())
    }

    /// The body a member sends reads back as the answer it is, for an answer
    /// and for a refusal, whatever the id and the reason hold.
    #[test]
    fn success_an_answers_body_reads_back() -> TestResult {
        let answer = drill_answer();
        let sent: Answer =
            serde_json::from_slice(&answer_body("a\"b", Ok(serde_json::to_vec(&answer)?)))?;
        assert_eq!(
            sent,
            Answer {
                kind: KIND_DRILL.to_string(),
                id: "a\"b".to_string(),
                answer: Some(answer),
                refused: None,
            },
            "the answer"
        );
        let sent: Answer =
            serde_json::from_slice(&answer_body("x", Err("no \"filter\"\n".to_string())))?;
        assert_eq!(
            sent.refused.as_deref(),
            Some("no \"filter\"\n"),
            "the reason"
        );
        assert_eq!(sent.answer, None, "a refusal holds no answer");
        Ok(())
    }
}
