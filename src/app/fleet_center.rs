// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `sipnab fleet serve`: a central sipnab that fleet members report to.
//!
//! Phase P1 of the fleet center (heartbeats). Each member pushes a heartbeat
//! to `POST /v1/fleet/ingest`; the center keeps the latest one per member,
//! says which members went silent, and serves them on
//! `GET /v1/fleet/members`.
//!
//! # Who a member is
//!
//! The member is the id of the bearer token it presented, a token of scope
//! `fleet-report` the center's own signing key minted. The signature is
//! what the center verified, so that id is the one identity in the record the
//! center vouches for. Everything in the heartbeat itself (node name, build,
//! configuration, counters) is the member's own claim, and the members answer
//! keeps it under `self_reported`. Revoking a member is revoking its token id
//! in the center's revocation file.
//!
//! # What is pure and what is not
//!
//! [`parse_batch`], [`super::fleet_positions`], [`is_silent`] and the [`Registry`] methods
//! take their inputs, the clock included, as arguments and hold every rule:
//! what a record must carry, when a record is a replay, when a member is
//! silent, what retention removes. [`Store`] is the one type that touches
//! the store file, and [`serve`] the one function that binds a socket.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Wire-format version of an ingest record this build reads.
pub const RECORD_SCHEMA_VERSION: u64 = 1;

/// Wire-format version of the members answer.
pub const MEMBERS_SCHEMA_VERSION: u32 = 1;

/// The one record kind P1 accepts.
pub const KIND_HEARTBEAT: &str = "heartbeat";

/// The shortest heartbeat interval a record may claim, in seconds.
pub const MIN_HEARTBEAT_SECS: u64 = 1;

/// The longest heartbeat interval a record may claim, in seconds.
pub const MAX_HEARTBEAT_SECS: u64 = 3600;

/// The most records one ingest request may carry.
///
/// Not a setting: a member sends what its spool holds, one request per spool
/// file, and one file holds one heartbeat. The bound is for a client that is
/// not a sipnab member.
pub const MAX_BATCH_RECORDS: usize = 1000;

/// The largest ingest body, in bytes; a larger one is answered `413`.
///
/// Not a setting: an inventory record is a few kilobytes, so this holds a
/// full batch of them with room to spare.
pub const MAX_INGEST_BYTES: usize = 4 * 1024 * 1024;

/// The longest member id (token id) and stream id.
pub const MAX_ID_LEN: usize = 64;

/// The most bytes of a heartbeat's `inventory`, as JSON.
pub const MAX_INVENTORY_BYTES: usize = 64 * 1024;

/// The most bytes of a call record's `call`, as JSON.
pub const MAX_CALL_BYTES: usize = 256 * 1024;

/// How often at most the center logs one member's repeated records, in
/// seconds.
const DUPLICATES_LOG_SECS: i64 = 60;

/// How often the center checks for silent members and logs a change.
const SILENCE_CHECK: std::time::Duration = std::time::Duration::from_secs(1);

/// How often the center applies retention and rewrites its store.
///
/// Not a setting: retention is in hours, so a minute's delay is inside it,
/// and a rewrite costs one file of the newest record per member.
const UPKEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// How often the center evaluates its alert rules, logs what started and
/// ended, and runs `--alert-exec`.
const EVALUATE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// `--forget-after-days`' default: a member not heard for 30 days is
/// forgotten.
pub const DEFAULT_FORGET_AFTER_DAYS: u32 = 30;

/// How long `member_expired` fires after the center forgets a member: the
/// default recent window of the alert rules.
pub const EXPIRED_ALERT_FOR: chrono::TimeDelta =
    chrono::TimeDelta::minutes(super::fleet_rollups::DEFAULT_RECENT_MINS as i64);

/// The heartbeats a member's clock offset is read from
/// ([`Registry::clock_offset_secs`]).
pub const CLOCK_SAMPLES: usize = 8;

/// The seconds a member waits after a `503` for a store that could not be
/// written.
pub const STORE_RETRY_SECS: u64 = 30;

/// One heartbeat, as a member sent it.
#[derive(Debug, Clone, PartialEq)]
pub struct Heartbeat {
    /// The member's delivery stream: a random id its spool chose once.
    pub stream: String,
    /// Its position in that stream, from 1.
    pub seq: u64,
    /// When the member wrote it, on the member's clock.
    pub sent_at: DateTime<Utc>,
    /// How often the member says it sends one.
    pub heartbeat_secs: u64,
    /// The member's inventory record (`GET /v1/inventory`), as it sent it.
    pub inventory: serde_json::Value,
    /// What the member says it did with its ended calls, when it pushes
    /// call records.
    pub calls: Option<super::fleet_calls::CallCounts>,
    /// Where the member serves drill-downs and what it holds, when it says.
    pub drill: Option<super::fleet_dialogs::DrillReport>,
}

/// One call record, as a member sent it.
#[derive(Debug, Clone, PartialEq)]
pub struct CallRecord {
    /// See [`Heartbeat::stream`].
    pub stream: String,
    /// See [`Heartbeat::seq`].
    pub seq: u64,
    /// See [`Heartbeat::sent_at`].
    pub sent_at: DateTime<Utc>,
    /// What selected the call on the member: `all`, or an exception's
    /// reason.
    pub selected_by: String,
    /// The call: the member's own REST answer for the dialog.
    pub call: serde_json::Value,
    /// The identifiers the center joins the call's other legs by, checked
    /// ([`super::fleet_correlate::CallKeys::check`]). `None` from a member
    /// of an earlier release.
    pub keys: Option<super::fleet_correlate::CallKeys>,
}

/// One rollup, as a member sent it.
#[derive(Debug, Clone, PartialEq)]
pub struct RollupRecord {
    /// See [`Heartbeat::stream`].
    pub stream: String,
    /// See [`Heartbeat::seq`].
    pub seq: u64,
    /// See [`Heartbeat::sent_at`].
    pub sent_at: DateTime<Utc>,
    /// The rollup, checked ([`super::fleet_rollups::Rollup::check`]).
    pub rollup: super::fleet_rollups::Rollup,
}

/// One record of an ingest body.
#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    /// A heartbeat.
    Heartbeat(Heartbeat),
    /// A call record, boxed: its keys make it several times the size of
    /// the other records.
    Call(Box<CallRecord>),
    /// A rollup.
    Rollup(RollupRecord),
}

impl Record {
    /// The heartbeat, when the record is one.
    #[must_use]
    pub fn heartbeat(&self) -> Option<&Heartbeat> {
        match self {
            Self::Heartbeat(hb) => Some(hb),
            Self::Call(_) | Self::Rollup(_) => None,
        }
    }

    /// The call record, when the record is one.
    #[must_use]
    pub fn call(&self) -> Option<&CallRecord> {
        match self {
            Self::Call(call) => Some(call.as_ref()),
            Self::Heartbeat(_) | Self::Rollup(_) => None,
        }
    }

    /// The rollup, when the record is one.
    #[must_use]
    pub fn rollup(&self) -> Option<&RollupRecord> {
        match self {
            Self::Rollup(rollup) => Some(rollup),
            Self::Heartbeat(_) | Self::Call(_) => None,
        }
    }
}

/// One ingest record on the wire.
#[derive(Debug, Deserialize)]
struct WireRecord {
    /// [`RECORD_SCHEMA_VERSION`].
    schema_version: u64,
    /// [`KIND_HEARTBEAT`].
    kind: String,
    /// See [`Heartbeat::stream`].
    stream: String,
    /// See [`Heartbeat::seq`].
    seq: u64,
    /// See [`Heartbeat::sent_at`], RFC 3339.
    sent_at: String,
    /// See [`Heartbeat::heartbeat_secs`]. A heartbeat carries it.
    heartbeat_secs: Option<u64>,
    /// See [`Heartbeat::inventory`]. A heartbeat carries it.
    inventory: Option<serde_json::Value>,
    /// See [`Heartbeat::calls`].
    calls: Option<super::fleet_calls::CallCounts>,
    /// See [`Heartbeat::drill`].
    drill: Option<super::fleet_dialogs::DrillReport>,
    /// See [`CallRecord::selected_by`]. A call record carries it.
    selected_by: Option<String>,
    /// See [`CallRecord::call`]. A call record carries it.
    call: Option<serde_json::Value>,
    /// See [`CallRecord::keys`]. A call record may carry it.
    keys: Option<super::fleet_correlate::CallKeys>,
    /// See [`RollupRecord::rollup`]. A rollup carries it.
    rollup: Option<super::fleet_rollups::Rollup>,
}

/// Parse an ingest body: one JSON record per line, blank lines ignored.
///
/// All or nothing: one bad record refuses the batch, so a member never has
/// half a batch accepted and has to find out which half.
///
/// # Errors
///
/// A body that is not UTF-8, holds no record or more than
/// [`MAX_BATCH_RECORDS`], or a record that is not JSON, names another
/// `schema_version` or `kind`, or carries a field out of its range. The
/// message names the line.
pub fn parse_batch(body: &[u8]) -> Result<Vec<Record>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "the body is not UTF-8".to_string())?;
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let n = index + 1;
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        if out.len() == MAX_BATCH_RECORDS {
            return Err(format!(
                "line {n}: more than {MAX_BATCH_RECORDS} records in one batch"
            ));
        }
        // `from_slice`, like every reader of these types: `from_str` would
        // compile a second copy of each record's deserializer.
        let record: WireRecord = serde_json::from_slice(raw.as_bytes())
            .map_err(|e| format!("line {n}: not a record: {e}"))?;
        out.push(self::record(record).map_err(|e| format!("line {n}: {e}"))?);
    }
    if out.is_empty() {
        return Err("the batch holds no record".to_string());
    }
    Ok(out)
}

/// The heartbeats of an ingest body that holds nothing else, for tests
/// that read a heartbeat's fields.
///
/// # Errors
///
/// [`parse_batch`] refused the body, or a record is not a heartbeat.
#[cfg(test)]
pub(crate) fn parse_heartbeats(body: &[u8]) -> Result<Vec<Heartbeat>, String> {
    parse_batch(body)?
        .into_iter()
        .map(|record| match record {
            Record::Heartbeat(hb) => Ok(hb),
            Record::Call(_) => Err("a call record".to_string()),
            Record::Rollup(_) => Err("a rollup".to_string()),
        })
        .collect()
}

/// `record` as a heartbeat, a call record or a rollup, or why it is none of
/// them. The rules of a record's position are the same for every kind.
fn record(record: WireRecord) -> Result<Record, String> {
    use super::fleet_calls::KIND_CALL;
    use super::fleet_rollups::KIND_ROLLUP;
    if record.schema_version != RECORD_SCHEMA_VERSION {
        return Err(format!(
            "schema_version {}; this center reads {RECORD_SCHEMA_VERSION}",
            record.schema_version
        ));
    }
    let is_call = record.kind == KIND_CALL;
    let is_rollup = record.kind == KIND_ROLLUP;
    if !is_call && !is_rollup && record.kind != KIND_HEARTBEAT {
        return Err(format!(
            "kind {:?}; this center accepts {KIND_HEARTBEAT:?}, {KIND_CALL:?} and \
             {KIND_ROLLUP:?}",
            cut(&record.kind),
        ));
    }
    if !is_valid_id(&record.stream) {
        return Err(format!(
            "stream must be 1 to {MAX_ID_LEN} letters, digits, '.', '_' or '-'"
        ));
    }
    if record.seq == 0 {
        return Err("seq must be 1 or more".to_string());
    }
    let sent_at = DateTime::parse_from_rfc3339(&record.sent_at)
        .map_err(|_| format!("sent_at {:?} is not an RFC 3339 time", cut(&record.sent_at)))?
        .with_timezone(&Utc);
    if is_rollup {
        let rollup = record.rollup.ok_or("a rollup needs rollup")?;
        rollup.check().map_err(|e| format!("rollup: {e}"))?;
        return Ok(Record::Rollup(RollupRecord {
            stream: record.stream,
            seq: record.seq,
            sent_at,
            rollup,
        }));
    }
    if is_call {
        let selected_by = record
            .selected_by
            .filter(|by| is_valid_id(by))
            .ok_or_else(|| {
                format!("selected_by must be 1 to {MAX_ID_LEN} letters, digits, '.', '_' or '-'")
            })?;
        let call = record
            .call
            .filter(serde_json::Value::is_object)
            .ok_or("call must be a JSON object")?;
        check_size("call", &call, MAX_CALL_BYTES)?;
        if let Some(keys) = &record.keys {
            keys.check().map_err(|e| format!("keys: {e}"))?;
        }
        return Ok(Record::Call(Box::new(CallRecord {
            stream: record.stream,
            seq: record.seq,
            sent_at,
            selected_by,
            call,
            keys: record.keys,
        })));
    }
    let heartbeat_secs = record
        .heartbeat_secs
        .ok_or("a heartbeat needs heartbeat_secs")?;
    if !(MIN_HEARTBEAT_SECS..=MAX_HEARTBEAT_SECS).contains(&heartbeat_secs) {
        return Err(format!(
            "heartbeat_secs {} is outside {MIN_HEARTBEAT_SECS} to {MAX_HEARTBEAT_SECS}",
            heartbeat_secs
        ));
    }
    let inventory = record
        .inventory
        .filter(serde_json::Value::is_object)
        .ok_or("inventory must be a JSON object")?;
    check_size("inventory", &inventory, MAX_INVENTORY_BYTES)?;
    if let Some(drill) = &record.drill {
        drill.check().map_err(|e| format!("drill: {e}"))?;
    }
    Ok(Record::Heartbeat(Heartbeat {
        stream: record.stream,
        seq: record.seq,
        sent_at,
        heartbeat_secs,
        inventory,
        calls: record.calls,
        drill: record.drill,
    }))
}

/// Refuse `value`, the field `field` of a record, when its JSON is over
/// `max` bytes.
fn check_size(field: &str, value: &serde_json::Value, max: usize) -> Result<(), String> {
    let len = serde_json::to_vec(value).map_or(usize::MAX, |json| json.len());
    if len > max {
        return Err(format!("{field} is {len} bytes of JSON; at most {max}"));
    }
    Ok(())
}

/// At most the first 64 characters of a value a client sent, for an error.
fn cut(value: &str) -> String {
    value.chars().take(MAX_ID_LEN).collect()
}

/// Whether `id` may name a member or a stream: 1 to [`MAX_ID_LEN`] ASCII
/// letters, digits, `.`, `_` or `-`.
#[must_use]
pub fn is_valid_id(id: &str) -> bool {
    (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Where a member's accepted records stand: the stream, position and send
/// time of the newest one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// The stream of the newest accepted record.
    pub stream: String,
    /// Its position.
    pub seq: u64,
    /// Its send time, on the member's clock.
    pub sent_at: DateTime<Utc>,
}

/// The stream and position of `record`'s newest record, as
/// [`super::fleet_positions::Positions`] reads it.
fn newest_of(record: Option<&MemberRecord>) -> Option<(&str, u64)> {
    record.map(|r| (r.cursor.stream.as_str(), r.cursor.seq))
}

/// Whether the record at position `seq` of `stream` is new for the member
/// whose record is `record`: the center did not accept it before
/// ([`super::fleet_positions`]). A record of a stream the center does not
/// remember is new, whatever the member's clock says.
#[must_use]
pub fn is_new(record: Option<&MemberRecord>, stream: &str, seq: u64) -> bool {
    record.is_none_or(|r| !r.positions.holds(newest_of(Some(r)), stream, seq))
}

/// Whether a record at position `seq` of `stream` would be the member's
/// newest: of another stream than its newest, or past it in that stream.
fn is_newest(record: Option<&MemberRecord>, stream: &str, seq: u64) -> bool {
    record.is_none_or(|r| r.cursor.stream != stream || seq > r.cursor.seq)
}

/// A member's record after a call record or a rollup at the given stream,
/// position and send time: for a call record (`is_call`) its count of call
/// records grows, and its position moves when the record is its newest
/// ([`is_newest`]). What its heartbeats said stays: when it was last heard,
/// from where, and its inventory. A member the center has no heartbeat from
/// gets a record with none, received at `now` from `peer`.
fn after_call(
    current: Option<MemberRecord>,
    member: &str,
    peer: &str,
    now: DateTime<Utc>,
    (stream, seq, sent_at): (&str, u64, DateTime<Utc>),
    is_call: bool,
) -> MemberRecord {
    let newest = is_newest(current.as_ref(), stream, seq);
    let cursor = Cursor {
        stream: stream.to_string(),
        seq,
        sent_at,
    };
    let mut record = current.unwrap_or_else(|| MemberRecord {
        member: member.to_string(),
        received_at: now,
        peer: peer.to_string(),
        heartbeats: 0,
        cursor: cursor.clone(),
        heartbeat_secs: super::fleet_member::DEFAULT_HEARTBEAT_SECS,
        inventory: serde_json::json!({}),
        call_records: 0,
        calls: None,
        positions: super::fleet_positions::Positions::default(),
    });
    if newest {
        record.cursor = cursor;
    }
    if is_call {
        record.call_records = record.call_records.saturating_add(1);
    }
    record
}

/// Whether a member last heard at `last` is silent at `now`: more than
/// `missed` of its `heartbeat_secs` intervals have passed.
///
/// Measured on the center's clock at both ends, so a member's clock cannot
/// make it look alive. A `now` before `last` (the center's clock stepped
/// back) is not silence.
#[must_use]
pub fn is_silent(
    now: DateTime<Utc>,
    last: DateTime<Utc>,
    heartbeat_secs: u64,
    missed: u32,
) -> bool {
    let allowed = heartbeat_secs.saturating_mul(u64::from(missed));
    // Saturating, not panicking: a record read back from the store carries
    // whatever interval the file holds, and chrono refuses a span past its
    // range by panicking.
    let allowed = i64::try_from(allowed)
        .ok()
        .and_then(chrono::Duration::try_seconds)
        .unwrap_or(chrono::Duration::MAX);
    now.signed_duration_since(last) > allowed
}

/// One member's newest accepted heartbeat, as the store keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberRecord {
    /// The member: its token's id.
    pub member: String,
    /// When the center received the heartbeat, on the center's clock.
    pub received_at: DateTime<Utc>,
    /// The address the request came from.
    pub peer: String,
    /// Heartbeats accepted from this member, this one included.
    pub heartbeats: u64,
    /// Where the member's records stand.
    pub cursor: Cursor,
    /// The interval the member claims.
    pub heartbeat_secs: u64,
    /// The member's inventory, as it sent it.
    pub inventory: serde_json::Value,
    /// Call records accepted from this member.
    #[serde(default)]
    pub call_records: u64,
    /// What the member's newest heartbeat said it did with its ended
    /// calls, when it said.
    #[serde(default)]
    pub calls: Option<super::fleet_calls::CallCounts>,
    /// The records the center accepted of each of the member's recent
    /// streams. A store of release 0.5.300 or earlier holds none: the
    /// member's stream is then read as accepted up to `cursor`.
    #[serde(
        default,
        skip_serializing_if = "super::fleet_positions::Positions::is_empty"
    )]
    pub positions: super::fleet_positions::Positions,
}

/// Every member's newest accepted heartbeat, and what the center saw of
/// each since it started.
///
/// Two registries are equal when they hold the same records: what the
/// center heard since it started is not part of what a store describes.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    /// By member id.
    members: BTreeMap<String, MemberRecord>,
    /// By member id: the streams and clock offsets heard since the center
    /// started. Kept in memory only.
    seen: BTreeMap<String, Seen>,
    /// Silence is measured from this time when it is later than a
    /// member's last heartbeat: the center's start, and the newest time
    /// it could not write its store. A member cannot be heard while the
    /// center is down or refuses it.
    quiet_from: Option<DateTime<Utc>>,
}

impl PartialEq for Registry {
    fn eq(&self, other: &Self) -> bool {
        self.members == other.members
    }
}

/// What the center heard of one member's clock since it started.
#[derive(Debug, Clone, Default, PartialEq)]
struct Seen {
    /// `sent_at - received_at` of its newest heartbeats, in seconds, at
    /// most [`CLOCK_SAMPLES`].
    offsets: std::collections::VecDeque<i64>,
}

/// What one ingest request does to the registry, before it is written.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// Records that are new.
    pub accepted: usize,
    /// Records already accepted, or at a position the center gave up.
    pub duplicate: usize,
    /// The member's record after this request, when anything was accepted:
    /// what the store appends and the registry then holds.
    pub record: Option<MemberRecord>,
    /// The call records that are new, in order: what the intake appends.
    pub calls: Vec<CallRecord>,
    /// The rollups that are new, in order: what the intake appends after
    /// the call records.
    pub rollups: Vec<RollupRecord>,
    /// The member's record as it stood at each heartbeat the request
    /// added, in order: the rows the history store keeps.
    pub heartbeats: Vec<MemberRecord>,
    /// The positions the center stopped waiting for while it took the
    /// request ([`super::fleet_positions::GivenUp`]).
    pub given_up: Vec<super::fleet_positions::GivenUp>,
}

/// The row of the heartbeat `hb` from `member` at `peer`, received at
/// `now`, after the member's record `current`.
fn heartbeat_row(
    current: Option<&MemberRecord>,
    member: &str,
    peer: &str,
    now: DateTime<Utc>,
    hb: &Heartbeat,
) -> MemberRecord {
    MemberRecord {
        member: member.to_string(),
        received_at: now,
        peer: peer.to_string(),
        heartbeats: current.map_or(0, |r| r.heartbeats).saturating_add(1),
        cursor: Cursor {
            stream: hb.stream.clone(),
            seq: hb.seq,
            sent_at: hb.sent_at,
        },
        heartbeat_secs: hb.heartbeat_secs,
        inventory: hb.inventory.clone(),
        call_records: current.map_or(0, |r| r.call_records),
        calls: hb.calls,
        positions: super::fleet_positions::Positions::default(),
    }
}

/// Log the positions of `member`'s stream the center stopped waiting for.
fn log_given_up(member: &str, gap: &super::fleet_positions::GivenUp) {
    tracing::warn!(
        "fleet member '{member}': positions {} to {} of stream '{}' never arrived, and {} later \
         gaps are open; the center stops waiting for them and counts a record at one of them as \
         a duplicate",
        gap.from,
        gap.to,
        gap.stream,
        super::fleet_positions::MAX_RUNS
    );
}

/// The records the store appends for `plan`, in order: the row of each new
/// heartbeat, and then the member's newest record when a call record moved
/// it past the last heartbeat. The last one is what the registry holds.
#[must_use]
pub fn store_lines(plan: &Plan) -> Vec<&MemberRecord> {
    let mut lines: Vec<&MemberRecord> = plan.heartbeats.iter().collect();
    if let Some(record) = &plan.record
        && plan.heartbeats.last() != Some(record)
    {
        lines.push(record);
    }
    lines
}

/// One member as the members report and the heartbeat history show it:
/// what the center verified apart from what the member says about itself.
#[must_use]
pub fn member_json(r: &MemberRecord) -> serde_json::Value {
    let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    serde_json::json!({
        "member": r.member,
        "verified": {
            "received_at": secs(r.received_at),
            "peer": r.peer,
            "heartbeats": r.heartbeats,
            "call_records": r.call_records,
        },
        "self_reported": {
            "stream": r.cursor.stream,
            "seq": r.cursor.seq,
            "sent_at": secs(r.cursor.sent_at),
            "heartbeat_secs": r.heartbeat_secs,
            "inventory": r.inventory,
            "calls": r.calls,
        },
    })
}

/// The heartbeat rows the center acknowledged and has not yet filed into
/// its history store, oldest first.
///
/// The rows are also in the store file, so they outlast a stop. They are
/// bounded in bytes: when a filing fails for long, the oldest rows leave
/// and are counted.
#[derive(Debug, Default)]
pub struct Waiting {
    /// The rows, each with the bytes of its line in the store file.
    rows: std::collections::VecDeque<(MemberRecord, usize)>,
    /// The bytes of the rows held.
    bytes: usize,
    /// How many rows left the front since the center started: the number
    /// of the first row held.
    first: u64,
    /// The rows the bound removed.
    removed: u64,
}

impl Waiting {
    /// Hold `record`, whose line is `bytes` long, and remove the oldest
    /// rows while more than `max_bytes` are held.
    pub fn push(&mut self, record: MemberRecord, bytes: usize, max_bytes: usize) {
        self.rows.push_back((record, bytes));
        self.bytes = self.bytes.saturating_add(bytes);
        while self.bytes > max_bytes {
            if self.leave() {
                self.removed += 1;
            }
        }
    }

    /// The oldest row leaves. Returns whether there was one.
    fn leave(&mut self) -> bool {
        let Some((_, bytes)) = self.rows.pop_front() else {
            self.bytes = 0;
            return false;
        };
        self.bytes = self.bytes.saturating_sub(bytes);
        self.first += 1;
        true
    }

    /// The rows received before `cutoff` leave: their members are past the
    /// retention, and so is the day their rows would be filed in. They are
    /// counted as removed.
    pub fn expire(&mut self, cutoff: DateTime<Utc>) {
        while self
            .rows
            .front()
            .is_some_and(|(row, _)| row.received_at < cutoff)
            && self.leave()
        {
            self.removed += 1;
        }
    }

    /// The rows held, oldest first.
    #[must_use]
    pub fn rows(&self) -> Vec<MemberRecord> {
        self.rows.iter().map(|(row, _)| row.clone()).collect()
    }

    /// The rows held and the number of the first of them, for a filing
    /// that runs while more rows arrive.
    #[must_use]
    pub fn snapshot(&self) -> (u64, Vec<MemberRecord>) {
        (self.first, self.rows())
    }

    /// Forget the `count` rows a filing took at the number `first`
    /// ([`Self::snapshot`]): those of them still held leave.
    pub fn filed(&mut self, first: u64, count: usize) {
        let end = first.saturating_add(count as u64);
        while self.first < end && self.leave() {}
    }

    /// How many rows are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether no row is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The bytes of the rows held.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The rows the bound removed since the center started.
    #[must_use]
    pub fn removed(&self) -> u64 {
        self.removed
    }
}

impl Registry {
    /// The registry the store's records describe: the last record per
    /// member, in file order.
    #[must_use]
    pub fn from_records(records: Vec<MemberRecord>) -> Self {
        let mut members = BTreeMap::new();
        for record in records {
            members.insert(record.member.clone(), record);
        }
        Self {
            members,
            ..Self::default()
        }
    }

    /// Measure silence from `at` for every member last heard before it
    /// (OPS-09): the center's start, or a time it could not write its
    /// store.
    pub fn quiet_from(&mut self, at: DateTime<Utc>) {
        self.quiet_from = Some(self.quiet_from.map_or(at, |was| was.max(at)));
    }

    /// Whether `r` is silent at `now`: [`is_silent`] measured from its last
    /// heartbeat or the registry's quiet time, whichever is later.
    #[must_use]
    pub fn is_member_silent(&self, r: &MemberRecord, now: DateTime<Utc>, missed: u32) -> bool {
        let heard = self
            .quiet_from
            .map_or(r.received_at, |q| q.max(r.received_at));
        is_silent(now, heard, r.heartbeat_secs, missed)
    }

    /// Note a heartbeat row the registry takes: its clock offset.
    fn saw(&mut self, row: &MemberRecord) {
        let seen = self.seen.entry(row.member.clone()).or_default();
        seen.offsets.push_back(
            row.cursor
                .sent_at
                .signed_duration_since(row.received_at)
                .num_seconds(),
        );
        if seen.offsets.len() > CLOCK_SAMPLES {
            seen.offsets.pop_front();
        }
    }

    /// How far `member`'s clock is ahead of the center's, in seconds (OPS-17):
    /// the largest `sent_at - received_at` of its last [`CLOCK_SAMPLES`]
    /// heartbeats, the one the network delayed least. Negative when it is
    /// behind; `None` before the center heard a heartbeat of it.
    #[must_use]
    pub fn clock_offset_secs(&self, member: &str) -> Option<i64> {
        self.seen.get(member)?.offsets.iter().copied().max()
    }

    /// What `batch` from `member` at `peer`, received at `now`, would change.
    ///
    /// Each record is checked against the newest accepted before it, the
    /// batch's own earlier records included, so a batch that repeats a
    /// record counts it once.
    #[must_use]
    pub fn plan(&self, member: &str, peer: &str, now: DateTime<Utc>, batch: &[Heartbeat]) -> Plan {
        let records: Vec<Record> = batch.iter().cloned().map(Record::Heartbeat).collect();
        self.plan_records(member, peer, now, &records)
    }

    /// [`Self::plan`] for a batch of heartbeats, call records and rollups.
    ///
    /// A record is new when the center did not accept its stream and
    /// position before ([`is_new`]), in whatever order the positions of a
    /// stream arrive. A call record or a rollup that is new is returned in
    /// [`Plan::calls`] or [`Plan::rollups`] for the intake. A heartbeat
    /// that is new is a row of [`Plan::heartbeats`]; it becomes what the
    /// member's record says of the member unless a later heartbeat of its
    /// stream was accepted before it.
    #[must_use]
    pub fn plan_records(
        &self,
        member: &str,
        peer: &str,
        now: DateTime<Utc>,
        batch: &[Record],
    ) -> Plan {
        let mut current = self.members.get(member).cloned();
        let mut accepted = 0;
        let mut duplicate = 0;
        let mut calls = Vec::new();
        let mut rollups = Vec::new();
        let mut heartbeats = Vec::new();
        let mut given_up = Vec::new();
        for record in batch {
            let (stream, seq) = match record {
                Record::Heartbeat(hb) => (hb.stream.as_str(), hb.seq),
                Record::Call(call) => (call.stream.as_str(), call.seq),
                Record::Rollup(rollup) => (rollup.stream.as_str(), rollup.seq),
            };
            if !is_new(current.as_ref(), stream, seq) {
                duplicate += 1;
                continue;
            }
            accepted += 1;
            let mut positions = current
                .as_ref()
                .map(|r| r.positions.clone())
                .unwrap_or_default();
            given_up.extend(positions.take(newest_of(current.as_ref()), stream, seq, now));
            let mut next = match record {
                Record::Heartbeat(hb) => {
                    let newest = is_newest(current.as_ref(), stream, seq);
                    let row = heartbeat_row(current.as_ref(), member, peer, now, hb);
                    heartbeats.push(MemberRecord {
                        positions: positions.clone(),
                        ..row.clone()
                    });
                    match current {
                        Some(held) if !newest => MemberRecord {
                            received_at: now,
                            peer: peer.to_string(),
                            heartbeats: row.heartbeats,
                            ..held
                        },
                        _ => row,
                    }
                }
                Record::Call(call) => {
                    calls.push(call.as_ref().clone());
                    let position = (stream, seq, call.sent_at);
                    after_call(current, member, peer, now, position, true)
                }
                Record::Rollup(rollup) => {
                    rollups.push(rollup.clone());
                    let position = (stream, seq, rollup.sent_at);
                    after_call(current, member, peer, now, position, false)
                }
            };
            next.positions = positions;
            current = Some(next);
        }
        Plan {
            accepted,
            duplicate,
            record: if accepted > 0 { current } else { None },
            calls,
            rollups,
            heartbeats,
            given_up,
        }
    }

    /// Take `record`, a member's newest heartbeat read from the history
    /// store, when the registry holds nothing of that member or something
    /// older. Returns whether it was taken.
    pub fn restore(&mut self, record: MemberRecord) -> bool {
        let later = self.members.get(&record.member).is_none_or(|held| {
            (record.received_at, record.heartbeats) > (held.received_at, held.heartbeats)
        });
        if later {
            self.members.insert(record.member.clone(), record);
        }
        later
    }

    /// Note a call record (`is_call`) or a rollup the intake holds for
    /// `member`, received at `received_at`: when the member's record does
    /// not count it yet ([`is_new`]), it does now, and a call record is
    /// counted. Used when the center starts
    /// ([`super::fleet_intake::replay`]).
    pub fn note_stored_call(
        &mut self,
        member: &str,
        received_at: DateTime<Utc>,
        position: (&str, u64, DateTime<Utc>),
        is_call: bool,
    ) {
        let current = self.members.get(member).cloned();
        let (stream, seq, _) = position;
        if is_new(current.as_ref(), stream, seq) {
            let mut positions = current
                .as_ref()
                .map(|r| r.positions.clone())
                .unwrap_or_default();
            if let Some(gap) = positions.take(newest_of(current.as_ref()), stream, seq, received_at)
            {
                log_given_up(member, &gap);
            }
            let mut record = after_call(current, member, "", received_at, position, is_call);
            record.positions = positions;
            self.members.insert(member.to_string(), record);
        }
    }

    /// Apply a plan once the store holds its record, and log the positions
    /// it gave up and a member that is now in conflict
    /// ([`super::fleet_positions::Positions::in_conflict`]).
    pub fn commit(&mut self, plan: Plan) {
        for row in &plan.heartbeats {
            self.saw(row);
        }
        let Some(record) = plan.record else {
            return;
        };
        for gap in &plan.given_up {
            log_given_up(&record.member, gap);
        }
        let (at, secs) = (record.received_at, record.heartbeat_secs);
        let was = self
            .members
            .get(&record.member)
            .is_some_and(|held| held.positions.in_conflict(at, secs));
        if !was && record.positions.in_conflict(at, secs) {
            tracing::warn!(
                "fleet member '{}': its records came from {} streams in turn within {} s; more \
                 than one process may report under this member's token (identity_conflict)",
                record.member,
                record.positions.active(at, secs),
                secs.saturating_mul(super::fleet_positions::CONFLICT_INTERVALS)
            );
        }
        self.members.insert(record.member.clone(), record);
    }

    /// Forget every member last heard before `now - forget`, and return
    /// their ids.
    pub fn expire(&mut self, now: DateTime<Utc>, forget: chrono::Duration) -> Vec<String> {
        let cutoff = now - forget;
        let gone: Vec<String> = self
            .members
            .values()
            .filter(|r| r.received_at < cutoff)
            .map(|r| r.member.clone())
            .collect();
        for member in &gone {
            self.members.remove(member);
            self.seen.remove(member);
        }
        gone
    }

    /// The members' records, by member id.
    #[must_use]
    pub fn records(&self) -> Vec<&MemberRecord> {
        self.members.values().collect()
    }

    /// The ids of the members silent at `now`.
    #[must_use]
    pub fn silent(&self, now: DateTime<Utc>, missed: u32) -> Vec<String> {
        self.members
            .values()
            .filter(|r| self.is_member_silent(r, now, missed))
            .map(|r| r.member.clone())
            .collect()
    }

    /// The members answer at `now`.
    ///
    /// Each member's row keeps what the center verified (`member`, the token
    /// id; `verified`: when and from where the heartbeat arrived, and how
    /// many it accepted) apart from what the member says about itself
    /// (`self_reported`: its stream, position, send time, interval and
    /// inventory). `silent` and `seconds_since_heartbeat` are measured on the
    /// center's clock, `streams_active` and `identity_conflict` from the
    /// member's positions, and `clock_offset_secs` from the heartbeats it
    /// heard since it started.
    #[must_use]
    pub fn report(
        &self,
        now: DateTime<Utc>,
        missed: u32,
        retention_hours: u64,
    ) -> serde_json::Value {
        self.report_page(now, missed, retention_hours, &MembersQuery::default())
    }

    /// [`Self::report`] of the members `query` asks for, by id, at most its
    /// `limit` after its `cursor`. `more` says whether members are left
    /// past the page, and `next` is the cursor of the page after it.
    #[must_use]
    pub fn report_page(
        &self,
        now: DateTime<Utc>,
        missed: u32,
        retention_hours: u64,
        query: &MembersQuery,
    ) -> serde_json::Value {
        use std::ops::Bound;
        let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let start = query
            .after
            .as_ref()
            .map_or(Bound::Unbounded, |after| Bound::Excluded(after.clone()));
        let mut selected = self
            .members
            .range::<String, _>((start, Bound::Unbounded))
            .map(|(_, r)| r)
            .filter(|r| query.member.as_ref().is_none_or(|m| *m == r.member))
            .filter(|r| query.readable.admits(&r.member))
            .filter(|r| {
                query
                    .silent
                    .is_none_or(|silent| self.is_member_silent(r, now, missed) == silent)
            });
        let page: Vec<&MemberRecord> = selected.by_ref().take(query.limit).collect();
        let more = selected.next().is_some();
        let next = page
            .last()
            .filter(|_| more)
            .map(|last| members_cursor(&last.member));
        let members: Vec<serde_json::Value> = page
            .into_iter()
            .map(|r| {
                let mut row = member_json(r);
                row["silent"] = serde_json::json!(self.is_member_silent(r, now, missed));
                row["clock_offset_secs"] = serde_json::json!(self.clock_offset_secs(&r.member));
                row["seconds_since_heartbeat"] = serde_json::json!(
                    now.signed_duration_since(r.received_at)
                        .num_seconds()
                        .max(0)
                );
                row["streams_active"] =
                    serde_json::json!(r.positions.active(now, r.heartbeat_secs));
                row["identity_conflict"] =
                    serde_json::json!(r.positions.in_conflict(now, r.heartbeat_secs));
                row
            })
            .collect();
        serde_json::json!({
            "schema_version": MEMBERS_SCHEMA_VERSION,
            "now": secs(now),
            "silent_after_missed": missed,
            "retention_hours": retention_hours,
            "members": members,
            "more": more,
            "next": next,
        })
    }
}

/// What `GET /v1/fleet/members` was asked: every member when nothing was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembersQuery {
    /// `member`: this member only.
    pub member: Option<String>,
    /// `silent`: the silent members only (`true`), or those that report
    /// (`false`).
    pub silent: Option<bool>,
    /// `limit`: the most members in the answer.
    pub limit: usize,
    /// `cursor`: the members after this id, the `next` of the page before.
    pub after: Option<String>,
    /// The members the asker may read about: the `members` claim of its
    /// token. Not a parameter.
    pub readable: crate::auth::MemberScope,
}

impl Default for MembersQuery {
    fn default() -> Self {
        Self {
            member: None,
            silent: None,
            limit: usize::MAX,
            after: None,
            readable: crate::auth::MemberScope::default(),
        }
    }
}

/// The most members one page of `GET /v1/fleet/members` holds.
pub const MAX_MEMBERS_PAGE: usize = 1000;

/// The `cursor` of the members after `member`: opaque to a client.
fn members_cursor(member: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(member)
}

impl MembersQuery {
    /// The question the query string's `pairs` ask.
    ///
    /// # Errors
    ///
    /// A parameter is not one of `member`, `silent`, `limit` and `cursor`,
    /// is given twice, or has a value outside what it accepts. The message
    /// names the parameter.
    pub fn parse(pairs: &[(String, String)]) -> Result<Self, String> {
        use base64::Engine as _;
        let mut query = Self::default();
        let mut seen = BTreeSet::new();
        for (name, value) in pairs {
            if !seen.insert(name.as_str()) {
                return Err(format!("parameter {:?} is given twice", cut(name)));
            }
            match name.as_str() {
                "member" if is_valid_id(value) => query.member = Some(value.clone()),
                "member" => {
                    return Err(format!(
                        "member must be 1 to {MAX_ID_LEN} letters, digits, '.', '_' or '-'"
                    ));
                }
                "silent" => {
                    query.silent = Some(match value.as_str() {
                        "true" => true,
                        "false" => false,
                        _ => return Err("silent must be true or false".to_string()),
                    });
                }
                "limit" => {
                    query.limit = value
                        .parse()
                        .ok()
                        .filter(|n| (1..=MAX_MEMBERS_PAGE).contains(n))
                        .ok_or_else(|| {
                            format!("limit must be a number from 1 to {MAX_MEMBERS_PAGE}")
                        })?;
                }
                "cursor" => {
                    query.after = base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(value)
                        .ok()
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                        .filter(|id| is_valid_id(id))
                        .map(Some)
                        .ok_or_else(|| {
                            "cursor must be the `next` of an earlier answer, passed as it came"
                                .to_string()
                        })?;
                }
                _ => {
                    return Err(format!(
                        "parameter {:?} is not one of this route; it takes member, silent, \
                         limit and cursor",
                        cut(name)
                    ));
                }
            }
        }
        Ok(query)
    }
}

/// The store file: every member's newest record, sealed.
///
/// The file is a sealed log ([`crate::app::fleet_seal`]): the center never
/// writes a member's inventory in clear. It is created with mode 0600 and
/// refused when other users can read it. Each append is synced before the
/// center answers, so a heartbeat the center acknowledged survives a crash,
/// and a replay of it is still recognized afterwards.
///
/// A sealed file is written by one process only. [`Store::open`] reads the
/// file and writes it again under a new data key before it returns, so a
/// data key never seals records for two processes. After an append that
/// failed, the next append does the same first
/// ([`super::fleet_log::AppendLog`]).
#[derive(Debug)]
pub struct Store {
    /// Records appended since the last rewrite.
    appended: usize,
    /// The file, open for appends.
    log: super::fleet_log::AppendLog,
}

impl Store {
    /// Open the store at `path`, creating it with mode 0600 when absent,
    /// return the records it holds, and write it again under a new data
    /// key of the current key in `keys`.
    ///
    /// A store that an earlier release wrote in clear is read and replaced
    /// by its sealed form. An append the center did not finish is dropped:
    /// it was never acknowledged.
    ///
    /// # Errors
    ///
    /// The file cannot be created, read or rewritten, other users can read
    /// it, or the sealed layer refuses it: its key is not in `keys`, it was
    /// modified or truncated, or it is not a store. The message names the
    /// path and the layer. A refused file is left as it was found.
    pub fn open(
        path: &Path,
        keys: Arc<crate::app::fleet_seal::Keys>,
    ) -> Result<(Self, Vec<MemberRecord>), String> {
        use crate::app::fleet_seal::{Kind, SealError, open_log};
        let shown = path.display();
        let bytes = match std::fs::read(path) {
            Ok(bytes) => {
                check_private(path)?;
                bytes
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("--store '{shown}': {e}")),
        };
        let records = if bytes.is_empty() {
            Vec::new()
        } else {
            match open_log(&bytes, &keys, Kind::Registry) {
                Ok(log) => {
                    if log.torn_tail {
                        tracing::warn!(
                            "--store '{shown}': the last record is incomplete, from a write \
                             the center did not finish; it is dropped"
                        );
                    }
                    sealed_records(&log.records)
                        .map_err(|why| format!("--store '{shown}': sealed layer: {why}"))?
                }
                Err(SealError::NotSealed) => {
                    let records = plaintext_records(&bytes)
                        .map_err(|why| format!("--store '{shown}': {why}"))?;
                    tracing::warn!(
                        "--store '{shown}' held {} member(s) in clear, written by a release \
                         before encryption at rest; it is sealed now",
                        records.len()
                    );
                    records
                }
                Err(e @ SealError::KeyNotLoaded(_)) => {
                    return Err(format!(
                        "--store '{shown}': sealed layer: the file {e}; give that key's file \
                         with --store-old-key-file"
                    ));
                }
                Err(e) => return Err(format!("--store '{shown}': sealed layer: the file {e}")),
            }
        };
        let log = super::fleet_log::AppendLog::create(
            path,
            keys,
            Kind::Registry,
            records.iter().map(record_line),
        )
        .map_err(|e| format!("--store '{shown}': {e}"))?;
        Ok((Self { appended: 0, log }, records))
    }

    /// Append `record` and wait until it is on disk.
    ///
    /// # Errors
    ///
    /// The record cannot be sealed, or the file cannot be opened, written
    /// or synced.
    pub fn append(&mut self, record: &MemberRecord) -> std::io::Result<()> {
        self.append_all(&[record]).map(|_| ())
    }

    /// Append `records` in order as one write, and wait until they are on
    /// disk: all of them or, after an error, none. Returns the bytes of
    /// each record's line.
    ///
    /// # Errors
    ///
    /// As [`Self::append`].
    pub fn append_all(&mut self, records: &[&MemberRecord]) -> std::io::Result<Vec<usize>> {
        let lines = records
            .iter()
            .map(|record| record_line(record))
            .collect::<std::io::Result<Vec<Vec<u8>>>>()?;
        self.log.append(&lines)?;
        self.appended += records.len();
        Ok(lines.iter().map(Vec::len).collect())
    }

    /// Rewrite the store to hold exactly `registry`'s records, sealed under
    /// a new data key, mode 0600: staged beside it and renamed over it, so a
    /// reader sees the old file or the new one.
    ///
    /// # Errors
    ///
    /// The staged file cannot be sealed, written, synced or renamed.
    pub fn compact(&mut self, registry: &Registry) -> std::io::Result<()> {
        self.compact_with(registry, &[])
    }

    /// [`Self::compact`] for a center whose history store has not yet
    /// filed the heartbeat rows `waiting`: the file holds them first and
    /// then `registry`'s records, so a start reads the rows again and still
    /// finds each member's newest record last.
    ///
    /// # Errors
    ///
    /// As [`Self::compact`].
    pub fn compact_with(
        &mut self,
        registry: &Registry,
        waiting: &[MemberRecord],
    ) -> std::io::Result<()> {
        self.log
            .rewrite(waiting.iter().chain(registry.records()).map(record_line))?;
        self.appended = 0;
        Ok(())
    }

    /// Lines appended since the last rewrite.
    #[must_use]
    pub fn appended(&self) -> usize {
        self.appended
    }

    /// The file, for a test that makes its appends fail.
    #[cfg(test)]
    fn log_mut(&mut self) -> &mut super::fleet_log::AppendLog {
        &mut self.log
    }
}

/// The line that stores `record` in the store file.
fn record_line(record: &MemberRecord) -> std::io::Result<Vec<u8>> {
    serde_json::to_vec(record).map_err(std::io::Error::other)
}

/// Write the sealed file of `kind` at `path` holding exactly `records`,
/// with the read of the staged file as an argument: `read` returns what the
/// disk holds at the staged path, and the file at `path` is replaced only
/// when those bytes open and hold every record.
///
/// # Errors
///
/// A record is an error, or the staged file cannot be sealed, written,
/// synced, read back or renamed. The file at `path` is then as it was.
/// The directory cannot be synced after the rename: then the new store is
/// at `path` and the error says it may not survive a crash
/// ([`crate::capture::atomic::sync_parent_dir`]).
pub(super) fn write_sealed_reading(
    path: &Path,
    keys: &crate::app::fleet_seal::Keys,
    kind: crate::app::fleet_seal::Kind,
    records: impl Iterator<Item = std::io::Result<Vec<u8>>>,
    read: &dyn Fn(&Path) -> std::io::Result<Vec<u8>>,
) -> std::io::Result<crate::app::fleet_seal::LogSealer> {
    use crate::app::fleet_seal::{LogSealer, system_draw};
    let name = path
        .file_name()
        .map_or_else(|| "store".into(), |n| n.to_string_lossy().into_owned());
    let staged = path.with_file_name(format!(".{name}.partial"));
    let _ = std::fs::remove_file(&staged);
    let result = (|| {
        let (mut sealer, header) =
            LogSealer::new(keys.current(), kind, &system_draw).map_err(std::io::Error::other)?;
        let mut file = create_private(&staged)?;
        file.write_all(&header)?;
        let mut count = 0usize;
        for record in records {
            file.write_all(&sealer.record(&record?).map_err(std::io::Error::other)?)?;
            count += 1;
        }
        file.write_all(&sealer.base_end().map_err(std::io::Error::other)?)?;
        file.sync_all()?;
        // The file, which may still be a store an earlier release wrote in
        // clear, is replaced only by one that is on disk and reads back.
        staged_reads_back(&read(&staged)?, keys, kind, count)?;
        std::fs::rename(&staged, path)?;
        // The new store survives a crash only once its directory is synced.
        crate::capture::atomic::sync_parent_dir(path)?;
        Ok(sealer)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result
}

/// Check that the staged bytes of a rewrite open under `keys` as a file of
/// `kind` and hold `count` records, before the staged file replaces the
/// file it rewrites.
///
/// # Errors
///
/// The bytes do not open as a sealed file of that kind, or hold another
/// number of records.
fn staged_reads_back(
    bytes: &[u8],
    keys: &crate::app::fleet_seal::Keys,
    kind: crate::app::fleet_seal::Kind,
    count: usize,
) -> std::io::Result<()> {
    let log = crate::app::fleet_seal::open_log(bytes, keys, kind)
        .map_err(|e| std::io::Error::other(format!("the staged store {e}")))?;
    if log.records.len() != count || log.torn_tail {
        return Err(std::io::Error::other(format!(
            "the staged store holds {} record(s), not the {count} written",
            log.records.len()
        )));
    }
    Ok(())
}

/// The member records a sealed store's records hold.
fn sealed_records(records: &[Vec<u8>]) -> Result<Vec<MemberRecord>, String> {
    records
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            serde_json::from_slice::<MemberRecord>(bytes)
                .map_err(|e| format!("record {} is not a member record: {e}", index + 1))
        })
        .collect()
}

/// The member records of a store an earlier release wrote in clear, one
/// JSON line each. A last line that does not parse is dropped: it is a
/// write that release did not finish, and so never acknowledged.
fn plaintext_records(bytes: &[u8]) -> Result<Vec<MemberRecord>, String> {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = text.lines().collect();
    let mut records = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_slice::<MemberRecord>(line.as_bytes()) {
            Ok(record) => records.push(record),
            Err(_) if index + 1 == lines.len() => {
                tracing::warn!(
                    "the store's line {} is incomplete, from a write the center did not \
                     finish; it is dropped",
                    index + 1
                );
            }
            Err(e) => {
                return Err(format!("line {} is not a member record: {e}", index + 1));
            }
        }
    }
    Ok(records)
}

/// Create `path` new, readable and writable by this user only.
pub(super) fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

/// Refuse a store other users can read, by the rule every private file
/// sipnab reads follows ([`crate::privilege::permission_refusal`]).
fn check_private(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta =
            std::fs::metadata(path).map_err(|e| format!("--store '{}': {e}", path.display()))?;
        if let Some(why) = crate::privilege::permission_refusal(
            meta.uid(),
            crate::privilege::current_uid(),
            meta.mode(),
            meta.file_type().is_file(),
        ) {
            return Err(format!("--store '{}' {why}", path.display()));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// The refusal for serving plain HTTP on `addr`, or `None`.
///
/// Members send their inventory and their bearer token to the center, so
/// the center serves HTTPS, except on a loopback address, where nothing
/// crosses a network.
#[must_use]
pub fn plain_http_refusal(addr: std::net::SocketAddr, tls: bool) -> Option<String> {
    if tls || addr.ip().is_loopback() {
        return None;
    }
    Some(format!(
        "--listen {addr} without --tls-cert and --tls-key would take members' tokens and \
         inventories in plain HTTP; plain HTTP is refused except on loopback"
    ))
}

/// What the center's client-certificate refusals call its flags.
const FLEET_CLIENT_AUTH_LABELS: crate::cli::ClientAuthLabels<'static> =
    crate::cli::ClientAuthLabels {
        ca: "--tls-client-ca",
        mode: "--tls-client-auth",
        first: "--tls-cert",
        second: "--tls-key",
    };

/// What `sipnab fleet serve` was asked for.
#[derive(Debug, Clone)]
pub struct ServeArgs {
    /// `--listen`: the address to serve on.
    pub listen: String,
    /// `--store`: the store file.
    pub store: PathBuf,
    /// `--store-key-file`: the key the store is encrypted under.
    pub store_key_file: Option<PathBuf>,
    /// `--store-old-key-file`: earlier keys the store may still be under.
    pub store_old_key_files: Vec<PathBuf>,
    /// `--store-encryption`: how the store is encrypted.
    pub store_encryption: crate::app::fleet_seal::Encryption,
    /// `--signing-key-file`: the key member and reader tokens are minted with.
    pub signing_key_file: PathBuf,
    /// `--revoked-file`: token ids no longer accepted, one per line.
    pub revoked_file: Option<PathBuf>,
    /// `--tls-cert`.
    pub tls_cert: Option<String>,
    /// `--tls-key`.
    pub tls_key: Option<String>,
    /// `--tls-client-ca` and `--tls-client-auth`: the member certificates
    /// the HTTPS handshake asks for.
    pub client_auth: crate::config::ClientCertAuth,
    /// `--retention-hours`: how long call records wait in the intake and
    /// heartbeats are kept in the history store.
    pub retention_hours: u64,
    /// `--forget-after-days`: how long a member nobody heard from is kept,
    /// silent, before it is forgotten.
    pub forget_after_days: u32,
    /// `--silent-after-missed`: how many heartbeat intervals make a member
    /// silent.
    pub silent_after_missed: u32,
    /// `--alert-exec`: the command run when an alert starts or ends.
    pub alert_exec: Option<String>,
    /// `--allowed-host`: `Host` values served beyond loopback and the bound
    /// address.
    pub allowed_hosts: Vec<String>,
    /// `--rate-limit-per-peer`: requests per second per address; 0 is off.
    pub rate_limit_per_peer: u32,
    /// `--calls-retention-days`: the days of call records the history
    /// store keeps.
    pub calls_retention_days: u32,
    /// `--rollups-retention-days`: the days of rollups the history store
    /// keeps.
    pub rollups_retention_days: u32,
    /// `--calls-flush-secs`: how often the intake is filed into the
    /// history store.
    pub calls_flush_secs: u64,
    /// `--history-max-gib`: the most GiB the history store holds; 0 is no
    /// bound.
    pub history_max_gib: u32,
    /// `--tls-bind-token-to-cert`: the name in a member's certificate its
    /// token's id must be, when set.
    pub bind_token_to_cert: Option<super::fleet_gate::CertBinding>,
    /// `--sandbox`: how much of a path sandbox the center wants.
    pub sandbox: crate::sandbox::SandboxMode,
    /// `--intake-high-water-mib`: the most MiB of call records and rollups
    /// the intake holds before the center refuses more with `503`.
    pub intake_high_water_mib: u32,
    /// `--drill-token-dir`, `--drill-ca-file`, `--drill-timeout-secs` and
    /// `--drill-max-members`: how the center pulls drill-downs.
    pub drill: super::fleet_dialogs::DrillSettings,
    /// `--audit-retention-days`: the days of drill-down audit records kept.
    pub audit_retention_days: u32,
    /// `--user` and `--no-priv-drop`: the user a center started as root
    /// serves as.
    pub run_as: crate::cli::fleet_args::RunAs,
}

/// What a build without the `fleet-store` feature says where a build with
/// it keeps call history: at start, and on `GET /v1/fleet/calls`.
pub const NO_HISTORY_STORE: &str = "this build has no history store (cargo feature \
    fleet-store): it refuses call records and rollups with 422, keeps no heartbeat history, \
    and GET /v1/fleet/calls and \
    GET /v1/fleet/members/{id}/history answer 501. The gnu tarballs, the \
    .deb and .rpm packages that are not -noaudio, the macOS builds and the container image \
    have the history store; the static musl tarballs and the -noaudio packages do not";

/// What a build without the history store answers, with `422`, to a batch
/// that holds a call record or a rollup.
#[cfg(not(feature = "fleet-store"))]
pub const NO_STORE_REFUSAL: &str = "this center has no history store (cargo feature \
    fleet-store) and takes heartbeats only: it keeps no call records or rollups. Send them to \
    a center built with the history store";

/// Whether this build has the history store.
pub const HAS_HISTORY_STORE: bool = cfg!(feature = "fleet-store");

/// What the center filed into its history store since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct FilingCounts {
    /// The files written.
    pub files_written: u64,
    /// The call records in them.
    pub rows_filed: u64,
    /// The filings that failed; the records stayed in the intake, the
    /// heartbeat rows stayed waiting.
    pub failed: u64,
    /// The files of heartbeats written.
    pub heartbeat_files: u64,
    /// The heartbeats in them.
    pub heartbeats_filed: u64,
    /// The members the start took from the history store because the
    /// store file held nothing of them, or something older.
    pub members_restored: u64,
}

/// The bytes of heartbeat rows that wait for a filing at most: the bound
/// the intake has for call records.
pub const MAX_WAITING_BYTES: usize = 64 * 1024 * 1024;

/// The center a running `sipnab fleet serve` holds.
struct Center {
    /// The members.
    registry: Registry,
    /// The store file.
    store: Store,
    /// The call records the center acknowledged.
    intake: super::fleet_intake::Intake,
    /// The history store the intake is filed into.
    #[cfg(feature = "fleet-store")]
    history: super::fleet_history::History,
    /// What was filed since the center started.
    filing: FilingCounts,
    /// The heartbeat rows the history store has not yet filed. A build
    /// without the history store holds none.
    waiting: Waiting,
    /// The records of each member taken as duplicates.
    duplicates: Duplicates,
    /// Whether the store can be written.
    health: super::fleet_watch::Health,
    /// Whether the store may lack positions only the intake holds: a store
    /// append failed after the intake took the records. A filing rewrites
    /// the store before the intake lets those records go.
    store_behind: bool,
    /// `--forget-after-days`: a member not heard for this long is
    /// forgotten.
    forget_after: chrono::Duration,
    /// The members forgotten within [`EXPIRED_ALERT_FOR`], each with when.
    forgotten: Vec<(String, DateTime<Utc>)>,
    /// Called at each step of a filing of call records, by a test.
    #[cfg(all(test, feature = "fleet-store"))]
    hook: Option<FilingHook>,
}

impl Center {
    /// The center whose store is the file `store`, with its intake beside
    /// it, as both stand at `now`: members not heard for `forget` are
    /// forgotten, call records past `retention` are removed, and each
    /// member's position is past the call records the intake holds.
    /// Silence is measured from `now` for every member heard before it.
    /// Returns the center and the members forgotten.
    ///
    /// The rebuild of the member registry from the history store asks
    /// `stopped` before each file it reads. When it answers yes, the open
    /// ends with `None` and writes nothing more: the store file holds the
    /// records it held, and the intake is not opened.
    ///
    /// # Errors
    ///
    /// The store or the intake is refused or cannot be rewritten. The
    /// message names the file.
    fn open(
        store: &Path,
        keys: Arc<crate::app::fleet_seal::Keys>,
        now: DateTime<Utc>,
        (retention, forget): (chrono::Duration, chrono::Duration),
        intake_max_bytes: u64,
        stopped: &dyn Fn() -> bool,
    ) -> Result<Option<(Self, Vec<String>)>, String> {
        use super::fleet_intake::{Intake, path_for, replay};
        let (mut file, records) = Store::open(store, Arc::clone(&keys))?;
        let mut registry = Registry::from_records(records.clone());
        #[cfg(not(feature = "fleet-store"))]
        let filing = {
            // Without the history store there is no rebuild to stop.
            let _ = stopped;
            FilingCounts::default()
        };
        #[cfg(feature = "fleet-store")]
        let history = super::fleet_history::History::open(store, Arc::clone(&keys))?;
        #[cfg(feature = "fleet-store")]
        let filing = FilingCounts {
            members_restored: match restore_from_history(
                &history,
                &mut registry,
                now,
                retention,
                stopped,
            ) {
                Some(restored) => restored,
                None => return Ok(None),
            },
            ..FilingCounts::default()
        };
        let gone = registry.expire(now, forget);
        // A member could not reach a center that was not running: its
        // silence is measured from now (OPS-09).
        registry.quiet_from(now);
        let (intake, stored) =
            Intake::open(&path_for(store), keys, now, retention, intake_max_bytes)?;
        replay(&mut registry, &stored);
        // Every heartbeat the store file held may be one no history file
        // holds: the center may have stopped before it filed them. They
        // wait again; a filing leaves out the rows a file already holds.
        // A record a call record moved is the heartbeat before it, once.
        let mut waiting = Waiting::default();
        let mut seen = BTreeSet::new();
        if HAS_HISTORY_STORE {
            for record in records {
                let is_row = record.heartbeats > 0
                    && record.received_at >= now - retention
                    && seen.insert((record.member.clone(), record.heartbeats, record.received_at));
                if is_row {
                    let bytes = record_line(&record).map_or(0, |line| line.len());
                    waiting.push(record, bytes, MAX_WAITING_BYTES);
                }
            }
        }
        file.compact_with(&registry, &waiting.rows())
            .map_err(|e| format!("--store '{}': {e}", store.display()))?;
        Ok(Some((
            Self {
                registry,
                store: file,
                intake,
                #[cfg(feature = "fleet-store")]
                history,
                filing,
                waiting,
                duplicates: Duplicates::default(),
                health: super::fleet_watch::Health::default(),
                store_behind: false,
                forget_after: forget,
                forgotten: gone.iter().map(|member| (member.clone(), now)).collect(),
                #[cfg(all(test, feature = "fleet-store"))]
                hook: None,
            },
            gone,
        )))
    }

    /// File the heartbeat rows that wait into the history store of the
    /// center behind `center`. The lock is held to take the rows and to
    /// forget them, not while the files are written, so requests are
    /// answered during a filing; rows that arrive meanwhile stay waiting.
    /// `gate` is held throughout: one filing of heartbeats runs at a time.
    ///
    /// # Errors
    ///
    /// The history store cannot be written. The rows then stay waiting,
    /// and the failure is counted.
    #[cfg(feature = "fleet-store")]
    fn file_heartbeats(
        center: &parking_lot::Mutex<Self>,
        gate: &parking_lot::Mutex<()>,
    ) -> Result<super::fleet_history::Filed, String> {
        let _one_at_a_time = gate.lock();
        let (history, first, rows) = {
            let center = center.lock();
            let (first, rows) = center.waiting.snapshot();
            (center.history.clone(), first, rows)
        };
        if rows.is_empty() {
            return Ok(super::fleet_history::Filed::default());
        }
        let filed = history.file(&rows);
        let mut center = center.lock();
        match &filed {
            Ok(filed) => {
                center.waiting.filed(first, rows.len());
                let counts = &mut center.filing;
                counts.heartbeat_files = counts.heartbeat_files.saturating_add(filed.files as u64);
                counts.heartbeats_filed = counts.heartbeats_filed.saturating_add(filed.rows as u64);
            }
            Err(_) => center.filing.failed = center.filing.failed.saturating_add(1),
        }
        filed
    }

    /// File every call record the intake of the center behind `center`
    /// holds into the history store, and then take those records out of
    /// the intake. Returns what was filed.
    ///
    /// The lock is held to open the intake ([`Center::take_calls`]) and to
    /// take the filed records out of it ([`Center::calls_written`]), not
    /// while the intake is read and the files are written
    /// ([`CallsTaken::write`]), so requests are answered during a filing;
    /// records that arrive meanwhile stay in the intake. `gate` is held
    /// throughout: one filing runs at a time.
    ///
    /// A stop between the write and the end leaves the records in both;
    /// the next filing leaves out the rows a file already holds
    /// ([`super::fleet_history::History::file`]).
    ///
    /// # Errors
    ///
    /// The intake cannot be read or written again, or the history store
    /// cannot be written. The records then stay in the intake, and the
    /// failure is counted.
    #[cfg(feature = "fleet-store")]
    fn file_calls(
        center: &parking_lot::Mutex<Self>,
        gate: &parking_lot::Mutex<()>,
    ) -> Result<super::fleet_history::Filed, String> {
        let _one_at_a_time = gate.lock();
        let Some(taken) = center.lock().take_calls() else {
            return Ok(super::fleet_history::Filed::default());
        };
        let written = taken.write();
        center.lock().calls_written(written)
    }

    /// The first step of a filing of call records, under the center's
    /// lock: what the intake holds now, to be read and filed without the
    /// lock ([`CallsTaken::write`]). None when the intake holds no record.
    #[cfg(feature = "fleet-store")]
    fn take_calls(&mut self) -> Option<CallsTaken> {
        if self.intake.records() == 0 {
            return None;
        }
        Some(CallsTaken {
            history: self.history.clone(),
            snapshot: self.intake.filing(),
            #[cfg(test)]
            hook: self.hook.clone(),
        })
    }

    /// The last step of a filing of call records, under the center's lock
    /// again: the records `written` names leave the intake, and the filing
    /// is counted.
    #[cfg(feature = "fleet-store")]
    fn calls_written(
        &mut self,
        written: Result<CallsWritten, String>,
    ) -> Result<super::fleet_history::Filed, String> {
        let filed = written.and_then(|written| {
            // The records leaving the intake may carry the only note of a
            // member's position; the store takes it first, or a restart
            // takes the member's resend of them as new.
            if self.store_behind {
                self.store
                    .compact_with(&self.registry, &self.waiting.rows())
                    .map_err(|e| format!("the store was not rewritten before a filing: {e}"))?;
                self.store_behind = false;
            }
            self.intake
                .filed(written.first, written.count)
                .map(|_| written.filed)
        });
        match &filed {
            Ok(filed) => {
                self.filing.files_written =
                    self.filing.files_written.saturating_add(filed.files as u64);
                self.filing.rows_filed = self.filing.rows_filed.saturating_add(filed.rows as u64);
            }
            Err(_) => {
                self.intake.not_filed();
                self.filing.failed = self.filing.failed.saturating_add(1);
            }
        }
        filed
    }

    /// A whole filing of call records by a test that holds the center
    /// itself: the three steps of [`Center::file_calls`], one after the
    /// other.
    #[cfg(all(test, feature = "fleet-store"))]
    fn file_calls_here(&mut self) -> Result<super::fleet_history::Filed, String> {
        let Some(taken) = self.take_calls() else {
            return Ok(super::fleet_history::Filed::default());
        };
        let written = taken.write();
        self.calls_written(written)
    }

    /// Take `batch` from `member` at `peer`, received at `now`: the new
    /// call records and rollups go to the intake and the member's record to
    /// the store, each on disk before this returns, and then the registry
    /// holds what the files hold. Returns the records accepted, the
    /// duplicates, the call records stored and the rollups stored.
    ///
    /// # Errors
    ///
    /// The intake or the store could not be written. When the intake could
    /// not, the registry is unchanged, so the member's next try is taken as
    /// new. When the intake took the call records and the store then
    /// failed, the registry moves the member's position past those records
    /// and no further, as a start after a stop at that point does
    /// ([`super::fleet_intake::replay`]): the next try stores none of them
    /// twice.
    fn take(
        &mut self,
        member: &str,
        peer: &str,
        now: DateTime<Utc>,
        batch: &[Record],
    ) -> std::io::Result<(usize, usize, usize, usize)> {
        let taken = self.take_records(member, peer, now, batch);
        match &taken {
            Ok(_) => {
                if self.health.written(now) {
                    // Members were refused until now: their silence is
                    // measured from now.
                    self.registry.quiet_from(now);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::QuotaExceeded => {}
            Err(e) => {
                self.health.failed(now, &e.to_string());
                // While the store cannot be written no member is heard;
                // the center says so (`center_degraded`), not each member.
                self.registry.quiet_from(now);
            }
        }
        taken
    }

    /// [`Self::take`] without the note of the store's health.
    fn take_records(
        &mut self,
        member: &str,
        peer: &str,
        now: DateTime<Utc>,
        batch: &[Record],
    ) -> std::io::Result<(usize, usize, usize, usize)> {
        let mut plan = self.registry.plan_records(member, peer, now, batch);
        // The intake first: a record it holds is a duplicate after a
        // restart whether or not the store got the position.
        let rollups = std::mem::take(&mut plan.rollups);
        let mut calls: Vec<super::fleet_intake::IntakeRecord> = std::mem::take(&mut plan.calls)
            .into_iter()
            .map(|call| super::fleet_intake::IntakeRecord::new(member, now, call))
            .collect();
        let call_count = calls.len();
        calls.extend(
            rollups
                .iter()
                .map(|rollup| super::fleet_intake::IntakeRecord::rollup(member, now, rollup)),
        );
        self.intake.append(&calls)?;
        let sizes = match self.store.append_all(&store_lines(&plan)) {
            Ok(sizes) => sizes,
            Err(e) => {
                // The intake holds the call records. As after a stop at
                // this point, the member's position moves past them, so
                // its next try does not put them in the intake a second
                // time.
                super::fleet_intake::replay(&mut self.registry, &calls);
                self.store_behind = true;
                return Err(e);
            }
        };
        let counts = (plan.accepted, plan.duplicate, call_count, rollups.len());
        self.duplicates.count(member, plan.duplicate);
        // The rows are noted here, as the plan's commit would, and leave the
        // plan before it: the history store takes them.
        let rows = std::mem::take(&mut plan.heartbeats);
        for row in &rows {
            self.registry.saw(row);
        }
        if HAS_HISTORY_STORE {
            // The store file holds each heartbeat's row first, in order.
            for (row, bytes) in rows.into_iter().zip(sizes) {
                self.waiting.push(row, bytes, MAX_WAITING_BYTES);
            }
        }
        self.registry.commit(plan);
        Ok(counts)
    }
}

/// The records of each member the center took as duplicates since it
/// started: they are answered `200` and not stored, so they are counted
/// for the members answer and logged.
#[derive(Debug, Default)]
struct Duplicates {
    /// By member id; a member that repeated nothing is not here.
    members: BTreeMap<String, Repeats>,
}

/// One member's repeated records.
#[derive(Debug, Default)]
struct Repeats {
    /// All of them.
    total: u64,
    /// Those no log line has counted yet.
    unlogged: u64,
    /// When the last log line was written.
    logged_at: Option<DateTime<Utc>>,
}

impl Duplicates {
    /// Count `repeated` more records of `member`.
    fn count(&mut self, member: &str, repeated: usize) {
        if repeated == 0 {
            return;
        }
        let repeats = self.members.entry(member.to_string()).or_default();
        repeats.total = repeats.total.saturating_add(repeated as u64);
        repeats.unlogged = repeats.unlogged.saturating_add(repeated as u64);
    }

    /// The repeated records of `member`.
    fn of(&self, member: &str) -> u64 {
        self.members.get(member).map_or(0, |r| r.total)
    }

    /// Log, at `now`, the repeats no line has counted yet: for each member
    /// whose last line is [`DUPLICATES_LOG_SECS`] old, or, with `all`, for
    /// every member.
    fn log(&mut self, now: DateTime<Utc>, all: bool) {
        for (member, repeats) in &mut self.members {
            // A clock that stepped back does not hold the line back.
            let waits = repeats
                .logged_at
                .is_some_and(|at| (0..DUPLICATES_LOG_SECS).contains(&(now - at).num_seconds()));
            if repeats.unlogged == 0 || (waits && !all) {
                continue;
            }
            tracing::info!(
                "fleet center: {} record(s) of member '{member}' were sent again and not stored \
                 again; {} since the center started",
                repeats.unlogged,
                repeats.total
            );
            repeats.unlogged = 0;
            repeats.logged_at = Some(now);
        }
    }
}

/// A point in a filing of call records at which a test is called.
#[cfg(all(test, feature = "fleet-store"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilingStep {
    /// The intake's records were taken and are not yet read.
    Taken,
    /// The history store's files are written and the intake still holds
    /// the records.
    Written,
}

/// What a test has a filing of call records call at each [`FilingStep`].
#[cfg(all(test, feature = "fleet-store"))]
type FilingHook = Arc<dyn Fn(FilingStep) + Send + Sync>;

/// What a filing of call records took from the center under its lock
/// ([`Center::take_calls`]).
#[cfg(feature = "fleet-store")]
struct CallsTaken {
    /// The history store.
    history: super::fleet_history::History,
    /// What the intake held, not yet read.
    snapshot: Result<super::fleet_intake::Snapshot, String>,
    /// Called at each step, by a test.
    #[cfg(test)]
    hook: Option<FilingHook>,
}

/// What a filing of call records wrote ([`CallsTaken::write`]).
#[cfg(feature = "fleet-store")]
struct CallsWritten {
    /// What the history store filed.
    filed: super::fleet_history::Filed,
    /// The number of the first record filed, in the intake.
    first: u64,
    /// How many records were filed.
    count: usize,
}

#[cfg(feature = "fleet-store")]
impl CallsTaken {
    /// Read the records the intake held and file them into the history
    /// store. The center's lock is not needed and is not held: this is the
    /// part of a filing that takes time.
    ///
    /// # Errors
    ///
    /// The intake cannot be read, or the history store cannot be written.
    fn write(self) -> Result<CallsWritten, String> {
        #[cfg(test)]
        let step = |step| {
            if let Some(hook) = &self.hook {
                hook(step);
            }
        };
        #[cfg(test)]
        step(FilingStep::Taken);
        let snapshot = self.snapshot?;
        let (first, count) = (snapshot.first(), snapshot.count());
        // Call records and rollups go to their own classes. A filing that
        // fails part way leaves both in the intake; the next filing leaves
        // out the rows a file already holds.
        let (calls, rollups): (Vec<_>, Vec<_>) = snapshot
            .rows()?
            .into_iter()
            .partition(|row| row.kind.is_call());
        let rollups: Vec<super::fleet_history::RollupRow> = rollups
            .into_iter()
            .map(super::fleet_history::RollupRow)
            .collect();
        let filed = self.history.file(&calls)?.and(self.history.file(&rollups)?);
        #[cfg(test)]
        step(FilingStep::Written);
        Ok(CallsWritten {
            filed,
            first,
            count,
        })
    }
}

/// What the center watches of itself, apart from the center's lock: a
/// request is counted without waiting for a filing.
struct Watch {
    /// The answers, and the refusals since the last summary.
    requests: parking_lot::Mutex<super::fleet_watch::Requests>,
    /// The alerts that fire.
    monitor: parking_lot::Mutex<super::fleet_watch::Monitor>,
    /// `--alert-exec`.
    hook: parking_lot::Mutex<Option<super::fleet_watch::Hook>>,
    /// What the ingest took since the center started.
    ingest: parking_lot::Mutex<IngestCounts>,
    /// When the center started serving.
    started_at: DateTime<Utc>,
    /// The settings `/v1/inventory` shows.
    settings: serde_json::Value,
}

impl Watch {
    /// The watch of a center started at `started_at` with `settings`,
    /// running `alert_exec` on each alert change.
    fn new(
        started_at: DateTime<Utc>,
        settings: serde_json::Value,
        alert_exec: Option<String>,
    ) -> Self {
        Self {
            requests: parking_lot::Mutex::default(),
            monitor: parking_lot::Mutex::default(),
            hook: parking_lot::Mutex::new(alert_exec.map(super::fleet_watch::Hook::new)),
            ingest: parking_lot::Mutex::default(),
            started_at,
            settings,
        }
    }
}

/// What the ingest took since the center started.
#[derive(Debug, Clone, Copy, Default)]
struct IngestCounts {
    /// Records new to the center.
    accepted: u64,
    /// Records it already held.
    duplicate: u64,
    /// Call records stored.
    calls: u64,
    /// Rollups stored.
    rollups: u64,
}

/// What every request handler shares.
#[derive(Clone)]
struct CenterState {
    /// The members and the store, behind one lock: a heartbeat is written
    /// and applied as one step.
    center: Arc<parking_lot::Mutex<Center>>,
    /// What the center watches of itself.
    watch: Arc<Watch>,
    /// `--forget-after-days`.
    forget_after_days: u32,
    /// Verifies member and reader tokens.
    verifier: Arc<crate::auth::TokenVerifier>,
    /// The front door every route is behind.
    gate: Arc<super::fleet_gate::Gate>,
    /// `--silent-after-missed`.
    missed: u32,
    /// `--retention-hours`.
    retention_hours: u64,
    /// `--calls-retention-days`.
    calls_retention_days: u32,
    /// `--rollups-retention-days`.
    rollups_retention_days: u32,
    /// `--calls-flush-secs`. A build without the history store files
    /// nothing and does not read it.
    #[cfg(feature = "fleet-store")]
    calls_flush: std::time::Duration,
    /// `--history-max-gib` in bytes, when it sets a bound.
    #[cfg(feature = "fleet-store")]
    history_max_bytes: Option<u64>,
    /// Held while heartbeat rows are filed: the upkeep task and the stop
    /// do not file the same rows at once.
    #[cfg(feature = "fleet-store")]
    filing: Arc<parking_lot::Mutex<()>>,
    /// The members' drill reports and reach, and how the center pulls.
    drill: Arc<super::fleet_dialogs::DrillCenter>,
    /// The audit record of drill-downs.
    audit: Arc<parking_lot::Mutex<super::fleet_dialogs::Audit>>,
    /// `--audit-retention-days`.
    audit_retention_days: u32,
}

impl CenterState {
    /// The seconds a member whose batch the intake's bounds refused waits:
    /// until the next filing, or the next upkeep in a build that files
    /// nothing.
    fn intake_wait_secs(&self) -> u64 {
        #[cfg(feature = "fleet-store")]
        return self.calls_flush.as_secs().max(1);
        #[cfg(not(feature = "fleet-store"))]
        UPKEEP_EVERY.as_secs()
    }
}

/// Run `sipnab fleet serve` until SIGINT or SIGTERM. Returns the exit code:
/// 0 when stopped, 2 when the arguments, the key, the store or the listener
/// are refused.
///
/// # Side effects
///
/// Reads the signing key, binds the listener, answers `503` while it opens
/// and rewrites the store, serves until stopped, and logs.
pub fn serve(args: ServeArgs) -> i32 {
    match prepare(&args) {
        Ok(plan) => {
            // The runtime's threads start here, after the drop in `prepare`:
            // no thread of the center exists when the process changes user.
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    stderr_line!("sipnab fleet serve: the runtime did not start: {e}");
                    return 2;
                }
            };
            runtime.block_on(run(plan))
        }
        Err(e) => {
            stderr_line!("sipnab fleet serve: {e}");
            2
        }
    }
}

/// What the center reads and writes once it serves: the store file, its
/// intake and its history beside it, the directory they are rewritten in,
/// and the revocation list. A center started as root must hold these as
/// the user it drops to, and [`crate::early_exit::confine`] refuses the
/// start when it does not.
fn needs_after_the_drop(args: &ServeArgs) -> Vec<crate::early_exit::Need> {
    use crate::early_exit::{Access, Need};
    let mut needs = vec![
        Need {
            path: dir_of(&args.store),
            what: "the directory of --store",
            access: Access::WriteDir,
        },
        Need {
            path: args.store.clone(),
            what: "--store",
            access: Access::ReadWrite,
        },
        Need {
            path: super::fleet_intake::path_for(&args.store),
            what: "the intake of --store",
            access: Access::ReadWrite,
        },
        Need {
            path: super::fleet_dialogs::audit_path_for(&args.store),
            what: "the audit record of --store",
            access: Access::ReadWrite,
        },
    ];
    if let Some(dir) = &args.drill.token_dir {
        needs.push(Need {
            path: dir.clone(),
            what: "--drill-token-dir",
            access: Access::ReadDir,
        });
    }
    if let Some(ca) = &args.drill.ca_file {
        needs.push(Need {
            path: ca.clone(),
            what: "--drill-ca-file",
            access: Access::Read,
        });
    }
    #[cfg(feature = "fleet-store")]
    needs.extend(crate::early_exit::tree_needs(
        &super::fleet_history::dir_for(&args.store),
        super::fleet::HISTORY_OF_STORE,
    ));
    if let Some(revoked) = &args.revoked_file {
        needs.push(Need {
            path: revoked.clone(),
            what: "--revoked-file",
            access: Access::Read,
        });
    }
    needs
}

/// Check the arguments, read the keys and bind as the user the center was
/// started as; drop when that user is root. The store is opened after,
/// as the user the center serves as, by [`open_center`] while the listener
/// answers `503`.
///
/// Nothing is created before the drop, so a start refused there leaves no
/// file of root behind.
fn prepare(args: &ServeArgs) -> Result<ServePlan, String> {
    use std::io::Read as _;
    let addr = crate::output::api::parse_bind_addr(&args.listen)
        .map_err(|e| format!("--listen {}: {e}", args.listen))?;
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(_), Some(_)) => true,
        (None, None) => false,
        _ => return Err("--tls-cert and --tls-key go together".to_string()),
    };
    if let Some(refusal) = plain_http_refusal(addr, tls) {
        return Err(refusal);
    }
    crate::cli::client_auth_problem(FLEET_CLIENT_AUTH_LABELS, &args.client_auth, tls)?;
    drill_settings_problem(&args.drill)?;
    let mut key = String::new();
    crate::privilege::open_private_file(&args.signing_key_file, "--signing-key-file")?
        .read_to_string(&mut key)
        .map_err(|e| {
            format!(
                "--signing-key-file '{}': {e}",
                args.signing_key_file.display()
            )
        })?;
    let key = key.trim();
    if key.is_empty() {
        return Err(format!(
            "--signing-key-file '{}' is empty",
            args.signing_key_file.display()
        ));
    }
    let verifier = center_verifier(key.as_bytes(), args.revoked_file.clone());
    if args.bind_token_to_cert.is_some()
        && args.client_auth.effective_mode() != crate::config::ClientAuthMode::Required
    {
        return Err(
            "--tls-bind-token-to-cert needs --tls-client-ca with --tls-client-auth required: \
             a token is bound to the certificate of every request"
                .to_string(),
        );
    }
    let keys = store_keys(args)?;
    let server_config = crate::output::api::ApiServerConfig {
        max_conn: 0,
        tls_cert: args.tls_cert.clone(),
        tls_key: args.tls_key.clone(),
        client_auth: args.client_auth.clone(),
        allowed_hosts: args.allowed_hosts.clone(),
        // The fleet center serves its own routes, not the capture API's.
        console: false,
    };
    // The last step as the starting user: the TLS files are read and the
    // port is bound, which a port below 1024 needs root for.
    let listener = crate::output::api::prepare_listener(addr, &verifier, &server_config)
        .map_err(|e| e.to_string())?;
    crate::early_exit::confine(
        "fleet serve",
        args.run_as.asked(),
        &needs_after_the_drop(args),
    )
    .map_err(|e| e.strip_prefix("fleet serve: ").unwrap_or(&e).to_string())?;
    // After the drop and before the runtime's threads start: the ruleset
    // binds this thread and the threads it starts after.
    install_sandbox(
        args.sandbox,
        &sandbox_paths(args),
        args.alert_exec.is_some(),
    )?;
    let opening = Opening {
        store: args.store.clone(),
        keys,
        verifier,
        rate_limit_per_peer: args.rate_limit_per_peer,
        bind_token_to_cert: args.bind_token_to_cert,
        missed: args.silent_after_missed,
        retention_hours: args.retention_hours,
        forget_after_days: args.forget_after_days,
        alert_exec: args.alert_exec.clone(),
        settings: serde_json::json!({
            "listen": args.listen,
            "tls": tls,
            "retention_hours": args.retention_hours,
            "forget_after_days": args.forget_after_days,
            "silent_after_missed": args.silent_after_missed,
            "calls_retention_days": args.calls_retention_days,
            "rollups_retention_days": args.rollups_retention_days,
            "calls_flush_secs": args.calls_flush_secs,
            "history_max_gib": args.history_max_gib,
            "history_store": HAS_HISTORY_STORE,
            "alert_exec": args.alert_exec.is_some(),
            "revoked_file": args.revoked_file.is_some(),
        }),
        calls_retention_days: args.calls_retention_days,
        rollups_retention_days: args.rollups_retention_days,
        #[cfg(feature = "fleet-store")]
        calls_flush_secs: args.calls_flush_secs,
        #[cfg(feature = "fleet-store")]
        history_max_bytes: history_max_bytes(args.history_max_gib),
        intake_max_bytes: u64::from(args.intake_high_water_mib) << 20,
        drill: args.drill.clone(),
        audit_retention_days: args.audit_retention_days,
    };
    Ok(ServePlan {
        listener: (addr, listener),
        server_config,
        opening,
    })
}

/// The directory `path` is in: for `--store`, the directory its intake
/// and its history are in and its rewrites are made in.
fn dir_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// The paths the center reaches once it serves: the directory of
/// `--store`, to write in, and the directory of `--revoked-file`, to read.
/// The directory and not the file: an editor that saves the list writes a
/// new file in its place, which a rule on the old file would not reach.
/// The keys and the TLS files were read before.
///
/// With `--drill-token-dir`, also what a pull reads when it is made: that
/// directory, the directory of the CA its TLS trusts, and the resolver's
/// files ([`super::fleet_dialogs::resolver_paths`]).
fn sandbox_paths(args: &ServeArgs) -> crate::sandbox::SandboxPaths {
    let mut paths = crate::sandbox::SandboxPaths {
        output_dirs: vec![dir_of(&args.store)],
        read_files: args.revoked_file.iter().map(|file| dir_of(file)).collect(),
        ..crate::sandbox::SandboxPaths::default()
    };
    if let Some(tokens) = &args.drill.token_dir {
        paths.read_files.push(tokens.clone());
        let ca = args
            .drill
            .ca_file
            .clone()
            .or_else(crate::tls_files::host_ca_bundle);
        paths.read_files.extend(ca.iter().map(|file| dir_of(file)));
        paths.resolver_files = super::fleet_dialogs::resolver_paths(Path::new("/etc/resolv.conf"));
    }
    paths
}

/// Install the path sandbox `mode` asks for over `paths`, and log what is
/// in force. With `runs_commands` (`--alert-exec`) none is installed: the
/// command would inherit it and reach neither its shell nor its own files.
///
/// # Errors
///
/// `mode` is [`crate::sandbox::SandboxMode::Required`] and no sandbox is in
/// force; the message gives the kernel's or the install's reason.
fn install_sandbox(
    mode: crate::sandbox::SandboxMode,
    paths: &crate::sandbox::SandboxPaths,
    runs_commands: bool,
) -> Result<(), String> {
    use crate::sandbox::{LandlockStatus, SandboxMode};
    if mode == SandboxMode::Off {
        return Ok(());
    }
    let status = if runs_commands {
        LandlockStatus::Failed {
            reason: "--alert-exec is set, and its command would run inside the sandbox, where it \
                     reaches neither its shell nor its own files"
                .to_string(),
        }
    } else {
        crate::sandbox::install(paths)
    };
    let reason = match status {
        LandlockStatus::Enforced { abi, rules } => {
            tracing::info!(
                "fleet center: path sandbox in force (Landlock ABI {abi}, {rules} path rule(s)): \
                 no file outside the directories of --store, --revoked-file and --drill-token-dir, \
                 the drill-downs' CA and the resolver's files can be opened"
            );
            return Ok(());
        }
        LandlockStatus::Disabled => "no install was attempted".to_string(),
        LandlockStatus::Unsupported { reason } | LandlockStatus::Failed { reason } => reason,
    };
    if mode == SandboxMode::Required {
        return Err(format!(
            "--sandbox required: no path sandbox is in force: {reason}. Use --sandbox \
             best-effort to serve without one"
        ));
    }
    tracing::warn!(
        "fleet center: path sandbox NOT in force: {reason}. The center serves without one; \
         --sandbox required refuses to start instead"
    );
    Ok(())
}

/// The verifier of a center whose tokens are signed with `key`, under the
/// revocation file `revoked`: tokens of the audience
/// [`crate::auth::AUDIENCE_FLEET`], and, for this release, those of
/// [`crate::auth::AUDIENCE_API`] minted before it, which the front door
/// warns of ([`super::fleet_gate::front`]).
fn center_verifier(key: &[u8], revoked: Option<PathBuf>) -> crate::auth::TokenVerifier {
    crate::auth::TokenVerifier::new(crate::auth::VerifierConfig {
        signing_keys: vec![key.to_vec()],
        static_keys: Vec::new(),
        revoked_file: revoked,
        audience: crate::auth::AUDIENCE_FLEET.to_string(),
    })
    .accepting_legacy_audience(crate::auth::AUDIENCE_API)
}

/// What `sipnab fleet serve` holds once it is bound and has dropped
/// privileges: the listener, the server's settings, and what the center is
/// opened with.
struct ServePlan {
    /// The address asked for and the bound listener.
    listener: (std::net::SocketAddr, crate::output::api::ApiListener),
    /// The server's settings.
    server_config: crate::output::api::ApiServerConfig,
    /// What the center is opened with.
    opening: Opening,
}

/// What the center is opened with, as the user it serves as.
struct Opening {
    /// `--store`.
    store: PathBuf,
    /// The keys of the store.
    keys: Arc<crate::app::fleet_seal::Keys>,
    /// The verifier of the tokens.
    verifier: crate::auth::TokenVerifier,
    /// `--rate-limit-per-peer`.
    rate_limit_per_peer: u32,
    /// `--tls-bind-token-to-cert`.
    bind_token_to_cert: Option<super::fleet_gate::CertBinding>,
    /// `--silent-after-missed`.
    missed: u32,
    /// `--retention-hours`.
    retention_hours: u64,
    /// `--forget-after-days`.
    forget_after_days: u32,
    /// `--alert-exec`.
    alert_exec: Option<String>,
    /// The settings `/v1/inventory` shows.
    settings: serde_json::Value,
    /// `--calls-retention-days`.
    calls_retention_days: u32,
    /// `--rollups-retention-days`.
    rollups_retention_days: u32,
    /// `--calls-flush-secs`.
    #[cfg(feature = "fleet-store")]
    calls_flush_secs: u64,
    /// `--history-max-gib` in bytes, when it sets a bound.
    #[cfg(feature = "fleet-store")]
    history_max_bytes: Option<u64>,
    /// `--intake-high-water-mib` in bytes.
    intake_max_bytes: u64,
    /// How the center pulls drill-downs.
    drill: super::fleet_dialogs::DrillSettings,
    /// `--audit-retention-days`.
    audit_retention_days: u32,
}

/// Refuse drill settings that cannot work, at start: a token directory
/// that is not a directory, or a CA file that does not load.
fn drill_settings_problem(drill: &super::fleet_dialogs::DrillSettings) -> Result<(), String> {
    if let Some(dir) = &drill.token_dir
        && !dir.is_dir()
    {
        return Err(format!(
            "--drill-token-dir '{}' is not a directory",
            dir.display()
        ));
    }
    if let Some(ca) = &drill.ca_file {
        super::https_client::client_config(
            Some(ca),
            None,
            &crate::tls_files::TrustNames {
                ca: "--drill-ca-file",
                extra: "--drill-ca-file",
                issuer: "the fleet members' issuer",
            },
        )?;
    }
    Ok(())
}

/// `--history-max-gib` in bytes; `None` for 0, which sets no bound.
#[cfg(feature = "fleet-store")]
fn history_max_bytes(gib: u32) -> Option<u64> {
    (gib > 0).then(|| u64::from(gib) << 30)
}

/// Open the center as `opening` describes: the store, its intake and its
/// history, the rebuild of the member registry, then the start's filing
/// and retention. `stopped` is asked between the rebuild's files; when a
/// stop was asked for there, the answer is `None` and nothing more is
/// written. A stop asked for after the rebuild does not end the filing.
///
/// # Errors
///
/// The store, the intake or the history store is refused.
fn open_center(
    opening: Opening,
    stopped: &dyn Fn() -> bool,
) -> Result<Option<CenterState>, String> {
    let Some((center, gone)) = Center::open(
        &opening.store,
        Arc::clone(&opening.keys),
        Utc::now(),
        (
            retention(opening.retention_hours),
            forget_after(opening.forget_after_days),
        ),
        opening.intake_max_bytes,
        stopped,
    )?
    else {
        tracing::info!(
            "fleet center: the stop ended the rebuild of the member list at start; the store was \
             not rewritten"
        );
        return Ok(None);
    };
    // After the store, whose refusal of a wrong key comes first.
    let audit = super::fleet_dialogs::Audit::open(
        &super::fleet_dialogs::audit_path_for(&opening.store),
        opening.keys,
        Utc::now(),
        opening.audit_retention_days,
    )?;
    let center = Arc::new(parking_lot::Mutex::new(center));
    start_history(
        &center,
        opening.calls_retention_days,
        opening.rollups_retention_days,
        opening.retention_hours,
    );
    {
        let center = center.lock();
        tracing::info!(
            "fleet center store '{}': {} member(s), {} not heard for --forget-after-days {} \
             forgotten; {} call record(s) in its intake",
            opening.store.display(),
            center.registry.records().len(),
            gone.len(),
            opening.forget_after_days,
            center.intake.records()
        );
    }
    log_forgotten(&gone, opening.forget_after_days);
    let verifier = Arc::new(opening.verifier);
    Ok(Some(CenterState {
        center,
        watch: Arc::new(Watch::new(Utc::now(), opening.settings, opening.alert_exec)),
        forget_after_days: opening.forget_after_days,
        gate: Arc::new(super::fleet_gate::Gate::new(
            Arc::clone(&verifier),
            opening.rate_limit_per_peer,
            opening.bind_token_to_cert,
        )),
        verifier,
        missed: opening.missed,
        retention_hours: opening.retention_hours,
        calls_retention_days: opening.calls_retention_days,
        rollups_retention_days: opening.rollups_retention_days,
        #[cfg(feature = "fleet-store")]
        calls_flush: std::time::Duration::from_secs(opening.calls_flush_secs),
        #[cfg(feature = "fleet-store")]
        history_max_bytes: opening.history_max_bytes,
        #[cfg(feature = "fleet-store")]
        filing: Arc::new(parking_lot::Mutex::new(())),
        drill: Arc::new(super::fleet_dialogs::DrillCenter::new(opening.drill)),
        audit: Arc::new(parking_lot::Mutex::new(audit)),
        audit_retention_days: opening.audit_retention_days,
    }))
}

/// As the center starts: file what the intake and the store file held
/// when it last stopped and remove the days past `retention_days` of call
/// records, `rollup_days` of rollups and `retention_hours` of heartbeats,
/// logging each. A build without the history store says so instead, once.
fn start_history(
    center: &parking_lot::Mutex<Center>,
    retention_days: u32,
    rollup_days: u32,
    retention_hours: u64,
) {
    #[cfg(feature = "fleet-store")]
    {
        tracing::info!(
            "fleet center history store '{}': call records are kept {retention_days} day(s), \
             rollups {rollup_days} day(s), heartbeats {retention_hours} hour(s)",
            center.lock().history.dir().display()
        );
        // Nothing else files yet: the gate is this function's own.
        let gate = parking_lot::Mutex::new(());
        file_and_log(center, &gate);
        expire_history(
            center,
            &gate,
            Utc::now(),
            retention_days,
            rollup_days,
            retention_hours,
        );
        file_heartbeats_and_log(center, &gate);
    }
    #[cfg(not(feature = "fleet-store"))]
    {
        let _ = (center, retention_days, rollup_days, retention_hours);
        tracing::warn!("fleet center: {NO_HISTORY_STORE}");
    }
}

/// File the heartbeat rows that wait and log what was filed, or why it
/// was not.
#[cfg(feature = "fleet-store")]
fn file_heartbeats_and_log(center: &parking_lot::Mutex<Center>, gate: &parking_lot::Mutex<()>) {
    match Center::file_heartbeats(center, gate) {
        Ok(filed) if filed.rows > 0 => tracing::debug!(
            "fleet center: filed {} heartbeat(s) in {} file(s) of the history store",
            filed.rows,
            filed.files
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(
            "fleet center: the heartbeats were not filed and wait in the store file: {e}"
        ),
    }
}

/// The newest heartbeat the history store holds of each member the
/// registry holds nothing of, or something older, goes into `registry`,
/// with the member's position moved past the call records the store filed
/// after that heartbeat. Returns how many members were taken. A file that
/// cannot be read is logged and restores nothing. `stopped` is asked
/// before each file; `None` when it answered yes, and `registry` is then
/// not to be kept.
#[cfg(feature = "fleet-store")]
fn restore_from_history(
    history: &super::fleet_history::History,
    registry: &mut Registry,
    now: DateTime<Utc>,
    retention: chrono::Duration,
    stopped: &dyn Fn() -> bool,
) -> Option<u64> {
    let unread = |file: &str, why: &str| {
        tracing::warn!(
            "fleet center: the history store: {file} was not read for the member registry: {why}"
        );
    };
    let known: BTreeMap<String, DateTime<Utc>> = registry
        .records()
        .iter()
        .map(|r| (r.member.clone(), r.received_at))
        .collect();
    let oldest = super::fleet_history::oldest_kept_at(now, retention);
    let Some(found) = newest_in_history(history, oldest, &known, &unread, stopped) else {
        return Some(0);
    };
    if found.stopped {
        return None;
    }
    // The members taken, each with the receive time of its heartbeat: the
    // call records the store filed after it are read in one pass.
    let mut since = BTreeMap::new();
    for record in found.members {
        let (member, at) = (record.member.clone(), record.received_at);
        if registry.restore(record) {
            since.insert(member, at);
        }
    }
    let restored = since.len() as u64;
    if !move_past_filed_calls(history, registry, &since, &unread, stopped) {
        return None;
    }
    if restored > 0 {
        tracing::info!(
            "fleet center: {restored} member(s) the store file held nothing of, or an older \
             heartbeat of, were taken from the history store"
        );
    }
    Some(restored)
}

/// The newest heartbeats the history store holds for a registry that
/// `known` describes, from the days from `oldest` on
/// ([`super::fleet_history::History::newest_heartbeats`]), or nothing when
/// the store's directories cannot be read. A file that cannot be read goes
/// to `unread` with the reason, and files left unread at the bound are
/// logged.
#[cfg(feature = "fleet-store")]
fn newest_in_history(
    history: &super::fleet_history::History,
    oldest: chrono::NaiveDate,
    known: &BTreeMap<String, DateTime<Utc>>,
    unread: &dyn Fn(&str, &str),
    stopped: &dyn Fn() -> bool,
) -> Option<super::fleet_history::Restored> {
    let found = match history.newest_heartbeats_until(
        oldest,
        known,
        super::fleet_history::MAX_FILES_PER_QUESTION,
        stopped,
    ) {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!("fleet center: the member registry was not checked against {e}");
            return None;
        }
    };
    for (file, why) in &found.refused {
        unread(file, why);
    }
    if found.files_not_read > 0 {
        tracing::warn!(
            "fleet center: the member registry was rebuilt from the newest {} file(s) of \
             heartbeats; {} older file(s) were not read",
            found.files_read,
            found.files_not_read
        );
    }
    Some(found)
}

/// Move the position of each member of `since`, a member the start took
/// from the heartbeat history, past the call records the history store
/// filed at or after that member's instant, so a record the member sends
/// again is a duplicate. The files are read in one pass for all of them. A
/// file that cannot be read goes to `unread` with the reason. `stopped` is
/// asked before each file; false when it answered yes, and nothing moved.
#[cfg(feature = "fleet-store")]
fn move_past_filed_calls(
    history: &super::fleet_history::History,
    registry: &mut Registry,
    since: &BTreeMap<String, DateTime<Utc>>,
    unread: &dyn Fn(&str, &str),
    stopped: &dyn Fn() -> bool,
) -> bool {
    let restored = since.len();
    match history.calls_after_until(since, super::fleet_history::MAX_FILES_PER_QUESTION, stopped) {
        Ok(calls) if calls.stopped => return false,
        Ok(calls) => {
            super::fleet_intake::replay(registry, &calls.rows);
            for (file, why) in &calls.refused {
                unread(file, why);
            }
            if calls.files_not_read > 0 {
                tracing::warn!(
                    "fleet center: the positions of {restored} restored member(s) were moved \
                     past the call records of the newest {} file(s); {} older file(s) were not \
                     read",
                    calls.files_read,
                    calls.files_not_read
                );
            }
        }
        Err(e) => unread("the call records of the restored members", &e),
    }
    true
}

/// File the intake into the history store and log what was filed, or why
/// it was not.
#[cfg(feature = "fleet-store")]
fn file_and_log(center: &parking_lot::Mutex<Center>, gate: &parking_lot::Mutex<()>) {
    match Center::file_calls(center, gate) {
        Ok(filed) if filed.rows > 0 || filed.already > 0 => tracing::info!(
            "fleet center: filed {} call record(s) and rollup(s) in {} file(s) of the history \
             store; {} were in it already",
            filed.rows,
            filed.files,
            filed.already
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(
            "fleet center: the call records and rollups were not filed and stay in the intake: \
             {e}"
        ),
    }
}

/// Remove the days of call records past `retention_days`, the days of
/// rollups past `rollup_days` and the days of heartbeats past
/// `retention_hours` at `now` from the history store of the center behind
/// `center`, and log what went and what was left. Each class goes at its
/// own retention and no other's.
///
/// The center's lock is held only to take the history store, not while
/// the days are removed. `gate` is held throughout, so no filing writes a
/// file while the days are removed.
#[cfg(feature = "fleet-store")]
fn expire_history(
    center: &parking_lot::Mutex<Center>,
    gate: &parking_lot::Mutex<()>,
    now: DateTime<Utc>,
    retention_days: u32,
    rollup_days: u32,
    retention_hours: u64,
) {
    use super::fleet_history::{CLASS_CALLS, CLASS_MEMBERS, CLASS_ROLLUPS, oldest_kept_at};
    let _no_filing = gate.lock();
    let history = center.lock().history.clone();
    let calls = history.expire(CLASS_CALLS, now.date_naive(), retention_days);
    let past = format!("--calls-retention-days {retention_days}");
    log_expired(calls, "call records", &past);
    let rollups = history.expire(CLASS_ROLLUPS, now.date_naive(), rollup_days);
    let past = format!("--rollups-retention-days {rollup_days}");
    log_expired(rollups, "rollups", &past);
    let oldest = oldest_kept_at(now, retention(retention_hours));
    let heartbeats = history.expire_before(CLASS_MEMBERS, oldest);
    let past = format!("--retention-hours {retention_hours}");
    log_expired(heartbeats, "heartbeats", &past);
    compact_history(&history, now);
}

/// Remove the files of the history store that compacted files replaced
/// ([`super::fleet_history::History::settle_compaction`]), then compact the
/// closed days of each class ([`super::fleet_history::History::compact`]),
/// at most [`super::fleet_history::COMPACT_PASS_BYTES`] of each class,
/// logging what was done and what was not.
#[cfg(feature = "fleet-store")]
fn compact_history(history: &super::fleet_history::History, now: DateTime<Utc>) {
    use super::fleet_history::{
        CLASS_CALLS, CLASS_MEMBERS, CLASS_ROLLUPS, COMPACT_PASS_BYTES, Compacted, RollupRow,
    };
    let today = now.date_naive();
    let passes: [(&str, &str, Compacted); 3] = [
        (
            CLASS_CALLS,
            "call records",
            history.compact::<super::fleet_intake::IntakeRecord>(today, COMPACT_PASS_BYTES),
        ),
        (
            CLASS_ROLLUPS,
            "rollups",
            history.compact::<RollupRow>(today, COMPACT_PASS_BYTES),
        ),
        (
            CLASS_MEMBERS,
            "heartbeats",
            history.compact::<MemberRecord>(today, COMPACT_PASS_BYTES),
        ),
    ];
    for (class, what, compacted) in passes {
        log_compacted(
            what,
            &compacted,
            &history.settle_compaction(class, now.into()),
        );
    }
}

/// Log what one compaction pass of `what` did, `compacted`, what the
/// removal of the files compacted files replaced did, `settled`, and what
/// either left.
#[cfg(feature = "fleet-store")]
fn log_compacted(
    what: &str,
    compacted: &super::fleet_history::Compacted,
    settled: &super::fleet_history::Compacted,
) {
    if settled.removed > 0 {
        tracing::info!(
            "fleet center: removed {} file(s) of {what} that compacted files replaced",
            settled.removed
        );
    }
    if compacted.files_out > 0 {
        tracing::info!(
            "fleet center: compacted {} file(s) of {what} ({} bytes) into {}, {} row(s)",
            compacted.files_in,
            compacted.bytes_read,
            compacted.files_out,
            compacted.rows
        );
    }
    for left in compacted.left.iter().chain(&settled.left) {
        tracing::warn!("fleet center: compaction of the history store: {left}");
    }
}

/// Keep the history store of the center behind `state` within
/// `--history-max-gib`, removing whole days oldest first, each logged; the
/// day `today` is never removed. `false` when it is still over the bound:
/// the filing then waits, logged, and the intake's bounds make the members
/// wait. Always `true` without a bound.
#[cfg(feature = "fleet-store")]
fn history_has_room(state: &CenterState, today: chrono::NaiveDate) -> bool {
    let Some(max) = state.history_max_bytes else {
        return true;
    };
    let _no_filing = state.filing.lock();
    let history = state.center.lock().history.clone();
    let shrunk = history.shrink_to(max, today);
    let held = shrunk.map(|(removed, held)| {
        log_history_removed(&removed, max);
        held
    });
    history_within(held, max)
}

/// Whether the history store, `held` bytes after `--history-max-gib`'s
/// removals, is within `max` bytes; logs an error when it is not, or when
/// its size could not be read.
#[cfg(feature = "fleet-store")]
fn history_within(held: Result<u64, String>, max: u64) -> bool {
    match held {
        Ok(held) if held > max => {
            tracing::error!(
                "fleet center: the history store holds {held} bytes, over --history-max-gib {} \
                 with no day before today left to remove: the intake is not filed, and members \
                 are refused once it is full; raise --history-max-gib",
                max >> 30
            );
            false
        }
        Ok(_) => true,
        Err(e) => {
            tracing::error!(
                "fleet center: the size of the history store could not be read, so the intake \
                 is not filed: {e}"
            );
            false
        }
    }
}

/// Log each day `--history-max-gib` (`max` bytes) removed, and what of it
/// was left.
#[cfg(feature = "fleet-store")]
fn log_history_removed(removed: &[(chrono::NaiveDate, super::fleet_history::Expired)], max: u64) {
    for (date, expired) in removed {
        tracing::warn!(
            "fleet center: the history store was over --history-max-gib {}: the day {date} ({} \
             file(s)) was removed",
            max >> 30,
            expired.files
        );
        for left in &expired.left {
            tracing::warn!("fleet center: over --history-max-gib and not removed: {left}");
        }
    }
}

/// Log what a retention pass removed of `what` past the setting `past`,
/// and what it left.
#[cfg(feature = "fleet-store")]
fn log_expired(done: Result<super::fleet_history::Expired, String>, what: &str, past: &str) {
    match done {
        Ok(expired) => {
            if expired.days > 0 || expired.files > 0 {
                tracing::info!(
                    "fleet center: {} day(s) and {} file(s) of {what} past {past} were removed",
                    expired.days,
                    expired.files
                );
            }
            for left in &expired.left {
                tracing::warn!("fleet center: past {past} and not removed: {left}");
            }
        }
        Err(e) => tracing::warn!("fleet center: retention of the history store: {e}"),
    }
}

/// The keys `sipnab fleet serve` encrypts its store with, read from the
/// files the arguments name.
///
/// # Errors
///
/// `--store-encryption` names a value this build cannot run, no
/// `--store-key-file` was given, or a key file is refused. The center
/// stores nothing in clear, so it does not start without a key.
fn store_keys(args: &ServeArgs) -> Result<Arc<crate::app::fleet_seal::Keys>, String> {
    use crate::app::fleet_seal::{Keys, read_key_file};
    if let Some(why) = args.store_encryption.unavailable() {
        return Err(why);
    }
    let file = args.store_key_file.as_ref().ok_or(
        "--store-key-file is required: the center encrypts everything it stores. Create a \
         key with `sipnab fleet keygen --out FILE` and pass --store-key-file FILE",
    )?;
    let current = read_key_file(file, "--store-key-file")?;
    let old = args
        .store_old_key_files
        .iter()
        .map(|file| read_key_file(file, "--store-old-key-file"))
        .collect::<Result<Vec<_>, _>>()?;
    tracing::info!(
        "fleet center store encryption {}, key id {}, {} old key(s)",
        args.store_encryption.as_str(),
        current.id(),
        old.len()
    );
    Ok(Arc::new(Keys::new(current, old)))
}

/// `--forget-after-days` as a span.
fn forget_after(days: u32) -> chrono::Duration {
    chrono::Duration::days(i64::from(days))
}

/// Log the members forgotten, by id, in one line.
fn log_forgotten(gone: &[String], days: u32) {
    if !gone.is_empty() {
        tracing::warn!(
            "fleet center: {} member(s) not heard for --forget-after-days {days} were forgotten: \
             {}; their alerts end, and member_expired fires for {} minutes",
            gone.len(),
            super::fleet_watch::named(gone.iter().map(String::as_str)),
            EXPIRED_ALERT_FOR.num_minutes()
        );
    }
}

/// `--retention-hours` as a duration.
fn retention(hours: u64) -> chrono::Duration {
    chrono::Duration::hours(i64::try_from(hours).unwrap_or(i64::MAX / 3600))
}

/// The cause a request is answered `503` with while the center opens.
pub(crate) const REBUILDING: &str = if HAS_HISTORY_STORE {
    "the center is rebuilding its member list from the history store"
} else {
    "the center is opening its store"
};

/// The seconds of `Retry-After` in the `503` a request gets while the
/// center opens.
pub(crate) const RETRY_DURING_REBUILD_SECS: u64 = 5;

/// Open the center while the bound listener answers `503`, then serve
/// until SIGINT or SIGTERM, keeping the store.
async fn run(plan: ServePlan) -> i32 {
    // First, before the store is read: a stop during the rebuild at start
    // must reach the handler, not the default action, which ends the
    // process at once (FLEET-START-STOP-SIGNAL-BEFORE-HANDLER), and a
    // supervisor that reads the line below and sends SIGTERM must too
    // (FLEET-SERVE-STOP-BEFORE-HANDLER).
    let stop = StopSignals::register();
    let ServePlan {
        listener: (addr, listener),
        server_config,
        opening,
    } = plan;
    let bound = listener.local_addr().unwrap_or(addr);
    let scheme = if listener.is_tls() { "HTTPS" } else { "HTTP" };
    let hosts = crate::host_allowlist::HostAllowlist::new(bound, &server_config.allowed_hosts);
    let slot = Arc::new(std::sync::OnceLock::new());
    let front = crate::output::api::with_host_allowlist(front_router(Arc::clone(&slot)), hosts);
    tracing::info!("fleet center answering 503 on {bound} until it serves: {REBUILDING}");
    serve_through_the_rebuild(
        listener,
        front,
        slot,
        stop.requested(),
        move |stopped: &dyn Fn() -> bool| open_center(opening, stopped),
        format!("fleet center serving {scheme} on {bound}"),
    )
    .await
}

/// The routes of the center behind `slot`: each request goes to the
/// router `slot` holds, or, while it holds none, is answered `503` with
/// `Retry-After` and [`REBUILDING`].
///
/// `GET /healthz` is answered here, without a token, while the center
/// opens too: the process is alive. `GET /readyz` is the center's own
/// once it serves ([`readyz`]); before, it is the `503` above.
pub(crate) fn front_router(slot: Arc<std::sync::OnceLock<axum::Router>>) -> axum::Router {
    axum::Router::new()
        .route("/healthz", axum::routing::get(healthz))
        .fallback(answer_or_wait)
        .with_state(slot)
}

/// `GET /healthz`: `200` while the process answers. No token: it says
/// nothing but that.
async fn healthz() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({"status": "alive"}))
}

/// `GET /readyz`: `200` when the center serves and can write its store;
/// `503` with the error and `Retry-After` when it cannot. No token: it
/// says no more than a member's `503` does. While the center opens, the
/// front answers it `503` ([`REBUILDING`]).
async fn readyz(
    axum::extract::State(state): axum::extract::State<CenterState>,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    let health = with_center(&state, |center| center.health.json()).await?;
    if health["store_writable"] == serde_json::json!(true) {
        return Ok(axum::Json(serde_json::json!({"status": "ready"})));
    }
    Err(crate::output::api::Problem::detailed(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "the center cannot write its store since {}: {}",
            health["degraded_since"].as_str().unwrap_or_default(),
            health["last_error"].as_str().unwrap_or_default()
        ),
    )
    .retry_after(STORE_RETRY_SECS))
}

/// `f` of the center, run on a thread that may block: the center's lock is
/// held while a store is written, and a request does not hold a thread of
/// the runtime while it waits for it (FD-18).
async fn with_center<T: Send + 'static>(
    state: &CenterState,
    f: impl FnOnce(&mut Center) -> T + Send + 'static,
) -> Result<T, crate::output::api::Problem> {
    let center = Arc::clone(&state.center);
    tokio::task::spawn_blocking(move || f(&mut center.lock()))
        .await
        .map_err(|_| {
            crate::output::api::Problem::new(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
        })
}

/// The answer of the router `slot` holds, or the `503` of a center that is
/// not open yet.
async fn answer_or_wait(
    axum::extract::State(slot): axum::extract::State<Arc<std::sync::OnceLock<axum::Router>>>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    use tower::ServiceExt as _;
    match slot.get() {
        Some(router) => match router.clone().oneshot(req).await {
            Ok(answer) => answer,
            Err(never) => match never {},
        },
        None => crate::output::api::Problem::detailed(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            REBUILDING,
        )
        .retry_after(RETRY_DURING_REBUILD_SECS)
        .into_response(),
    }
}

/// Serve `front` on `listener` while `open` opens the center in a thread
/// of its own, then put the center's routes in `slot`, log `serving`, and
/// serve until the server fails (2) or `stop` resolves (0); the store is
/// rewritten on the way out.
///
/// `open` is given whether a stop was asked for; it answers `None` when
/// the stop ended its rebuild, and the center then ends with 0 and writes
/// nothing. A stop asked for after the rebuild waits for `open` to end,
/// then rewrites. `open` refused or ended in a panic: 2.
async fn serve_through_the_rebuild<O>(
    listener: crate::output::api::ApiListener,
    front: axum::Router,
    slot: Arc<std::sync::OnceLock<axum::Router>>,
    stop: impl std::future::Future<Output = ()>,
    open: O,
    serving: String,
) -> i32
where
    O: FnOnce(&dyn Fn() -> bool) -> Result<Option<CenterState>, String> + Send + 'static,
{
    let served = crate::output::api::serve_router_timed(
        listener,
        front,
        super::fleet_gate::HEADER_READ_TIMEOUT,
    );
    tokio::pin!(served);
    tokio::pin!(stop);
    let (state, stop_asked) = match start(open, served.as_mut(), stop.as_mut()).await {
        Started::Open(state, stop_asked) => (state, stop_asked),
        Started::Ended(code) => return code,
    };
    let code = if stop_asked {
        0
    } else {
        let _ = slot.set(router(state.clone()));
        tracing::info!("{serving}");
        tokio::spawn(upkeep(state.clone()));
        tokio::select! {
            served = served.as_mut() => exit_code(served),
            () = stop.as_mut() => {
                tracing::info!("fleet center stopping: a stop was asked for");
                0
            }
        }
    };
    state.center.lock().duplicates.log(Utc::now(), true);
    rewrite_on_exit(&state);
    code
}

/// How the start of a center ended, for [`serve_through_the_rebuild`].
enum Started {
    /// The center is open, and whether a stop was asked for while it
    /// opened.
    Open(CenterState, bool),
    /// The center ends with this exit code and writes nothing more.
    Ended(i32),
}

/// Run `open` in a thread of its own while `served` answers, and tell it
/// when `stop` resolves. The server ending first ends the start too: the
/// runtime waits for the start's thread as it ends.
async fn start<O>(
    open: O,
    served: std::pin::Pin<&mut impl std::future::Future<Output = Result<(), crate::Error>>>,
    stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Started
where
    O: FnOnce(&dyn Fn() -> bool) -> Result<Option<CenterState>, String> + Send + 'static,
{
    use std::sync::atomic::{AtomicBool, Ordering};
    let stopping = Arc::new(AtomicBool::new(false));
    let asked = Arc::clone(&stopping);
    let mut opening = tokio::task::spawn_blocking(move || open(&|| asked.load(Ordering::SeqCst)));
    let mut stop_asked = false;
    let opened = tokio::select! {
        opened = &mut opening => opened,
        () = stop => {
            tracing::info!(
                "fleet center stopping: a stop was asked for before it served; it ends at the \
                 next file of the rebuild, or once the start's filing has ended"
            );
            stopping.store(true, Ordering::SeqCst);
            stop_asked = true;
            (&mut opening).await
        }
        served = served => {
            stopping.store(true, Ordering::SeqCst);
            let _ = (&mut opening).await;
            return Started::Ended(exit_code(served));
        }
    };
    match opened.unwrap_or_else(|_| Err("the start ended in a panic".to_string())) {
        Ok(Some(state)) => Started::Open(state, stop_asked),
        Ok(None) => Started::Ended(0),
        Err(e) => {
            stderr_line!("sipnab fleet serve: {e}");
            Started::Ended(2)
        }
    }
}

/// The exit code of a server that ended: 0, or 2 with the error printed.
fn exit_code(served: Result<(), crate::Error>) -> i32 {
    match served {
        Ok(()) => 0,
        Err(e) => {
            stderr_line!("sipnab fleet serve: {e}");
            2
        }
    }
}

/// The handlers of the signals that stop the center, installed when this is
/// made and not when it is first waited on.
struct StopSignals {
    /// SIGTERM, where its handler could be installed.
    #[cfg(unix)]
    term: Option<tokio::signal::unix::Signal>,
    /// SIGINT, where its handler could be installed.
    #[cfg(unix)]
    int: Option<tokio::signal::unix::Signal>,
}

impl StopSignals {
    /// Install the handlers of SIGTERM and SIGINT now. Call inside the
    /// runtime.
    fn register() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Self {
                term: signal(SignalKind::terminate()).ok(),
                int: signal(SignalKind::interrupt()).ok(),
            }
        }
        #[cfg(not(unix))]
        Self {}
    }

    /// Resolves on SIGINT, or SIGTERM where there is one.
    async fn requested(self) {
        #[cfg(unix)]
        {
            let Self { term, int } = self;
            let (Some(mut term), Some(mut int)) = (term, int) else {
                let _ = tokio::signal::ctrl_c().await;
                return;
            };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Rewrite the store once more as the center stops.
fn rewrite_on_exit(state: &CenterState) {
    #[cfg(feature = "fleet-store")]
    {
        file_and_log(&state.center, &state.filing);
        file_heartbeats_and_log(&state.center, &state.filing);
    }
    let mut center = state.center.lock();
    let Center {
        registry,
        store,
        waiting,
        ..
    } = &mut *center;
    if let Err(e) = store.compact_with(registry, &waiting.rows()) {
        tracing::warn!("fleet center: the store was not rewritten on the way out: {e}");
    }
}

/// The center's routes, each behind the front door
/// ([`super::fleet_gate::front`]): no route reads a body before it.
///
/// Every answer of these routes is counted by route and status
/// ([`observe`]). `GET /readyz` is outside the front door: it needs no
/// token.
fn router(state: CenterState) -> axum::Router {
    let mut routes =
        axum::Router::new().route(super::fleet_gate::INGEST_PATH, axum::routing::post(ingest));
    for (path, handler) in reader_routes() {
        routes = routes.route(path, handler);
    }
    // A member's own two: they answer about that member alone.
    routes
        .route(super::fleet_gate::ASKS_PATH, axum::routing::get(asks))
        .route(
            super::fleet_asks::ANSWERS_ROUTE,
            axum::routing::post(answers),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state.gate),
            super::fleet_gate::front,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state.watch),
            observe,
        ))
        .route("/readyz", axum::routing::get(readyz))
        .with_state(state)
}

/// The routes a reader's token asks, each with its handler. Every one that
/// answers about members applies the token's `members` claim
/// ([`crate::auth::MemberScope`]); a test walks this list with a scoped
/// token.
fn reader_routes() -> Vec<(&'static str, axum::routing::MethodRouter<CenterState>)> {
    use axum::routing::get;
    vec![
        ("/v1/fleet/members", get(members)),
        ("/v1/fleet/members/{id}/history", get(member_history)),
        ("/v1/fleet/calls", get(calls)),
        ("/v1/fleet/correlated", get(correlated)),
        ("/v1/fleet/traffic", get(traffic)),
        ("/v1/fleet/alerts", get(alerts)),
        ("/metrics", get(metrics)),
        ("/v1/inventory", get(inventory)),
        ("/v1/fleet/dialogs", get(dialogs)),
        ("/v1/fleet/audit", get(audit)),
    ]
}

/// Count the answer to each request by route and status; a refusal also
/// notes the token id the request claimed, unverified, and its address,
/// for the summary line a minute ([`super::fleet_watch::Requests`]).
async fn observe(
    axum::extract::State(watch): axum::extract::State<Arc<Watch>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or_else(|| "other".to_string(), |p| p.as_str().to_string());
    let claimed = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .and_then(|(_, token)| crate::auth::unverified_id(token));
    let answer = next.run(request).await;
    let status = answer.status().as_u16();
    watch.requests.lock().answered(
        &route,
        status,
        claimed,
        peer.ip().to_canonical().to_string(),
    );
    answer
}

/// `GET /metrics`: the center's series in the Prometheus text format.
/// Needs scope `metrics` (or one that includes it).
async fn metrics(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, crate::output::api::Problem> {
    use super::fleet_watch::Series;
    use axum::response::IntoResponse as _;
    crate::output::api::verify_bearer(&state.verifier, &headers, crate::auth::SCOPE_METRICS)?;
    let missed = state.missed;
    let now = Utc::now();
    let held = with_center(&state, move |center| {
        let records = center.registry.records();
        (
            records.len(),
            records
                .iter()
                .filter(|r| center.registry.is_member_silent(r, now, missed))
                .count(),
            center.health.degraded.is_none(),
            center.health.refused_total,
            center.intake.records(),
            center.intake.bytes(),
            center.waiting.len(),
            center.filing,
        )
    })
    .await?;
    let (members, silent, writable, refused, intake_records, intake_bytes, waiting, filing) = held;
    let requests: Vec<(Vec<(&str, String)>, f64)> = state
        .watch
        .requests
        .lock()
        .answered
        .iter()
        .map(|((route, status), n)| {
            (
                vec![("route", route.clone()), ("status", status.to_string())],
                *n as f64,
            )
        })
        .collect();
    let ingest = *state.watch.ingest.lock();
    let firing: Vec<(Vec<(&str, String)>, f64)> = {
        let monitor = state.watch.monitor.lock();
        RULES
            .iter()
            .map(|rule| {
                let n = monitor.firing_by_rule().get(rule).copied().unwrap_or(0);
                (vec![("rule", (*rule).to_string())], n as f64)
            })
            .collect()
    };
    let hook_dropped = state.watch.hook.lock().as_ref().map_or(0, |h| h.dropped);
    let one = |v: f64| vec![(Vec::new(), v)];
    let text = super::fleet_watch::exposition(&[
        Series {
            name: "sipnab_fleet_center_requests_total",
            kind: "counter",
            help: "Requests the center answered, by route and status.",
            samples: requests,
        },
        Series {
            name: "sipnab_fleet_center_records_accepted_total",
            kind: "counter",
            help: "Records the ingest took as new.",
            samples: one(ingest.accepted as f64),
        },
        Series {
            name: "sipnab_fleet_center_records_duplicate_total",
            kind: "counter",
            help: "Records the ingest already held.",
            samples: one(ingest.duplicate as f64),
        },
        Series {
            name: "sipnab_fleet_center_call_records_stored_total",
            kind: "counter",
            help: "Call records the ingest stored.",
            samples: one(ingest.calls as f64),
        },
        Series {
            name: "sipnab_fleet_center_rollups_stored_total",
            kind: "counter",
            help: "Rollups the ingest stored.",
            samples: one(ingest.rollups as f64),
        },
        Series {
            name: "sipnab_fleet_center_members",
            kind: "gauge",
            help: "Members the center knows.",
            samples: one(members as f64),
        },
        Series {
            name: "sipnab_fleet_center_members_silent",
            kind: "gauge",
            help: "Members the center counts silent.",
            samples: one(silent as f64),
        },
        Series {
            name: "sipnab_fleet_center_store_writable",
            kind: "gauge",
            help: "1 while the center can write its store, 0 while it refuses batches.",
            samples: one(if writable { 1.0 } else { 0.0 }),
        },
        Series {
            name: "sipnab_fleet_center_store_refused_batches_total",
            kind: "counter",
            help: "Batches refused because the store could not be written.",
            samples: one(refused as f64),
        },
        Series {
            name: "sipnab_fleet_center_intake_records",
            kind: "gauge",
            help: "Call records and rollups waiting in the intake.",
            samples: one(intake_records as f64),
        },
        Series {
            name: "sipnab_fleet_center_intake_bytes",
            kind: "gauge",
            help: "Bytes of the intake.",
            samples: one(intake_bytes as f64),
        },
        Series {
            name: "sipnab_fleet_center_heartbeats_waiting",
            kind: "gauge",
            help: "Heartbeat rows waiting for a filing.",
            samples: one(waiting as f64),
        },
        Series {
            name: "sipnab_fleet_center_history_files_written_total",
            kind: "counter",
            help: "Files the center wrote into its history store.",
            samples: one((filing.files_written + filing.heartbeat_files) as f64),
        },
        Series {
            name: "sipnab_fleet_center_filings_failed_total",
            kind: "counter",
            help: "Filings into the history store that failed.",
            samples: one(filing.failed as f64),
        },
        Series {
            name: "sipnab_fleet_center_alerts_firing",
            kind: "gauge",
            help: "Alerts that fire, by rule, at the last evaluation.",
            samples: firing,
        },
        Series {
            name: "sipnab_fleet_center_alert_exec_dropped_total",
            kind: "counter",
            help: "Alert changes --alert-exec was not run for.",
            samples: one(hook_dropped as f64),
        },
        Series {
            name: "sipnab_fleet_center_start_time_seconds",
            kind: "gauge",
            help: "When the center started serving, as Unix time.",
            samples: one(state.watch.started_at.timestamp() as f64),
        },
    ]);
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
        .into_response())
}

/// The rules the alert gauge carries a series for, firing or not.
const RULES: [&str; 10] = [
    "member_silent",
    "identity_conflict",
    "clock_skew",
    "token_expiring",
    "asr_drop",
    "mos_drop",
    "drops_rising",
    "member_expired",
    "version_split",
    "center_degraded",
];

/// `GET /v1/inventory`: the center's own inventory, read as an instance's
/// is (`build`), with what it serves under and holds. Needs scope
/// `inventory` (or one that includes it).
async fn inventory(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    crate::output::api::verify_bearer(&state.verifier, &headers, crate::auth::SCOPE_INVENTORY)?;
    let missed = state.missed;
    let now = Utc::now();
    let held = with_center(&state, move |center| {
        serde_json::json!({
            "members": center.registry.records().len(),
            "members_silent": center.registry.silent(now, missed).len(),
            "center": center.health.json(),
            "filing": center.filing,
        })
    })
    .await?;
    let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    Ok(axum::Json(serde_json::json!({
        "schema_version": 1,
        "role": "fleet-center",
        "build": crate::output::inventory::build_info(),
        "process": {
            "pid": std::process::id(),
            "started_at": secs(state.watch.started_at),
            "uptime_seconds": now.signed_duration_since(state.watch.started_at).num_seconds().max(0),
        },
        "settings": state.watch.settings,
        "held": held,
    })))
}

/// `POST /v1/fleet/ingest`: a member's heartbeats.
///
/// Behind the front door ([`super::fleet_gate`]): `401` without a
/// `fleet-report` token and `503` past a rate, the in-flight bound or the
/// member's budget, all before the body is read. Then `403` for a token
/// whose id cannot name a member, `413` past [`MAX_INGEST_BYTES`], `408`
/// for a body slower than [`super::fleet_gate::BODY_READ_TIMEOUT`], `400`
/// for a batch that does not parse, `422` for a call record or a rollup
/// in a build without the history store, `503` with `Retry-After` past the
/// member's budget or the intake's bounds, or when the store cannot be
/// written; else `200` with how many records were new and how many were
/// replays.
async fn ingest(
    axum::extract::State(state): axum::extract::State<CenterState>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    axum::Extension(token): axum::Extension<crate::auth::AcceptedToken>,
    body: axum::body::Body,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let member = token.id.filter(|id| is_valid_id(id)).ok_or_else(|| {
        Problem::detailed(
            StatusCode::FORBIDDEN,
            format!(
                "the token's id names no member: mint it with --token-id of 1 to {MAX_ID_LEN} \
                 letters, digits, '.', '_' or '-'"
            ),
        )
    })?;
    let body =
        super::fleet_gate::read_body(body, MAX_INGEST_BYTES, super::fleet_gate::BODY_READ_TIMEOUT)
            .await
            .map_err(|refusal| refusal.problem(MAX_INGEST_BYTES))?;
    let batch = parse_batch(&body).map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    // A center that cannot file call records or rollups does not take
    // them: an acknowledged record would be lost, and the member would
    // have deleted its copy.
    #[cfg(not(feature = "fleet-store"))]
    if batch
        .iter()
        .any(|record| !matches!(record, Record::Heartbeat(_)))
    {
        return Err(Problem::detailed(
            StatusCode::UNPROCESSABLE_ENTITY,
            NO_STORE_REFUSAL,
        ));
    }
    state
        .gate
        .budgets
        .lock()
        .spend(
            &member,
            body.len() as u64,
            batch.len() as u64,
            std::time::Instant::now(),
        )
        .map_err(super::fleet_gate::budget_spent)?;
    let now = Utc::now();
    let peer = peer.ip().to_canonical().to_string();
    // Kept apart from the registry: what a member says about drill-downs
    // is refreshed by every heartbeat and never stored.
    for hb in batch.iter().filter_map(Record::heartbeat) {
        if let Some(drill) = &hb.drill {
            state.drill.note_report(&member, hb.sent_at, drill.clone());
        }
    }
    let center = Arc::clone(&state.center);
    let who = member.clone();
    let done = tokio::task::spawn_blocking(move || center.lock().take(&who, &peer, now, &batch))
        .await
        .map_err(|_| Problem::new(StatusCode::INTERNAL_SERVER_ERROR))?;
    let (accepted, duplicate, calls, rollups) = done.map_err(|e| {
        if e.kind() == std::io::ErrorKind::QuotaExceeded {
            tracing::warn!("fleet center: a batch of member '{member}' was refused: {e}");
            return Problem::detailed(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("{e}; send the batch again once the center filed its intake"),
            )
            .retry_after(state.intake_wait_secs());
        }
        // Logged once per degraded time, then once a minute, by the
        // center's health (`Center::take`).
        Problem::detailed(
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "the center could not write its store ({e}); it keeps nothing of this batch: \
                 send it again in {STORE_RETRY_SECS} seconds"
            ),
        )
        .retry_after(STORE_RETRY_SECS)
    })?;
    {
        let mut counts = state.watch.ingest.lock();
        counts.accepted = counts.accepted.saturating_add(accepted as u64);
        counts.duplicate = counts.duplicate.saturating_add(duplicate as u64);
        counts.calls = counts.calls.saturating_add(calls as u64);
        counts.rollups = counts.rollups.saturating_add(rollups as u64);
    }
    Ok(axum::Json(serde_json::json!({
        "member": member,
        "accepted": accepted,
        "duplicate": duplicate,
        "calls": calls,
        "rollups": rollups,
    })))
}

/// `GET /v1/fleet/members`: every member, its health and its heartbeat.
/// Needs scope `inventory` (or `full`, `actions`, `admin`).
///
/// Parameters ([`MembersQuery`]): `member`, `silent` (`true` or `false`),
/// `limit` (every member when absent, at most [`MAX_MEMBERS_PAGE`]) and
/// `cursor`, the `next` of the page before. `400` names a parameter that
/// is refused.
async fn members(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    let token =
        crate::output::api::verify_bearer(&state.verifier, &headers, crate::auth::SCOPE_INVENTORY)?;
    let mut query = MembersQuery::parse(&query_pairs(&uri)?).map_err(|e| {
        crate::output::api::Problem::detailed(axum::http::StatusCode::BAD_REQUEST, e)
    })?;
    if let Some(member) = query.member.as_deref()
        && !token.members.admits(member)
    {
        return Err(not_reached(member));
    }
    query.readable = token.members;
    let (missed, retention_hours, forget_after_days) =
        (state.missed, state.retention_hours, state.forget_after_days);
    let (calls_days, rollups_days) = (state.calls_retention_days, state.rollups_retention_days);
    let report = with_center(&state, move |center| {
        let (refused_batches, refused_records) = center.intake.refused();
        let mut report = center
            .registry
            .report_page(Utc::now(), missed, retention_hours, &query);
        for row in report["members"].as_array_mut().into_iter().flatten() {
            let duplicates = row["member"]
                .as_str()
                .map_or(0, |member| center.duplicates.of(member));
            row["verified"]["duplicates"] = serde_json::json!(duplicates);
        }
        report["forget_after_days"] = serde_json::json!(forget_after_days);
        report["center"] = center.health.json();
        report["intake"] = serde_json::json!({
            "call_records": center.intake.records(),
            "bytes": center.intake.bytes(),
            "high_water_bytes": center.intake.max_bytes(),
            "refused_batches": refused_batches,
            "refused_records": refused_records,
            "removed": center.intake.dropped(),
        });
        report["history"] = serde_json::json!({
            "available": HAS_HISTORY_STORE,
            "retention_days": calls_days,
            "rollups_retention_days": rollups_days,
            "files_written": center.filing.files_written,
            "rows_filed": center.filing.rows_filed,
            "failed_filings": center.filing.failed,
            "heartbeat_files_written": center.filing.heartbeat_files,
            "heartbeats_filed": center.filing.heartbeats_filed,
            "heartbeats_waiting": center.waiting.len(),
            "heartbeats_removed": center.waiting.removed(),
            "members_restored": center.filing.members_restored,
        });
        report
    })
    .await?;
    let mut report = report;
    if let Some(rows) = report["members"].as_array_mut() {
        for row in rows {
            let member = row["member"].as_str().unwrap_or_default().to_string();
            let silent = row["silent"].as_bool().unwrap_or(true);
            row["reach"] = state.drill.reach_json(&member, silent);
            if let Some(drill) = state.drill.report(&member) {
                row["self_reported"]["drill"] = serde_json::json!(drill);
            }
        }
    }
    Ok(axum::Json(report))
}

/// The member a `fleet-report` token names: `401` without such a token,
/// `403` for one whose id cannot name a member.
fn reporting_member(
    state: &CenterState,
    headers: &axum::http::HeaderMap,
) -> Result<String, crate::output::api::Problem> {
    let token = crate::output::api::verify_bearer(
        &state.verifier,
        headers,
        crate::auth::SCOPE_FLEET_REPORT,
    )?;
    token.id.filter(|id| is_valid_id(id)).ok_or_else(|| {
        crate::output::api::Problem::detailed(
            axum::http::StatusCode::FORBIDDEN,
            format!(
                "the token's id names no member: mint it with --token-id of 1 to {MAX_ID_LEN} \
                 letters, digits, '.', '_' or '-'"
            ),
        )
    })
}

/// `GET /v1/fleet/asks`: a member's check-in for relayed asks. Answers at
/// once with the asks that wait for the member, else when one arrives or
/// `wait` runs out, with `{"asks": [...]}`. Needs the member's
/// `fleet-report` token; an ask is handed out once.
///
/// `400` for a `wait` past the most, `429` when the member holds
/// [`super::fleet_asks::MAX_CHECK_INS_PER_MEMBER`] check-ins open already.
async fn asks(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use super::fleet_asks::{DEFAULT_ASK_WAIT_SECS, MAX_ASK_WAIT_SECS};
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let member = reporting_member(&state, &headers)?;
    let pairs = query_pairs(&uri)?;
    let wait = super::fleet_drill::named_params(&pairs, &["wait"])
        .and_then(|given| super::fleet_drill::number_param("wait", given[0]))
        .and_then(|wait| match wait.unwrap_or(DEFAULT_ASK_WAIT_SECS) {
            secs if secs > MAX_ASK_WAIT_SECS => {
                Err(format!("wait {secs} is outside 0 to {MAX_ASK_WAIT_SECS}"))
            }
            secs => Ok(secs),
        })
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    let relay = &state.drill.relay;
    let check_in = relay
        .check_in(&member)
        .map_err(|e| Problem::detailed(StatusCode::TOO_MANY_REQUESTS, e))?;
    let until = tokio::time::Instant::now() + std::time::Duration::from_secs(wait);
    loop {
        // Registered before the look, so an ask queued between the look
        // and the wait still wakes it.
        let woken = check_in.wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        let got = relay.take(&member, std::time::Instant::now());
        if !got.is_empty() || tokio::time::Instant::now() >= until {
            return Ok(axum::Json(serde_json::json!({ "asks": got })));
        }
        if tokio::time::timeout_at(until, woken).await.is_err() {
            let got = relay.take(&member, std::time::Instant::now());
            return Ok(axum::Json(serde_json::json!({ "asks": got })));
        }
    }
}

/// `POST /v1/fleet/answers`: a member's answer to one relayed ask. Needs
/// the member's `fleet-report` token, and the ask must be the member's.
///
/// `400` for a body that is not an answer of a kind the center reads,
/// `404` when no ask of that id waits for this member's answer.
async fn answers(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Body,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use super::fleet_asks::{Answer, KIND_DRILL};
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let member = reporting_member(&state, &headers)?;
    let no_ask = || {
        Problem::detailed(
            StatusCode::NOT_FOUND,
            "no ask of this id waits for an answer from this member: it was answered, or is \
             past --ask-ttl-secs",
        )
    };
    // Before its body is read: a member nobody asked sends nothing here.
    let relay = &state.drill.relay;
    if !relay.waits_for(&member, std::time::Instant::now()) {
        return Err(no_ask());
    }
    let body =
        super::fleet_gate::read_body(body, MAX_INGEST_BYTES, super::fleet_gate::BODY_READ_TIMEOUT)
            .await
            .map_err(|refusal| refusal.problem(MAX_INGEST_BYTES))?;
    let got: Answer = serde_json::from_slice(&body).map_err(|e| {
        Problem::detailed(
            StatusCode::BAD_REQUEST,
            format!("the body is not an answer: {e}"),
        )
    })?;
    if got.kind != KIND_DRILL {
        return Err(Problem::detailed(
            StatusCode::BAD_REQUEST,
            format!(
                "kind {:?} is not one this center reads; it reads drill",
                got.kind.chars().take(64).collect::<String>()
            ),
        ));
    }
    let result = match (got.answer, got.refused) {
        (Some(answer), None) => Ok(answer),
        (None, Some(why)) => Err(why),
        _ => {
            return Err(Problem::detailed(
                StatusCode::BAD_REQUEST,
                "an answer holds answer or refused, not both and not neither",
            ));
        }
    };
    let asked = relay
        .answer(&member, &got.id, result, std::time::Instant::now())
        .map_err(|_| no_ask())?;
    Ok(axum::Json(
        serde_json::json!({ "taken": true, "status": asked.status }),
    ))
}

/// Wait until drill-down `drill` has no pending member or `until` passes;
/// its state then, or `None` when the center does not keep it for `asker`.
async fn settle(
    relay: &super::fleet_asks::Relay,
    drill: &str,
    asker: &str,
    until: tokio::time::Instant,
) -> Option<super::fleet_asks::Snapshot> {
    loop {
        let snap = relay.snapshot(drill, asker, std::time::Instant::now())?;
        if !snap.pending || tokio::time::Instant::now() >= until {
            return Some(snap);
        }
        let wake = Arc::clone(&snap.wake);
        let woken = wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        // An answer between the look above and the registration is seen
        // here.
        let again = relay.snapshot(drill, asker, std::time::Instant::now())?;
        if !again.pending {
            return Some(again);
        }
        if tokio::time::timeout_at(until, woken).await.is_err() {
            return relay.snapshot(drill, asker, std::time::Instant::now());
        }
    }
}

/// `GET /v1/fleet/dialogs`: a drill-down. The center asks each member
/// named (every member when none is) for the dialogs of a window it still
/// holds, and lists every member asked with its status. Needs scope
/// `full`, as the call records do.
///
/// `400` names a parameter that is refused, or a fan-out past
/// `--drill-max-members`. `503` when the audit record cannot be written:
/// no drill-down goes out unrecorded.
async fn dialogs(
    axum::extract::State(state): axum::extract::State<CenterState>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use super::fleet_asks::MAX_KEPT_DRILLS;
    use super::fleet_dialogs::assemble;
    let mut plan = plan_dialogs(&state, peer, &headers, &uri)?;
    let until = tokio::time::Instant::now() + plan.wait;
    let mut kept = plan.collect.take();
    let collects = kept.is_some();
    if let Some(mut drill) = plan.ask.take() {
        crate::output::api::run_json_work(drill.record).await?;
        kept = send_asks(
            &state,
            &plan.asker,
            &drill.query,
            &drill.relayed,
            &mut drill.asked,
        )?;
        let slot = Arc::clone(&plan.slot);
        let asked =
            super::fleet_dialogs::pull_all(slot, drill.query.clone(), drill.asked, drill.due).await;
        match &kept {
            None => return Ok(axum::Json(assemble(&drill.query, asked))),
            Some(id) => state.drill.relay.set_direct(id, asked),
        }
    }
    let id = kept.unwrap_or_default();
    let snap = settle(&state.drill.relay, &id, &plan.asker, until).await;
    let Some(mut snap) = snap else {
        return Err(if collects {
            crate::output::api::Problem::detailed(
                axum::http::StatusCode::NOT_FOUND,
                "the center keeps no drill-down of this id for this token: it was never asked, \
                 or its asks are long past --ask-ttl-secs",
            )
        } else {
            crate::output::api::Problem::detailed(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "the center forgot this drill-down while it ran: more than \
                     {MAX_KEPT_DRILLS} drill-downs with relayed asks were asked since; ask again"
                ),
            )
        });
    };
    // Two tokens of one id can differ in reach: the one that collects sees
    // its own members only.
    snap.asked
        .retain(|asked| plan.readable.admits(&asked.member));
    let mut answer = assemble(&snap.query, snap.asked);
    answer["drill_id"] = serde_json::json!(id);
    Ok(axum::Json(answer))
}

/// What a `GET /v1/fleet/dialogs` asks for: a drill-down about to be made,
/// or the answers of one made before.
struct PlannedDialogs {
    /// Its place among those the center runs.
    slot: Arc<super::fleet_dialogs::DrillSlot>,
    /// The id of the asker's token, or its address.
    asker: String,
    /// How long to wait for relayed members' answers.
    wait: std::time::Duration,
    /// The id of the drill-down whose answers it collects.
    collect: Option<String>,
    /// The drill-down it asks for.
    ask: Option<PlannedDrill>,
    /// The members the asker's token reaches.
    readable: crate::auth::MemberScope,
}

/// A drill-down about to be made.
struct PlannedDrill {
    /// The question.
    query: super::fleet_drill::DrillQuery,
    /// The members asked other than through the relay, with why each is
    /// unreachable until it answers.
    asked: Vec<super::fleet_dialogs::Asked>,
    /// The places in `asked` of the members to pull.
    due: Vec<usize>,
    /// The members to ask through the relay.
    relayed: Vec<String>,
    /// The write of its audit record, which comes before any member is
    /// asked.
    record: crate::output::api::JsonWork,
}

/// What `uri` asks for, or why it is refused. Outside the async handler,
/// whose state machine would hold all of it.
fn plan_dialogs(
    state: &CenterState,
    peer: std::net::SocketAddr,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> Result<PlannedDialogs, crate::output::api::Problem> {
    use super::fleet_drill::{named_params, number_param};
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let token =
        crate::output::api::verify_bearer(&state.verifier, headers, crate::auth::SCOPE_FULL)?;
    let refuse = |why: String| Problem::detailed(StatusCode::BAD_REQUEST, why);
    let pairs = query_pairs(uri)?;
    let names = [
        "from",
        "to",
        "call_id",
        "filter",
        "limit",
        "member",
        "drill_id",
        "wait_secs",
    ];
    let given = named_params(&pairs, &names).map_err(refuse)?;
    let ttl = state.drill.relay.ttl();
    let wait = match number_param("wait_secs", given[7]).map_err(refuse)? {
        Some(secs) if secs > ttl.as_secs() => {
            return Err(refuse(format!(
                "wait_secs {secs} is outside 0 to {} (--ask-ttl-secs)",
                ttl.as_secs()
            )));
        }
        Some(secs) => std::time::Duration::from_secs(secs),
        None => state.drill.settings.timeout,
    };
    let peer = peer.ip().to_canonical().to_string();
    let asker = token.id.clone().unwrap_or_else(|| format!("peer {peer}"));
    let ask = match given[6] {
        None => Some(plan_drill(state, &token.members, token.id, peer, &given)?),
        Some(_) if given[..6].iter().any(Option::is_some) => {
            return Err(refuse(
                "drill_id collects a drill-down already asked; it takes wait_secs and nothing else"
                    .to_string(),
            ));
        }
        Some(_) => None,
    };
    let slot = state
        .drill
        .begin(&asker)
        .map_err(|e| Problem::detailed(StatusCode::TOO_MANY_REQUESTS, e))?;
    Ok(PlannedDialogs {
        slot: Arc::new(slot),
        asker,
        wait,
        collect: given[6].map(str::to_string),
        ask,
        readable: token.members,
    })
}

/// The drill-down that `from`, `to`, `call_id`, `filter`, `limit` and
/// `member`, in this order in `given`, ask for, of the members `readable`
/// reaches.
fn plan_drill(
    state: &CenterState,
    readable: &crate::auth::MemberScope,
    asker: Option<String>,
    peer: String,
    given: &[Option<&str>],
) -> Result<PlannedDrill, crate::output::api::Problem> {
    use super::fleet_dialogs::{Asked, AuditRecord, members_to_ask};
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let refuse = |why: String| Problem::detailed(StatusCode::BAD_REQUEST, why);
    let limit = super::fleet_drill::limit_param(given[4]).map_err(refuse)?;
    let query = super::fleet_drill::DrillQuery::new(given[2], given[3], given[0], given[1], limit)
        .map_err(refuse)?;
    let now = Utc::now();
    let (known, silent): (Vec<String>, Vec<String>) = {
        let center = state.center.lock();
        let known = center.registry.records();
        (
            known
                .iter()
                .map(|r| r.member.clone())
                .filter(|member| readable.admits(member))
                .collect(),
            center.registry.silent(now, state.missed),
        )
    };
    let members =
        members_to_ask(given[5], &known, state.drill.settings.max_members).map_err(refuse)?;
    if let Some(member) = members.iter().find(|m| !readable.admits(m)) {
        return Err(not_reached(member));
    }
    let mut due = Vec::new();
    let mut asked = Vec::with_capacity(members.len());
    let mut relayed = Vec::new();
    for member in &members {
        // A member the center has a path to is pulled; one it has none to
        // is asked when it checks in for asks, and is unreachable
        // otherwise.
        if !known.contains(member) {
            asked.push(Asked::unreachable(
                member,
                "the center holds no heartbeat of it",
            ));
        } else if silent.contains(member) {
            asked.push(Asked::unreachable(member, "it is silent"));
        } else if state
            .drill
            .relay
            .checks_in(member, std::time::Instant::now())
            && state.drill.path(member).is_err()
        {
            relayed.push(member.clone());
        } else {
            due.push(asked.len());
            asked.push(Asked::late(member));
        }
    }
    let record = AuditRecord {
        at: now,
        asker,
        peer,
        call_id: query.call_id.clone(),
        filter: query.filter.clone(),
        after: query.after,
        before: query.before,
        members,
    };
    let audit = Arc::clone(&state.audit);
    Ok(PlannedDrill {
        query,
        asked,
        due,
        relayed,
        record: Box::new(move || {
            audit.lock().append(&record).map_err(|e| {
                tracing::error!("fleet center: the audit record could not be written: {e}");
                Problem::detailed(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the center could not write the audit record of this drill-down, so it asked \
                     no member",
                )
            })?;
            Ok(Vec::new())
        }),
    })
}

/// Queue an ask of `query` for each of `relayed`, and return the id of the
/// drill-down the center keeps for their answers; `None` when none is
/// relayed. A member whose ask is refused goes to `asked`.
fn send_asks(
    state: &CenterState,
    asker: &str,
    query: &super::fleet_drill::DrillQuery,
    relayed: &[String],
    asked: &mut Vec<super::fleet_dialogs::Asked>,
) -> Result<Option<String>, crate::output::api::Problem> {
    if relayed.is_empty() {
        return Ok(None);
    }
    let relay = &state.drill.relay;
    let now = std::time::Instant::now();
    let id = relay.open(asker, query, now).map_err(|e| {
        crate::output::api::Problem::detailed(axum::http::StatusCode::INTERNAL_SERVER_ERROR, e)
    })?;
    for member in relayed {
        if let Err(why) = relay.ask(&id, member, now, Utc::now()) {
            asked.push(super::fleet_dialogs::Asked::unreachable(member, &why));
        }
    }
    Ok(Some(id))
}

/// `GET /v1/fleet/audit`: the audit record of drill-downs, newest first.
/// Needs scope `admin`: it names who asked for which call.
async fn audit(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::response::Response, crate::output::api::Problem> {
    let read = plan_audit(&state, &headers, &uri)?;
    Ok(crate::output::api::json_answer(
        crate::output::api::run_json_work(read).await?,
    ))
}

/// The read of the audit rows `uri` asks for, or why it is refused.
/// Parameters: `from` (included) and `to` (not included) as RFC 3339 times,
/// and `limit` (100 when absent, at most
/// [`super::fleet_dialogs::MAX_AUDIT_ROWS`]).
fn plan_audit(
    state: &CenterState,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
) -> Result<crate::output::api::JsonWork, crate::output::api::Problem> {
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let token =
        crate::output::api::verify_bearer(&state.verifier, headers, crate::auth::SCOPE_ADMIN)?;
    let refuse = |why: String| Problem::detailed(StatusCode::BAD_REQUEST, why);
    let pairs = query_pairs(uri)?;
    let given =
        super::fleet_drill::named_params(&pairs, &["from", "to", "limit"]).map_err(refuse)?;
    let mut times = [None, None];
    for (at, name) in ["from", "to"].into_iter().enumerate() {
        if let Some(text) = given[at] {
            let time =
                crate::cursor::parse_instant(text).map_err(|e| refuse(format!("{name}: {e}")))?;
            times[at] = Some(time);
        }
    }
    let max = super::fleet_dialogs::MAX_AUDIT_ROWS;
    let limit = super::fleet_drill::limit_param(given[2])
        .map_err(refuse)?
        .unwrap_or(100);
    if !(1..=max).contains(&limit) {
        return Err(refuse(format!("limit {limit} is outside 1 to {max}")));
    }
    let audit = Arc::clone(&state.audit);
    let retention_days = state.audit_retention_days;
    Ok(Box::new(move || {
        let (rows, more) = audit
            .lock()
            .rows(times[0], times[1], &token.members, limit)
            .map_err(|e| {
                tracing::error!("fleet center: {e}");
                Problem::detailed(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the audit record cannot be read",
                )
            })?;
        let answer = serde_json::json!({
            "retention_days": retention_days,
            "count": rows.len(),
            "more": more,
            "records": rows,
        });
        Ok(answer.to_string().into_bytes())
    }))
}

/// `GET /v1/fleet/members/{id}/history`: the heartbeats the center holds
/// of one member, newest first. Needs scope `inventory` (or `full`,
/// `actions`, `admin`), as `GET /v1/fleet/members` does: a row holds what
/// that answer holds of the member.
///
/// Parameters: `from` (included) and `to` (not included) as RFC 3339 times
/// of receipt, and `limit` (100 when absent, at most 1000). `400` names a
/// parameter or an id that is refused. The answer holds the rows in
/// `heartbeats`, their `count`, `more` when rows were cut by the limit, and
/// `complete`: `false` when a file could not be read (each in `refused`)
/// or the question ruled in more files than one question opens
/// (`files_not_read`).
///
/// A build without the history store answers `501` with
/// [`NO_HISTORY_STORE`].
async fn member_history(
    axum::extract::State(state): axum::extract::State<CenterState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let token =
        crate::output::api::verify_bearer(&state.verifier, &headers, crate::auth::SCOPE_INVENTORY)?;
    if !token.members.admits(&id) {
        return Err(not_reached(&id));
    }
    #[cfg(not(feature = "fleet-store"))]
    {
        let _ = (id, uri);
        Err(Problem::detailed(
            StatusCode::NOT_IMPLEMENTED,
            NO_HISTORY_STORE,
        ))
    }
    #[cfg(feature = "fleet-store")]
    {
        use super::fleet_history::{CLASS_MEMBERS, Query};
        let pairs: Vec<(String, String)> = axum::extract::Query::try_from_uri(&uri)
            .map(|axum::extract::Query(pairs)| pairs)
            .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e.to_string()))?;
        let mut query = Query::parse_heartbeats(&id, &pairs)
            .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
        query.readable = token.members;
        // As for call records: the rows that wait and the list of files
        // are taken as one step, and the files are read without the lock.
        let asked = query.clone();
        let (history, files, waiting) = with_center(&state, move |center| {
            let files = center.history.list(CLASS_MEMBERS, &asked);
            (center.history.clone(), files, center.waiting.rows())
        })
        .await?;
        let files = files.map_err(|e| {
            tracing::error!("fleet center: the heartbeats could not be read: {e}");
            Problem::detailed(
                StatusCode::SERVICE_UNAVAILABLE,
                "the center could not read its heartbeats; its log names the file",
            )
        })?;
        let mut answer = tokio::task::spawn_blocking(move || {
            history
                .answer(&query, &files, waiting)
                .json_as("heartbeats", member_json)
        })
        .await
        .map_err(|_| Problem::new(StatusCode::INTERNAL_SERVER_ERROR))?;
        answer["member"] = serde_json::Value::String(id);
        Ok(axum::Json(answer))
    }
}

/// `GET /v1/fleet/calls`: the call records the center holds, newest first.
/// Needs scope `full`, as the REST API's dialog routes do: a call record
/// carries the numbers and addresses of a call, which an `inventory`
/// token does not read.
///
/// Parameters: `member`, `from` (included) and `to` (not included) as RFC
/// 3339 times of receipt, `call_id`, and `limit` (100 when absent, at most
/// 1000). `400` names a parameter that is refused. The answer holds the
/// rows in `calls`, their `count`, `more` when rows were cut by the limit,
/// and `complete`: `false` when a file could not be read, with each such
/// file and the reason in `refused`.
///
/// A build without the history store answers `501` with
/// [`NO_HISTORY_STORE`].
async fn calls(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let token =
        crate::output::api::verify_bearer(&state.verifier, &headers, crate::auth::SCOPE_FULL)?;
    #[cfg(not(feature = "fleet-store"))]
    {
        let _ = (uri, token);
        Err(Problem::detailed(
            StatusCode::NOT_IMPLEMENTED,
            NO_HISTORY_STORE,
        ))
    }
    #[cfg(feature = "fleet-store")]
    {
        use super::fleet_history::Query;
        let pairs: Vec<(String, String)> = axum::extract::Query::try_from_uri(&uri)
            .map(|axum::extract::Query(pairs)| pairs)
            .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e.to_string()))?;
        let mut query =
            Query::parse(&pairs).map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
        if let Some(member) = query.member.as_deref()
            && !token.members.admits(member)
        {
            return Err(not_reached(member));
        }
        query.readable = token.members;
        // What the intake holds and the list of files are taken as one
        // step, so a filing between the two cannot hide a row. The intake
        // is only opened under the lock: its records, and the files, are
        // read after, without the lock, on a thread that may block.
        let asked = query.clone();
        let (history, files, waiting) = with_center(&state, move |center| {
            let waiting = center.intake.snapshot();
            let files = center
                .history
                .list(super::fleet_history::CLASS_CALLS, &asked);
            (center.history.clone(), files, waiting)
        })
        .await?;
        let unreadable = |e: String| {
            tracing::error!("fleet center: the call records could not be read: {e}");
            Problem::detailed(
                StatusCode::SERVICE_UNAVAILABLE,
                "the center could not read its call records; its log names the file",
            )
        };
        let files = files.map_err(unreadable)?;
        let waiting = waiting.map_err(unreadable)?;
        let answer = tokio::task::spawn_blocking(move || {
            waiting.rows().map(|waiting| {
                let calls = waiting
                    .into_iter()
                    .filter(|row| row.kind.is_call())
                    .collect();
                history.answer(&query, &files, calls).json()
            })
        })
        .await
        .map_err(|_| Problem::new(StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(unreadable)?;
        Ok(axum::Json(answer))
    }
}

/// `GET /v1/fleet/correlated`: the other legs of one call the center holds a
/// record of, on any member, joined by the identifiers the records carry
/// ([`super::fleet_correlate::legs`]). Needs scope `full`, as
/// `GET /v1/fleet/calls` does.
///
/// Parameters ([`super::fleet_correlate::LegQuery`]): `member` and
/// `call_id` name the source record, `window_secs` (86400 when absent, 60
/// to 604800) how long after the source's call ended a leg's record may
/// have been received ([`super::fleet_correlate::search_spans`]). `404` when
/// the center holds no record of that call from that member. A source
/// without keys (pushed by release 0.5.299 or earlier) is answered with no
/// legs and `source.keyed` false. `members_waiting` names the members whose
/// newest heartbeat says call records wait in their spool, so a leg may not
/// have arrived yet.
///
/// A build without the history store answers `501` with
/// [`NO_HISTORY_STORE`].
async fn correlated(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let token =
        crate::output::api::verify_bearer(&state.verifier, &headers, crate::auth::SCOPE_FULL)?;
    #[cfg(not(feature = "fleet-store"))]
    {
        let _ = (uri, token);
        Err(Problem::detailed(
            StatusCode::NOT_IMPLEMENTED,
            NO_HISTORY_STORE,
        ))
    }
    #[cfg(feature = "fleet-store")]
    {
        use super::fleet_history::{MAX_CALL_ID_BYTES, Query};
        let ask = super::fleet_correlate::LegQuery::parse(&query_pairs(&uri)?, MAX_CALL_ID_BYTES)
            .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
        if !token.members.admits(&ask.member) {
            return Err(not_reached(&ask.member));
        }
        let (records, found_scan) = held_calls(
            &state,
            Query {
                member: Some(ask.member.clone()),
                call_id: Some(ask.call_id.clone()),
                readable: token.members.clone(),
                ..Query::all()
            },
            None,
        )
        .await?;
        let Some(source) = records.into_iter().max_by_key(|r| r.received_at) else {
            let mut detail = format!(
                "the center holds no call record of member {:?} with Call-ID {:?}",
                ask.member, ask.call_id
            );
            if !found_scan.complete() {
                detail.push_str("; some files were not read, and its log names them");
            }
            return Err(Problem::detailed(StatusCode::NOT_FOUND, detail));
        };
        let mut members_waiting = {
            let center = state.center.lock();
            super::fleet_correlate::waiting(
                center
                    .registry
                    .records()
                    .into_iter()
                    .filter(|r| token.members.admits(&r.member))
                    .map(|r| (r.member.as_str(), &r.inventory)),
            )
        };
        let total_waiting = members_waiting.len();
        members_waiting.truncate(super::fleet_correlate::MAX_WAITING);
        let mut answer = serde_json::json!({
            "schema_version": 1,
            "source": {
                "member": source.member,
                "call_id": source.call_id,
                "received_at": source.received_at,
                "selected_by": source.selected_by,
                "keyed": source.keys.is_some(),
            },
            "window_secs": ask.window_secs,
            "max_clock_skew_secs": super::fleet_correlate::MAX_CLOCK_SKEW_SECS,
            "legs": [],
            "total_matched": 0,
            "keyed": 0,
            "unkeyed": 0,
            "members_waiting": members_waiting,
            "total_waiting": total_waiting,
        });
        let Some(keys) = source.keys.clone() else {
            scan_json(&mut answer, &found_scan);
            return Ok(axum::Json(answer));
        };
        let spans =
            super::fleet_correlate::search_spans(&keys, source.received_at, ask.window_secs);
        answer["searched"] = spans
            .iter()
            .map(|(from, to)| serde_json::json!({"from": from, "to": to}))
            .collect();
        let lookups = keys.lookups(&source.call_id);
        let mut held = Vec::new();
        let mut scanned = super::fleet_history::Scanned::default();
        for (from, to) in spans {
            let (more, read) = held_calls(
                &state,
                Query {
                    from: Some(from),
                    to: Some(to),
                    readable: token.members.clone(),
                    ..Query::all()
                },
                Some(lookups.clone()),
            )
            .await?;
            held.extend(more);
            scanned.refused.extend(read.refused);
            scanned.files_read += read.files_read;
            scanned.files_not_read += read.files_not_read;
        }
        let found = super::fleet_correlate::legs(&source.call_id, &source.member, &keys, &held);
        answer["legs"] = serde_json::to_value(&found.legs)
            .map_err(|_| Problem::new(StatusCode::INTERNAL_SERVER_ERROR))?;
        answer["total_matched"] = serde_json::json!(found.matched);
        answer["keyed"] = serde_json::json!(found.keyed);
        answer["unkeyed"] = serde_json::json!(found.unkeyed);
        scan_json(&mut answer, &scanned);
        Ok(axum::Json(answer))
    }
}

/// The call records `query` selects, from the intake and the history
/// files, as a join reads them ([`super::fleet_correlate::Held`]): the
/// call's JSON is not kept. With `lookups`, only the records a join of a
/// call with those index lookups reads ([`super::fleet_correlate::wanted`]),
/// through the files' key index, never reading a call's JSON
/// ([`super::fleet_history::History::scan_keyed`]). A record both in a file
/// and still in the intake, during a filing, is taken once.
#[cfg(feature = "fleet-store")]
async fn held_calls(
    state: &CenterState,
    query: super::fleet_history::Query,
    lookups: Option<super::fleet_correlate::Lookups>,
) -> Result<
    (
        Vec<super::fleet_correlate::Held>,
        super::fleet_history::Scanned,
    ),
    crate::output::api::Problem,
> {
    use super::fleet_history::{CLASS_CALLS, KeyRow, MAX_FILES_PER_QUESTION};
    use super::fleet_intake::IntakeRecord;
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let asked = query.clone();
    let (history, files, waiting) = with_center(state, move |center| {
        let waiting = center.intake.snapshot();
        let files = center.history.list(CLASS_CALLS, &asked);
        (center.history.clone(), files, waiting)
    })
    .await?;
    let unreadable = |e: String| {
        tracing::error!("fleet center: the call records could not be read: {e}");
        Problem::detailed(
            StatusCode::SERVICE_UNAVAILABLE,
            "the center could not read its call records; its log names the file",
        )
    };
    let files = files.map_err(unreadable)?;
    let waiting = waiting.map_err(unreadable)?;
    tokio::task::spawn_blocking(move || {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut take = |row: KeyRow| {
            let held = &row.held;
            if lookups.as_ref().is_none_or(|lookups| {
                super::fleet_correlate::wanted(&held.call_id, held.keys.as_ref(), lookups)
            }) && seen.insert((held.member.clone(), row.stream, row.seq, row.sent_at))
            {
                out.push(row.held);
            }
        };
        for row in waiting.rows()? {
            if row.kind.is_call() && query.wants_row(&row) {
                take(KeyRow::of(row));
            }
        }
        let scanned = match &lookups {
            Some(lookups) => {
                history.scan_keyed(&files, &query, lookups, MAX_FILES_PER_QUESTION, &mut take)
            }
            None => history.scan(
                &files,
                &query,
                MAX_FILES_PER_QUESTION,
                &mut |row: IntakeRecord| {
                    if row.kind.is_call() && query.wants_row(&row) {
                        take(KeyRow::of(row));
                    }
                },
            ),
        };
        Ok((out, scanned))
    })
    .await
    .map_err(|_| Problem::new(StatusCode::INTERNAL_SERVER_ERROR))?
    .map_err(unreadable)
}

/// How long before a question's window the rollups that may answer it are
/// looked for: a rollup is received after its interval starts, unless the
/// member's clock is ahead of the center's by up to this much.
#[cfg(feature = "fleet-store")]
const ROLLUP_SKEW: chrono::TimeDelta = chrono::TimeDelta::hours(1);

/// The rollups the center holds of the intervals that start at `from` or
/// later, each once, with its member, and what reading the files found.
///
/// What the intake holds and the list of files are taken under the lock as
/// one step; the files are read on a thread that may block. A rollup both
/// in a file and still in the intake, during a filing, is counted once.
#[cfg(feature = "fleet-store")]
async fn rollups_since(
    state: &CenterState,
    (member, readable): (Option<String>, crate::auth::MemberScope),
    from: DateTime<Utc>,
) -> Result<
    (
        Vec<(String, super::fleet_rollups::Rollup)>,
        super::fleet_history::Scanned,
    ),
    crate::output::api::Problem,
> {
    use super::fleet_history::{CLASS_ROLLUPS, MAX_FILES_PER_QUESTION, Query, RollupRow};
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let query = Query {
        member,
        from: Some(from - ROLLUP_SKEW),
        readable,
        ..Query::all()
    };
    let asked = query.clone();
    let (history, files, waiting) = with_center(state, move |center| {
        let waiting = center.intake.snapshot();
        let files = center.history.list(CLASS_ROLLUPS, &asked);
        (center.history.clone(), files, waiting)
    })
    .await?;
    let unreadable = |e: String| {
        tracing::error!("fleet center: the rollups could not be read: {e}");
        Problem::detailed(
            StatusCode::SERVICE_UNAVAILABLE,
            "the center could not read its rollups; its log names the file",
        )
    };
    let files = files.map_err(unreadable)?;
    let waiting = waiting.map_err(unreadable)?;
    tokio::task::spawn_blocking(move || {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut take = |row: RollupRow| {
            let identity = (
                row.0.member.clone(),
                row.0.stream.clone(),
                row.0.seq,
                row.0.sent_at,
            );
            if let Some(rollup) = row.rollup()
                && query.wants_row(&row)
                && seen.insert(identity)
            {
                out.push((row.0.member, rollup));
            }
        };
        for row in waiting.rows()? {
            if !row.kind.is_call() {
                take(RollupRow(row));
            }
        }
        let scanned = history.scan(&files, &query, MAX_FILES_PER_QUESTION, &mut take);
        Ok((out, scanned))
    })
    .await
    .map_err(|_| Problem::new(StatusCode::INTERNAL_SERVER_ERROR))?
    .map_err(unreadable)
}

/// What a scan of the rollups adds to an answer: whether every file was
/// read, and the files refused and left unread.
#[cfg(feature = "fleet-store")]
fn scan_json(answer: &mut serde_json::Value, scanned: &super::fleet_history::Scanned) {
    let refused: Vec<serde_json::Value> = scanned
        .refused
        .iter()
        .map(|(file, reason)| serde_json::json!({"file": file, "reason": reason}))
        .collect();
    answer["complete"] = serde_json::json!(scanned.complete());
    answer["refused"] = serde_json::Value::Array(refused);
    answer["files_read"] = serde_json::json!(scanned.files_read);
    answer["files_not_read"] = serde_json::json!(scanned.files_not_read);
}

/// The `403` of a question about `member`, whom the token's `members`
/// claim does not reach.
fn not_reached(member: &str) -> crate::output::api::Problem {
    crate::output::api::Problem::detailed(
        axum::http::StatusCode::FORBIDDEN,
        format!(
            "the token's members claim does not reach member {:?}",
            cut(member)
        ),
    )
}

/// The query string of `uri` as pairs.
fn query_pairs(
    uri: &axum::http::Uri,
) -> Result<Vec<(String, String)>, crate::output::api::Problem> {
    axum::extract::Query::try_from_uri(uri)
        .map(|axum::extract::Query(pairs)| pairs)
        .map_err(|e| {
            crate::output::api::Problem::detailed(
                axum::http::StatusCode::BAD_REQUEST,
                e.to_string(),
            )
        })
}

/// `GET /v1/fleet/traffic`: the members' rollups of a window, grouped.
/// Needs scope `inventory` (or `full`, `actions`, `admin`): a rollup holds
/// counts by next hop, domain, response class and codec, and no number or
/// address of a caller.
///
/// Parameters ([`super::fleet_rollups::TrafficQuery`]): `from` (included)
/// and `to` (not included) as RFC 3339 times of the intervals' starts, the
/// last hour when absent; `member`; `group_by`, a comma-separated list of
/// `member`, `time`, `next_hop`, `to_domain`, `response_class` and `codec`;
/// `step_secs`, the width of a `time` group; and `limit`, the most groups.
/// `400` names a parameter that is refused. The answer holds the `total`,
/// the `groups`, the most calls first, and `other`, the groups past the
/// limit summed; `complete` is `false` when a file could not be read.
///
/// A build without the history store answers `501` with
/// [`NO_HISTORY_STORE`].
async fn traffic(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let token =
        crate::output::api::verify_bearer(&state.verifier, &headers, crate::auth::SCOPE_INVENTORY)?;
    let query = super::fleet_rollups::TrafficQuery::parse(&query_pairs(&uri)?, Utc::now())
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    if let Some(member) = query.member.as_deref()
        && !token.members.admits(member)
    {
        return Err(not_reached(member));
    }
    #[cfg(not(feature = "fleet-store"))]
    {
        let _ = (query, token);
        Err(Problem::detailed(
            StatusCode::NOT_IMPLEMENTED,
            NO_HISTORY_STORE,
        ))
    }
    #[cfg(feature = "fleet-store")]
    {
        let readable = token.members;
        let (rollups, scanned) =
            rollups_since(&state, (query.member.clone(), readable.clone()), query.from).await?;
        let mut traffic = super::fleet_rollups::Traffic::default();
        for (member, rollup) in &rollups {
            traffic.add(&query, member, rollup);
        }
        let mut answer = traffic.json(&query);
        scan_json(&mut answer, &scanned);
        // A rollup's interval is on its member's clock: a member far off
        // the center's falls in other windows (OPS-17).
        answer["clock_skew"] = with_center(&state, move |center| {
            let registry = &center.registry;
            registry
                .records()
                .into_iter()
                .filter(|r| readable.admits(&r.member))
                .filter_map(|r| {
                    let offset = registry.clock_offset_secs(&r.member)?;
                    (offset.abs() > super::fleet_rollups::CLOCK_SKEW_SECS).then(
                        || serde_json::json!({"member": r.member, "clock_offset_secs": offset}),
                    )
                })
                .collect::<Vec<_>>()
        })
        .await?
        .into();
        Ok(axum::Json(answer))
    }
}

/// The alert rules' facts of the members `readable` reaches and of the
/// center at `now`, from what the center holds in memory.
fn alert_facts(
    center: &mut Center,
    now: DateTime<Utc>,
    missed: u32,
    readable: &crate::auth::MemberScope,
) -> (
    Vec<super::fleet_rollups::MemberFacts>,
    super::fleet_rollups::CenterFacts,
) {
    use super::fleet_rollups::{CenterFacts, MemberFacts, build_of};
    center
        .forgotten
        .retain(|(_, at)| now.signed_duration_since(*at) < EXPIRED_ALERT_FOR);
    let registry = &center.registry;
    let members = registry
        .records()
        .into_iter()
        .filter(|r| readable.admits(&r.member))
        .map(|r| MemberFacts {
            member: r.member.clone(),
            silent: registry.is_member_silent(r, now, missed),
            version: build_of(&r.inventory),
            token_expires_at: r.inventory["fleet_report"]["token_expires_at"]
                .as_str()
                .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.with_timezone(&Utc)),
            conflict: r.positions.in_conflict(now, r.heartbeat_secs),
            clock_offset_secs: registry.clock_offset_secs(&r.member),
        })
        .collect();
    let facts = CenterFacts {
        degraded: center
            .health
            .degraded
            .as_ref()
            .map(|d| d.last_error.clone()),
        expired: center
            .forgotten
            .iter()
            .filter(|(member, _)| readable.admits(member))
            .cloned()
            .collect(),
    };
    (members, facts)
}

/// What the alert rules find at `now` over `query`'s windows about the
/// fleet members `readable` reaches
/// ([`super::fleet_rollups::alerts`]), with the answer's other members:
/// the windows, and what reading the rollups found. A build without the
/// history store has no rollups: the rules that read them find nothing.
async fn evaluate(
    state: &CenterState,
    now: DateTime<Utc>,
    query: super::fleet_rollups::AlertQuery,
    readable: crate::auth::MemberScope,
) -> Result<(Vec<super::fleet_rollups::Alert>, serde_json::Value), crate::output::api::Problem> {
    use super::fleet_rollups::{AlertInput, alerts};
    let (recent_start, baseline_start) = query.starts(now);
    let missed = state.missed;
    let reach = readable.clone();
    let (members, center) =
        with_center(state, move |c| alert_facts(c, now, missed, &reach)).await?;
    let input = AlertInput {
        now,
        members,
        center,
        recent_secs: query.recent_mins * 60,
        baseline_secs: query.baseline_hours * 3600,
        ..AlertInput::default()
    };
    let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let answer = serde_json::json!({
        "schema_version": 1,
        "now": secs(now),
        "recent_from": secs(recent_start),
        "baseline_from": secs(baseline_start),
        "history_store": HAS_HISTORY_STORE,
    });
    #[cfg(not(feature = "fleet-store"))]
    let _ = readable;
    #[cfg(feature = "fleet-store")]
    let (input, answer) = {
        let (mut input, mut answer) = (input, answer);
        let (rollups, scanned) = rollups_since(state, (None, readable), baseline_start).await?;
        for (member, rollup) in &rollups {
            let window = if rollup.start >= recent_start {
                &mut input.recent
            } else if rollup.start >= baseline_start {
                &mut input.baseline
            } else {
                continue;
            };
            window.entry(member.clone()).or_default().add(rollup);
        }
        scan_json(&mut answer, &scanned);
        (input, answer)
    };
    Ok((alerts(&input), answer))
}

/// `GET /v1/fleet/alerts`: what the alert rules find now
/// ([`super::fleet_rollups::alerts`]): members silent, cloned, with a
/// skewed clock or a token near its end, forgotten, on more than one
/// build, members whose ASR, median MOS or capture drops moved against
/// their own baseline, and a center that cannot write its store. Needs
/// scope `inventory` (or `full`, `actions`, `admin`).
///
/// Parameters ([`super::fleet_rollups::AlertQuery`]): `recent_mins`, the
/// window that ends now (15 when absent), and `baseline_hours`, the window
/// before it (6 when absent). The answer holds the `alerts`, each with
/// `since` when the center's own evaluation, every minute, found it too,
/// their `count`, and `complete`: `false` when a file of rollups could not
/// be read. A build without the history store has no rollups: the rules
/// that read them find nothing, and `history_store` is `false`.
async fn alerts(
    axum::extract::State(state): axum::extract::State<CenterState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Result<axum::Json<serde_json::Value>, crate::output::api::Problem> {
    use crate::output::api::Problem;
    use axum::http::StatusCode;
    let token =
        crate::output::api::verify_bearer(&state.verifier, &headers, crate::auth::SCOPE_INVENTORY)?;
    let query = super::fleet_rollups::AlertQuery::parse(&query_pairs(&uri)?)
        .map_err(|e| Problem::detailed(StatusCode::BAD_REQUEST, e))?;
    let (fired, mut answer) = evaluate(&state, Utc::now(), query, token.members).await?;
    let rows: Vec<serde_json::Value> = {
        let monitor = state.watch.monitor.lock();
        fired
            .iter()
            .map(|alert| {
                let mut row = serde_json::json!(alert);
                row["since"] = serde_json::json!(
                    monitor
                        .since(alert.rule, alert.member.as_deref())
                        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                );
                row
            })
            .collect()
    };
    answer["count"] = serde_json::json!(rows.len());
    answer["alerts"] = serde_json::Value::Array(rows);
    Ok(axum::Json(answer))
}

/// Evaluate the alert rules at `now` over the default windows, log what
/// started and ended, run `--alert-exec` for each change, and say the
/// minute's lines: the refused requests, and a store that still cannot be
/// written.
async fn evaluate_and_tell(state: &CenterState, now: DateTime<Utc>) {
    let query = super::fleet_rollups::AlertQuery::default();
    match evaluate(state, now, query, crate::auth::MemberScope::default()).await {
        Ok((fired, _)) => {
            let changes = state.watch.monitor.lock().update(now, &fired);
            super::fleet_watch::log_changes(&changes);
            if !changes.is_empty()
                && let Some(hook) = state.watch.hook.lock().as_mut()
            {
                hook.run(&changes);
            }
        }
        Err(problem) => tracing::warn!(
            "fleet center: the alert rules were not evaluated: {}",
            problem.detail.unwrap_or_default()
        ),
    }
    state.watch.requests.lock().log_refusals();
    let _ = with_center(state, |center| center.health.log_minute()).await;
}

/// Log members going silent and coming back, every [`SILENCE_CHECK`]; apply
/// retention and rewrite the store every [`UPKEEP_EVERY`].
///
/// Every [`EVALUATE_EVERY`], evaluate the alert rules and say what changed
/// ([`evaluate_and_tell`]).
async fn upkeep(state: CenterState) {
    let mut silent: BTreeSet<String> = BTreeSet::new();
    let mut tick = tokio::time::interval(SILENCE_CHECK);
    let mut last_upkeep = tokio::time::Instant::now();
    let mut last_evaluation = tokio::time::Instant::now();
    #[cfg(feature = "fleet-store")]
    let mut last_filing = tokio::time::Instant::now();
    loop {
        tick.tick().await;
        let now = Utc::now();
        #[cfg(feature = "fleet-store")]
        let filing_is_due = last_filing.elapsed() >= state.calls_flush;
        #[cfg(not(feature = "fleet-store"))]
        let filing_is_due = false;
        let retention_is_due = last_upkeep.elapsed() >= UPKEEP_EVERY;
        #[cfg(feature = "fleet-store")]
        if filing_is_due {
            last_filing = tokio::time::Instant::now();
        }
        if retention_is_due {
            last_upkeep = tokio::time::Instant::now();
        }
        // The pass reads and writes files, so it runs on a thread that may
        // block: the threads that answer requests are not held by it.
        let due = Due {
            filing: filing_is_due,
            retention: retention_is_due,
        };
        let pass = state.clone();
        let before = std::mem::take(&mut silent);
        silent = tokio::task::spawn_blocking(move || upkeep_pass(&pass, now, before, due))
            .await
            .unwrap_or_else(|e| {
                tracing::error!("fleet center: an upkeep pass did not finish: {e}");
                BTreeSet::new()
            });
        if last_evaluation.elapsed() >= EVALUATE_EVERY {
            last_evaluation = tokio::time::Instant::now();
            evaluate_and_tell(&state, now).await;
        }
    }
}

/// What one upkeep pass has to do besides the silence check.
#[derive(Debug, Clone, Copy, Default)]
struct Due {
    /// Whether the call records and the heartbeats are filed.
    filing: bool,
    /// Whether retention is applied.
    retention: bool,
}

/// One upkeep pass at `now`: log the members that went silent or came
/// back since `silent` and the repeated records whose line is due
/// ([`Duplicates::log`]), file what waits when `due` says so, and apply
/// retention when it says so. Returns the members silent now.
///
/// The center's lock is held for each step that reads or changes what the
/// center holds in memory, and for the rewrite of the store file and of
/// the intake that retention does. It is not held while the history store
/// is written or its days are removed.
fn upkeep_pass(
    state: &CenterState,
    now: DateTime<Utc>,
    silent: BTreeSet<String>,
    due: Due,
) -> BTreeSet<String> {
    let mut silent = log_silence_changes(&state.center.lock().registry, now, state.missed, &silent);
    state.center.lock().duplicates.log(now, false);
    #[cfg(not(feature = "fleet-store"))]
    let _ = due.filing;
    #[cfg(feature = "fleet-store")]
    if due.filing && history_has_room(state, now.date_naive()) {
        file_and_log(&state.center, &state.filing);
        file_heartbeats_and_log(&state.center, &state.filing);
    }
    if due.retention {
        #[cfg(feature = "fleet-store")]
        expire_history(
            &state.center,
            &state.filing,
            now,
            state.calls_retention_days,
            state.rollups_retention_days,
            state.retention_hours,
        );
        let mut center = state.center.lock();
        for member in apply_retention(&mut center, now, state.retention_hours) {
            silent.remove(&member);
        }
        let kept: BTreeSet<String> = center
            .registry
            .records()
            .iter()
            .map(|r| r.member.clone())
            .collect();
        drop(center);
        state.drill.retain(&kept);
        match state.audit.lock().trim(now, state.audit_retention_days) {
            Ok(0) => {}
            Ok(gone) => tracing::info!(
                "fleet center: {gone} drill-down audit record(s) past --audit-retention-days {} \
                 removed",
                state.audit_retention_days
            ),
            Err(e) => tracing::warn!("fleet center: retention of the audit record: {e}"),
        }
    }
    silent
}

/// Log each member that went silent or came back since `before`, the set
/// silent at the last check, and return the set silent at `now`.
fn log_silence_changes(
    registry: &Registry,
    now: DateTime<Utc>,
    missed: u32,
    before: &BTreeSet<String>,
) -> BTreeSet<String> {
    let silent_now: BTreeSet<String> = registry.silent(now, missed).into_iter().collect();
    let went: Vec<&MemberRecord> = registry
        .records()
        .into_iter()
        .filter(|r| silent_now.contains(&r.member) && !before.contains(&r.member))
        .collect();
    log_went_silent(&went, now, missed);
    let back: Vec<&String> = before.difference(&silent_now).collect();
    log_heard_again(&back);
    silent_now
}

/// Log the members that went silent: one line for many, so a center that
/// was down, or a site that went dark, does not fill the log with a line
/// per member (FD-17).
fn log_went_silent(went: &[&MemberRecord], now: DateTime<Utc>, missed: u32) {
    match went {
        [] => {}
        [r] => tracing::warn!(
            "fleet member '{}' is silent: no heartbeat for {} s, more than {missed} of its {} s \
             intervals",
            r.member,
            now.signed_duration_since(r.received_at).num_seconds(),
            r.heartbeat_secs
        ),
        many => tracing::warn!(
            "fleet center: {} members went silent, each missing more than {missed} of its \
             heartbeat intervals: {}",
            many.len(),
            super::fleet_watch::named(many.iter().map(|r| r.member.as_str()))
        ),
    }
}

/// Log the members heard again, one line for many.
fn log_heard_again(back: &[&String]) {
    match back {
        [] => {}
        [member] => tracing::info!("fleet member '{member}' is heard again"),
        many => tracing::info!(
            "fleet center: {} members are heard again: {}",
            many.len(),
            super::fleet_watch::named(many.iter().map(|m| m.as_str()))
        ),
    }
}

/// Remove the call records and rollups past retention, and log how many
/// went.
fn trim_intake(intake: &mut super::fleet_intake::Intake, now: DateTime<Utc>, retention_hours: u64) {
    match intake.trim(now, retention(retention_hours)) {
        Ok(0) => {}
        Ok(removed) => tracing::error!(
            "fleet center: {removed} acknowledged call record(s) and rollup(s) waited past \
             --retention-hours {retention_hours} without being filed and were removed; \
             failed_filings in GET /v1/fleet/members counts the filings that failed"
        ),
        Err(e) => tracing::warn!("fleet center: the intake was not rewritten: {e}"),
    }
}

/// Remove the call records and heartbeat rows past retention, forget the
/// members not heard for `--forget-after-days`, rewrite the store when
/// anything changed, and return the members forgotten.
fn apply_retention(center: &mut Center, now: DateTime<Utc>, retention_hours: u64) -> Vec<String> {
    let Center {
        registry,
        store,
        intake,
        waiting,
        forget_after,
        forgotten,
        store_behind,
        ..
    } = center;
    trim_intake(intake, now, retention_hours);
    let gone = registry.expire(now, *forget_after);
    waiting.expire(now - retention(retention_hours));
    log_forgotten(
        &gone,
        u32::try_from(forget_after.num_days()).unwrap_or(u32::MAX),
    );
    forgotten.extend(gone.iter().map(|member| (member.clone(), now)));
    // A failed append leaves `appended` at 0 but the store behind the
    // registry ([`Center::store_behind`]); the rewrite catches it up.
    if store.appended() > 0 || !gone.is_empty() || *store_behind {
        match store.compact_with(registry, &waiting.rows()) {
            Ok(()) => *store_behind = false,
            Err(e) => tracing::warn!("fleet center: the store was not rewritten: {e}"),
        }
    }
    gone
}

/// The store keys the tests use: the key of 32 bytes of `byte`, and no
/// older one.
#[cfg(test)]
fn test_keys(byte: u8) -> Arc<crate::app::fleet_seal::Keys> {
    Arc::new(crate::app::fleet_seal::Keys::new(
        crate::app::fleet_seal::MasterKey::from_bytes([byte; 32]),
        Vec::new(),
    ))
}

/// Whether the heartbeat `hb` is new for a member whose newest record is at
/// `at`, as a store of release 0.5.300 or earlier holds that record: with
/// its cursor and no positions.
#[cfg(test)]
fn admits(at: Option<&Cursor>, hb: &Heartbeat) -> bool {
    let record = at.map(|at| MemberRecord {
        member: "edge-a".to_string(),
        received_at: at.sent_at,
        peer: "192.0.2.1".to_string(),
        heartbeats: 1,
        cursor: at.clone(),
        heartbeat_secs: 30,
        inventory: serde_json::json!({}),
        call_records: 0,
        calls: None,
        positions: super::fleet_positions::Positions::default(),
    });
    is_new(record.as_ref(), &hb.stream, hb.seq)
}

/// The center's idempotency as a property test.
#[cfg(all(test, feature = "fleet-store"))]
#[path = "fleet_center_props.rs"]
mod props;

#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    fn t(s: &str) -> Result<DateTime<Utc>, TestError> {
        Ok(DateTime::parse_from_rfc3339(s)?.with_timezone(&Utc))
    }

    fn line(stream: &str, seq: u64, sent_at: &str, secs: u64) -> String {
        serde_json::json!({
            "schema_version": 1,
            "kind": "heartbeat",
            "stream": stream,
            "seq": seq,
            "sent_at": sent_at,
            "heartbeat_secs": secs,
            "inventory": {"schema_version": 1, "node_name": "edge-a"},
        })
        .to_string()
    }

    fn hb(stream: &str, seq: u64, sent_at: &str) -> Result<Heartbeat, TestError> {
        Ok(Heartbeat {
            stream: stream.to_string(),
            seq,
            sent_at: t(sent_at)?,
            heartbeat_secs: 30,
            inventory: serde_json::json!({"node_name": "edge-a"}),
            calls: None,
            drill: None,
        })
    }

    /// A body of heartbeat lines parses, blank lines and a final newline
    /// included, each record with its fields.
    #[test]
    fn a_batch_of_heartbeats_parses() -> Result<(), TestError> {
        let body = format!(
            "{}\n\n{}\n",
            line("s-1", 1, "2026-11-07T12:00:00Z", 30),
            line("s-1", 2, "2026-11-07T12:00:30Z", 30)
        );
        let got = parse_heartbeats(body.as_bytes())?;
        assert_eq!(got.len(), 2, "two records: {got:?}");
        assert_eq!(got[1].seq, 2, "{got:?}");
        assert_eq!(got[1].stream, "s-1", "{got:?}");
        assert_eq!(got[1].sent_at, t("2026-11-07T12:00:30Z")?, "{got:?}");
        assert_eq!(got[0].heartbeat_secs, 30, "{got:?}");
        assert_eq!(
            got[0].inventory["node_name"], "edge-a",
            "the inventory is kept as sent"
        );
        Ok(())
    }

    /// Every malformed record refuses the whole batch, and the reason names
    /// the line, so nothing is half accepted.
    #[test]
    fn a_malformed_record_refuses_the_batch_and_names_the_line() -> Result<(), TestError> {
        let good = line("s-1", 1, "2026-11-07T12:00:00Z", 30);
        let with = |key: &str, value: serde_json::Value| -> Result<String, TestError> {
            let mut v: serde_json::Value = serde_json::from_str(&good)?;
            v[key] = value;
            Ok(v.to_string())
        };
        let cases: Vec<(String, &str)> = vec![
            ("not json".to_string(), "line 2"),
            (with("kind", serde_json::json!("summary"))?, "kind"),
            (
                with("schema_version", serde_json::json!(2))?,
                "schema_version",
            ),
            (with("stream", serde_json::json!("bad stream!"))?, "stream"),
            (with("seq", serde_json::json!(0))?, "seq"),
            (with("sent_at", serde_json::json!("yesterday"))?, "sent_at"),
            (
                with("heartbeat_secs", serde_json::json!(0))?,
                "heartbeat_secs",
            ),
            (
                with("heartbeat_secs", serde_json::json!(3601))?,
                "heartbeat_secs",
            ),
            (with("inventory", serde_json::json!([1]))?, "inventory"),
        ];
        for (bad, want) in cases {
            assert_ne!(bad, good, "the case must differ from the good record");
            let body = format!("{good}\n{bad}\n");
            let why = parse_batch(body.as_bytes())
                .err()
                .ok_or_else(|| format!("accepted a batch with {bad}"))?;
            assert!(why.contains(want), "{why} does not name {want} for {bad}");
            assert!(why.contains("line 2"), "{why} does not name the line");
        }
        assert!(parse_batch(b"").is_err(), "an empty batch is refused");
        assert!(parse_batch(b"\n\n").is_err(), "a blank batch is refused");
        let many: String = (1..=(MAX_BATCH_RECORDS as u64 + 1))
            .map(|n| line("s-1", n, "2026-11-07T12:00:00Z", 30) + "\n")
            .collect();
        assert!(
            parse_batch(many.as_bytes()).is_err_and(|e| e.contains("records")),
            "more than {MAX_BATCH_RECORDS} records are refused"
        );
        Ok(())
    }

    /// Member and stream ids: letters, digits, `.`, `_` and `-`, at most 64.
    #[test]
    fn ids_are_short_and_plain() {
        for good in ["edge-a", "E.1_x", &"a".repeat(MAX_ID_LEN)] {
            assert!(is_valid_id(good), "{good} refused");
        }
        for bad in ["", "a b", "a/b", "é", &"a".repeat(MAX_ID_LEN + 1), "a\n"] {
            assert!(!is_valid_id(bad), "{bad:?} accepted");
        }
    }

    /// The replay rule. In one stream a record is new when the center did
    /// not accept its position. A record of a stream the center does not
    /// remember is new, whenever it was sent: a member whose spool was
    /// recreated starts a new stream.
    #[test]
    fn a_record_is_new_once_and_a_replay_is_not() -> Result<(), TestError> {
        let at = Cursor {
            stream: "s-1".into(),
            seq: 5,
            sent_at: t("2026-11-07T12:00:00Z")?,
        };
        assert!(
            admits(None, &hb("s-1", 1, "2026-11-07T11:00:00Z")?),
            "first"
        );
        assert!(
            admits(Some(&at), &hb("s-1", 6, "2026-11-07T12:00:30Z")?),
            "next"
        );
        assert!(
            !admits(Some(&at), &hb("s-1", 5, "2026-11-07T12:00:00Z")?),
            "replay"
        );
        assert!(
            !admits(Some(&at), &hb("s-1", 4, "2026-11-07T12:00:30Z")?),
            "older"
        );
        assert!(
            admits(Some(&at), &hb("s-2", 1, "2026-11-07T12:00:01Z")?),
            "a new stream, sent later"
        );
        assert!(
            admits(Some(&at), &hb("s-0", 9, "2026-11-07T12:00:00Z")?),
            "another stream the center does not remember, sent no later, is new"
        );
        Ok(())
    }

    /// Silent once more than `missed` intervals passed since the last
    /// heartbeat; not at exactly that many.
    #[test]
    fn a_member_is_silent_after_the_missed_heartbeats() -> Result<(), TestError> {
        let last = t("2026-11-07T12:00:00Z")?;
        let at = |s: &str| t(s);
        assert!(
            !is_silent(at("2026-11-07T12:01:30Z")?, last, 30, 3),
            "3 x 30 s"
        );
        assert!(
            is_silent(at("2026-11-07T12:01:31Z")?, last, 30, 3),
            "past 3 x 30 s"
        );
        assert!(
            !is_silent(at("2026-11-07T12:00:05Z")?, last, 1, 5),
            "5 x 1 s"
        );
        assert!(
            is_silent(at("2026-11-07T12:00:06Z")?, last, 1, 5),
            "past 5 x 1 s"
        );
        assert!(
            !is_silent(at("2026-11-07T11:59:00Z")?, last, 1, 3),
            "a clock that went back is not silence"
        );
        Ok(())
    }

    /// One request: new records counted once, replays counted as
    /// duplicates, and the member's record is the newest accepted one with
    /// the center's receive time and the peer.
    #[test]
    fn a_plan_counts_new_records_once() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let now = t("2026-11-07T12:00:40Z")?;
        let batch = vec![
            hb("s-1", 1, "2026-11-07T12:00:00Z")?,
            hb("s-1", 2, "2026-11-07T12:00:30Z")?,
        ];
        let plan = reg.plan("edge-a", "192.0.2.11", now, &batch);
        assert_eq!((plan.accepted, plan.duplicate), (2, 0), "{plan:?}");
        let rec = plan.record.clone().ok_or("a record")?;
        assert_eq!(rec.member, "edge-a", "{rec:?}");
        assert_eq!(rec.heartbeats, 2, "{rec:?}");
        assert_eq!(rec.cursor.seq, 2, "{rec:?}");
        assert_eq!(rec.received_at, now, "{rec:?}");
        assert_eq!(rec.peer, "192.0.2.11", "{rec:?}");
        reg.commit(plan);
        // The same batch again, then once more with one new record.
        let again = reg.plan("edge-a", "192.0.2.11", now, &batch);
        assert_eq!((again.accepted, again.duplicate), (0, 2), "{again:?}");
        assert_eq!(again.record, None, "nothing new, nothing to write");
        let mut more = batch.clone();
        more.push(hb("s-1", 3, "2026-11-07T12:01:00Z")?);
        let plan = reg.plan("edge-a", "192.0.2.11", now, &more);
        assert_eq!((plan.accepted, plan.duplicate), (1, 2), "{plan:?}");
        assert_eq!(
            plan.record.as_ref().map(|r| r.heartbeats),
            Some(3),
            "the third record makes three"
        );
        reg.commit(plan);
        assert_eq!(reg.records().len(), 1, "one member");
        assert_eq!(reg.records()[0].heartbeats, 3, "counted once each");
        Ok(())
    }

    /// Retention removes the members last heard before it, and only them.
    #[test]
    fn retention_removes_what_it_should_and_nothing_else() -> Result<(), TestError> {
        let mut reg = Registry::default();
        for (member, at) in [
            ("old", "2026-11-04T11:59:59Z"),
            ("edge", "2026-11-04T12:00:00Z"),
            ("new", "2026-11-07T11:00:00Z"),
        ] {
            let plan = reg.plan(member, "192.0.2.1", t(at)?, &[hb("s", 1, at)?]);
            reg.commit(plan);
        }
        let gone = reg.expire(t("2026-11-07T12:00:00Z")?, chrono::Duration::hours(72));
        assert_eq!(
            gone,
            vec!["old".to_string()],
            "only the member past retention"
        );
        let left: Vec<&str> = reg.records().iter().map(|r| r.member.as_str()).collect();
        assert_eq!(left, ["edge", "new"], "the rest stay");
        Ok(())
    }

    /// The members answer keeps what the center verified apart from what the
    /// member says about itself, and says which members are silent.
    #[test]
    fn the_members_answer_labels_self_reported_fields() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let plan = reg.plan(
            "edge-a",
            "192.0.2.11",
            t("2026-11-07T12:00:00Z")?,
            &[hb("s-1", 1, "2026-11-07T11:59:59Z")?],
        );
        reg.commit(plan);
        let plan = reg.plan(
            "edge-b",
            "192.0.2.12",
            t("2026-11-07T12:01:00Z")?,
            &[hb("s-2", 1, "2026-11-07T12:01:00Z")?],
        );
        reg.commit(plan);
        let v = reg.report(t("2026-11-07T12:01:31Z")?, 3, 72);
        assert_eq!(v["schema_version"], 1, "{v}");
        assert_eq!(v["silent_after_missed"], 3, "{v}");
        assert_eq!(v["retention_hours"], 72, "{v}");
        let rows = v["members"].as_array().ok_or("members")?;
        assert_eq!(rows.len(), 2, "{v}");
        let a = &rows[0];
        assert_eq!(a["member"], "edge-a", "{v}");
        assert_eq!(a["silent"], true, "91 s past a 30 s interval: {v}");
        assert_eq!(rows[1]["silent"], false, "{v}");
        assert_eq!(a["seconds_since_heartbeat"], 91, "{v}");
        assert_eq!(a["verified"]["peer"], "192.0.2.11", "{v}");
        assert_eq!(a["verified"]["received_at"], "2026-11-07T12:00:00Z", "{v}");
        assert_eq!(a["verified"]["heartbeats"], 1, "{v}");
        assert_eq!(
            a["self_reported"]["inventory"]["node_name"], "edge-a",
            "{v}"
        );
        assert_eq!(a["self_reported"]["heartbeat_secs"], 30, "{v}");
        assert_eq!(a["self_reported"]["stream"], "s-1", "{v}");
        assert_eq!(a["self_reported"]["seq"], 1, "{v}");
        assert_eq!(a["self_reported"]["sent_at"], "2026-11-07T11:59:59Z", "{v}");
        assert!(
            a["verified"]["inventory"].is_null(),
            "no claim among the verified: {v}"
        );
        assert_eq!(
            reg.silent(t("2026-11-07T12:01:31Z")?, 3),
            vec!["edge-a".to_string()],
            "the silent list agrees with the answer"
        );
        Ok(())
    }

    /// The store is created 0600, holds what was appended across a reopen,
    /// keeps only the newest record per member after a rewrite, and refuses
    /// a file other users can read.
    #[cfg(unix)]
    #[test]
    fn the_store_is_private_durable_and_compacts() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let (mut store, loaded) = Store::open(&path, test_keys(1))?;
        assert!(loaded.is_empty(), "a new store is empty");
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600,
            "created private"
        );
        let mut reg = Registry::default();
        for seq in 1..=3 {
            let at = format!("2026-11-07T12:00:0{seq}Z");
            let plan = reg.plan("edge-a", "192.0.2.11", t(&at)?, &[hb("s-1", seq, &at)?]);
            store.append(plan.record.as_ref().ok_or("a record")?)?;
            reg.commit(plan);
        }
        assert_eq!(store.appended(), 3, "three lines");
        drop(store);
        let (mut store, loaded) = Store::open(&path, test_keys(1))?;
        assert_eq!(loaded.len(), 3, "every appended line is there");
        let reopened = Registry::from_records(loaded);
        assert_eq!(reopened, reg, "the reopened registry is the one written");
        store.compact(&reopened)?;
        assert_eq!(
            Store::open(&path, test_keys(1))?.1.len(),
            1,
            "the newest record per member"
        );
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600,
            "rewritten private"
        );
        assert_eq!(store.appended(), 0, "a rewrite resets the count");
        drop(store);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let refused = Store::open(&path, test_keys(1));
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("0644") && e.contains("chmod 600")),
            "{refused:?}"
        );
        Ok(())
    }

    /// A store an earlier release wrote in clear, whose last line is cut
    /// short (that center stopped mid-write), is imported with that line
    /// dropped; a bad line before the last is refused, because it is not a
    /// torn write.
    #[test]
    fn a_torn_last_line_is_dropped_and_a_bad_middle_line_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let reg = Registry::default();
        let plan = reg.plan(
            "edge-a",
            "192.0.2.11",
            t("2026-11-07T12:00:00Z")?,
            &[hb("s-1", 1, "2026-11-07T12:00:00Z")?],
        );
        store.append(plan.record.as_ref().ok_or("a record")?)?;
        drop(store);
        let whole = format!(
            "{}\n",
            serde_json::to_string(plan.record.as_ref().ok_or("a record")?)?
        );
        std::fs::write(&path, format!("{whole}{{\"member\":\"edge-b\",\"recei"))?;
        let (_, loaded) = Store::open(&path, test_keys(1))?;
        assert_eq!(loaded.len(), 1, "the torn line is dropped");
        std::fs::write(&path, format!("{whole}garbage\n{whole}"))?;
        assert!(
            Store::open(&path, test_keys(1)).is_err_and(|e| e.contains("line 2")),
            "a bad line before the last is refused, by line"
        );
        Ok(())
    }

    /// FLEET-STORE-TAIL-TRUNCATION: a store whose last acknowledged
    /// heartbeat was removed from the end of the file is refused, by file
    /// and layer, and left as it was found.
    #[test]
    fn failure_a_store_whose_last_heartbeat_was_removed_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let mut reg = Registry::default();
        let mut kept = 0;
        for seq in 1..=2 {
            kept = usize::try_from(std::fs::metadata(&path)?.len())?;
            let plan = reg.plan(
                "edge-a",
                "192.0.2.11",
                t("2026-11-07T12:00:00Z")?,
                &[hb("s-1", seq, "2026-11-07T12:00:00Z")?],
            );
            store.append(plan.record.as_ref().ok_or("a record")?)?;
            reg.commit(plan);
        }
        drop(store);
        let bytes = std::fs::read(&path)?;
        std::fs::write(&path, &bytes[..kept])?;
        assert_eq!(
            Store::open(&path, test_keys(1)).err(),
            Some(format!(
                "--store '{}': sealed layer: the file was cut at its end: it holds 3 of the 5 \
                 entries it was written with",
                path.display()
            )),
            "failure a store whose last heartbeat was removed is refused"
        );
        assert_eq!(
            std::fs::read(&path)?,
            bytes[..kept],
            "the refused file is left as it was found"
        );
        Ok(())
    }

    /// The store a center of a release up to 0.5.245 left, a format 1 file
    /// (the fixture, which the writer of release 0.5.244 made; 0.5.245
    /// writes the same format): this build reads its base and its append,
    /// and writes it again as format 2.
    #[test]
    fn success_a_store_a_release_up_to_0_5_245_wrote_is_read_and_written_again_as_format_2()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        std::fs::copy(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/fleet/center-store-format-1.sealed"
            ),
            &path,
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        assert_eq!(
            std::fs::read(&path)?[4],
            1,
            "the fixture is a format 1 file"
        );
        let (_, records) = Store::open(&path, test_keys(1))?;
        assert_eq!(
            records
                .iter()
                .map(|r| r.member.as_str())
                .collect::<Vec<_>>(),
            vec!["edge-a", "edge-b"],
            "success a store a release up to 0.5.245 wrote is read and written again as format 2"
        );
        assert_eq!(std::fs::read(&path)?[4], 2, "and is format 2 afterwards");
        Ok(())
    }

    /// After a rewrite the store counts its appends again: every member is
    /// read back, and a heartbeat removed from the end is refused.
    #[test]
    fn success_a_rewritten_store_counts_the_appends_after_the_rewrite() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let mut reg = Registry::default();
        let mut kept = 0;
        for (n, member) in ["a", "b", "c"].iter().enumerate() {
            if n == 2 {
                store.compact(&reg)?;
            }
            kept = usize::try_from(std::fs::metadata(&path)?.len())?;
            let at = "2026-11-07T12:00:00Z";
            let plan = reg.plan(member, "192.0.2.11", t(at)?, &[hb("s-1", 1, at)?]);
            store.append(plan.record.as_ref().ok_or("a record")?)?;
            reg.commit(plan);
        }
        drop(store);
        let whole = std::fs::read(&path)?;
        let dir2 = tempfile::tempdir()?;
        let copy = dir2.path().join("center.store");
        std::fs::write(&copy, &whole)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600))?;
        }
        assert_eq!(
            Store::open(&copy, test_keys(1))?.1.len(),
            3,
            "success a rewritten store counts the appends after the rewrite"
        );
        std::fs::write(&path, &whole[..kept])?;
        assert!(
            Store::open(&path, test_keys(1)).is_err_and(|e| e
                .ends_with("was cut at its end: it holds 3 of the 5 entries it was written with")),
            "and the append after the rewrite is counted"
        );
        Ok(())
    }

    /// FLEET-STORE-APPEND-AFTER-FAILED-WRITE: an append that fails must not
    /// leave the store unreadable. Here the second append fails because
    /// the file is away for a moment; the third succeeds; the store must
    /// then reopen with the first and the third heartbeat.
    #[test]
    fn edge_an_append_after_a_failed_append_leaves_a_store_that_reopens() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let away = dir.path().join("away");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let mut reg = Registry::default();
        for member in ["a", "b", "c"] {
            let at = "2026-11-07T12:00:00Z";
            let plan = reg.plan(member, "192.0.2.11", t(at)?, &[hb("s-1", 1, at)?]);
            let record = plan.record.as_ref().ok_or("a record")?;
            if member == "b" {
                std::fs::rename(&path, &away)?;
                assert!(store.append(record).is_err(), "the append fails");
                std::fs::rename(&away, &path)?;
            } else {
                store.append(record)?;
                reg.commit(plan);
            }
        }
        drop(store);
        assert_eq!(
            Store::open(&path, test_keys(1))
                .map(|(_, records)| records.into_iter().map(|r| r.member).collect::<Vec<_>>()),
            Ok(vec!["a".to_string(), "c".to_string()]),
            "edge an append after a failed append leaves a store that reopens"
        );
        Ok(())
    }

    /// The record a first heartbeat from `member` stores.
    fn first_record(member: &str) -> Result<MemberRecord, TestError> {
        let at = "2026-11-07T12:00:00Z";
        let plan = Registry::default().plan(member, "192.0.2.11", t(at)?, &[hb("s-1", 1, at)?]);
        Ok(plan.record.ok_or("a record")?)
    }

    /// The members the store at `path` holds at the next start, in order.
    fn members_at(path: &Path) -> Result<Vec<String>, String> {
        Store::open(path, test_keys(1))
            .map(|(_, records)| records.into_iter().map(|r| r.member).collect())
    }

    /// A store in a new directory that took member `a`, then failed to
    /// take member `b` through a file `open` made, with the real file back
    /// in place after.
    fn store_after_a_failure(
        open: crate::app::fleet_log::OpenFile,
    ) -> Result<(tempfile::TempDir, PathBuf, Store), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        store.append(&first_record("a")?)?;
        store.log_mut().open_with(open);
        if store.append(&first_record("b")?).is_ok() {
            return Err("the append did not fail".into());
        }
        store
            .log_mut()
            .open_with(crate::app::fleet_log::faults::real());
        Ok((dir, path, store))
    }

    #[test]
    fn success_a_store_append_after_a_full_disk_reopens() -> Result<(), TestError> {
        use crate::app::fleet_log::faults::stop_at;
        let (_dir, path, mut store) = store_after_a_failure(stop_at(20, libc::ENOSPC))?;
        store.append(&first_record("c")?)?;
        drop(store);
        assert_eq!(
            members_at(&path),
            Ok(vec!["a".to_string(), "c".to_string()]),
            "success a store append after a full disk reopens"
        );
        Ok(())
    }

    #[test]
    fn success_a_store_append_after_a_failed_sync_holds_no_unacknowledged_member()
    -> Result<(), TestError> {
        use crate::app::fleet_log::faults::sync_fails;
        // The second sync failed: member b is whole in the file, and the
        // center never acknowledged it.
        let (_dir, path, mut store) = store_after_a_failure(sync_fails(1))?;
        store.append(&first_record("c")?)?;
        drop(store);
        assert_eq!(
            members_at(&path),
            Ok(vec!["a".to_string(), "c".to_string()]),
            "success a store append after a failed sync holds no unacknowledged member"
        );
        Ok(())
    }

    #[test]
    fn success_a_compact_after_a_failed_store_append_reopens() -> Result<(), TestError> {
        use crate::app::fleet_log::faults::stop_at;
        let (_dir, path, mut store) = store_after_a_failure(stop_at(7, libc::EIO))?;
        let at = "2026-11-07T12:00:00Z";
        let mut reg = Registry::default();
        let plan = reg.plan("a", "192.0.2.11", t(at)?, &[hb("s-1", 1, at)?]);
        reg.commit(plan);
        store.compact(&reg)?;
        store.append(&first_record("c")?)?;
        drop(store);
        assert_eq!(
            members_at(&path),
            Ok(vec!["a".to_string(), "c".to_string()]),
            "success a compact after a failed store append reopens"
        );
        Ok(())
    }

    #[test]
    fn failure_a_failed_store_append_is_not_counted() -> Result<(), TestError> {
        use crate::app::fleet_log::faults::stop_at;
        let (_dir, _path, store) = store_after_a_failure(stop_at(0, libc::ENOSPC))?;
        assert_eq!(
            store.appended(),
            1,
            "failure a failed store append is not counted"
        );
        Ok(())
    }

    #[test]
    fn failure_store_appends_fail_while_the_disk_is_full_and_work_after() -> Result<(), TestError> {
        use crate::app::fleet_log::faults::{real, stop_at};
        let (_dir, path, mut store) = store_after_a_failure(stop_at(3, libc::ENOSPC))?;
        store.log_mut().open_with(stop_at(40, libc::ENOSPC));
        assert_eq!(
            store
                .append(&first_record("c")?)
                .map_err(|e| e.raw_os_error()),
            Err(Some(libc::ENOSPC)),
            "the append fails while the disk is full"
        );
        store.log_mut().open_with(real());
        store.append(&first_record("d")?)?;
        drop(store);
        assert_eq!(
            members_at(&path),
            Ok(vec!["a".to_string(), "d".to_string()]),
            "failure store appends fail while the disk is full and work after"
        );
        Ok(())
    }

    /// The file releases 0.5.244 to 0.5.247 left when an append failed and
    /// a later one worked: the record after the failure is sealed for a
    /// position the file does not reach. It is refused, by file and layer,
    /// and left as found.
    #[test]
    fn failure_a_store_an_earlier_release_wrote_past_a_failed_append_is_refused()
    -> Result<(), TestError> {
        use crate::app::fleet_seal::{Kind, append_counted};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let mut sealer = write_sealed_reading(
            &path,
            &test_keys(1),
            Kind::Registry,
            std::iter::empty(),
            &|staged| std::fs::read(staged),
        )?;
        let a = sealer.record(&record_line(&first_record("a")?)?)?;
        append_counted(&path, &mut sealer, &a)?;
        // The append of b failed after b was sealed; nothing was written.
        let _ = sealer.record(&record_line(&first_record("b")?)?)?;
        let c = sealer.record(&record_line(&first_record("c")?)?)?;
        append_counted(&path, &mut sealer, &c)?;
        let before = std::fs::read(&path)?;
        assert_eq!(
            Store::open(&path, test_keys(1)).map(|_| ()),
            Err(format!(
                "--store '{}': sealed layer: the file has a record 4 that did not authenticate \
                 (the file was modified, or its records were moved)",
                path.display()
            )),
            "failure a store an earlier release wrote past a failed append is refused"
        );
        assert_eq!(
            std::fs::read(&path)?,
            before,
            "the refused store is left as found"
        );
        Ok(())
    }

    /// As the test above, when the failed append of those releases wrote a
    /// part of its record before it failed.
    #[test]
    fn failure_a_store_an_earlier_release_wrote_past_a_partly_written_append_is_refused()
    -> Result<(), TestError> {
        use crate::app::fleet_seal::{Kind, append_counted};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let mut sealer = write_sealed_reading(
            &path,
            &test_keys(1),
            Kind::Registry,
            std::iter::empty(),
            &|staged| std::fs::read(staged),
        )?;
        let a = sealer.record(&record_line(&first_record("a")?)?)?;
        append_counted(&path, &mut sealer, &a)?;
        let b = sealer.record(&record_line(&first_record("b")?)?)?;
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        file.write_all(&b[..b.len() / 2])?;
        drop(file);
        let c = sealer.record(&record_line(&first_record("c")?)?)?;
        append_counted(&path, &mut sealer, &c)?;
        assert_eq!(
            Store::open(&path, test_keys(1)).map(|_| ()),
            Err(format!(
                "--store '{}': sealed layer: the file has a record 4 that did not authenticate \
                 (the file was modified, or its records were moved)",
                path.display()
            )),
            "failure a store an earlier release wrote past a partly written append is refused"
        );
        Ok(())
    }

    #[test]
    fn edge_a_store_stopped_after_a_failed_append_starts_with_the_members_before_it()
    -> Result<(), TestError> {
        use crate::app::fleet_log::faults::stop_at;
        let (_dir, path, store) = store_after_a_failure(stop_at(20, libc::ENOSPC))?;
        drop(store);
        assert_eq!(
            members_at(&path),
            Ok(vec!["a".to_string()]),
            "edge a store stopped after a failed append starts with the members before it"
        );
        Ok(())
    }

    /// A store whose two counts were damaged is refused by file and layer.
    #[test]
    fn failure_a_store_whose_counts_were_damaged_is_refused() -> Result<(), TestError> {
        use crate::app::fleet_seal::{COUNT_SLOT_BYTES, KEY_HEADER_BYTES};
        let dir = tempfile::tempdir()?;
        let path = sealed_store_of(dir.path(), &["a", "b"])?;
        let mut bytes = std::fs::read(&path)?;
        bytes[KEY_HEADER_BYTES + 10] ^= 1;
        bytes[KEY_HEADER_BYTES + COUNT_SLOT_BYTES + 10] ^= 1;
        std::fs::write(&path, &bytes)?;
        assert_eq!(
            Store::open(&path, test_keys(1)).err(),
            Some(format!(
                "--store '{}': sealed layer: the file has a record count that did not \
                 authenticate (the file was modified, or the key is wrong)",
                path.display()
            )),
            "failure a store whose counts were damaged is refused"
        );
        Ok(())
    }

    /// A store in `dir` under key 1 with one appended heartbeat from each
    /// of `members`.
    fn sealed_store_of(dir: &Path, members: &[&str]) -> Result<PathBuf, TestError> {
        let path = dir.join("center.store");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let mut reg = Registry::default();
        for member in members {
            let at = "2026-11-07T12:00:00Z";
            let plan = reg.plan(member, "192.0.2.11", t(at)?, &[hb("s-1", 1, at)?]);
            store.append(plan.record.as_ref().ok_or("a record")?)?;
            reg.commit(plan);
        }
        Ok(path)
    }

    /// An append the center did not finish, after heartbeats it had
    /// acknowledged, is dropped and the acknowledged ones are kept.
    #[test]
    fn edge_an_unfinished_append_after_counted_heartbeats_is_dropped() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let plan = Registry::default().plan(
            "edge-a",
            "192.0.2.11",
            t("2026-11-07T12:00:00Z")?,
            &[hb("s-1", 1, "2026-11-07T12:00:00Z")?],
        );
        store.append(plan.record.as_ref().ok_or("a record")?)?;
        drop(store);
        let mut bytes = std::fs::read(&path)?;
        bytes.extend([0, 0, 2, 0, 1, 2, 3]);
        std::fs::write(&path, &bytes)?;
        assert_eq!(
            Store::open(&path, test_keys(1))?.1.len(),
            1,
            "edge an unfinished append after counted heartbeats is dropped"
        );
        Ok(())
    }

    /// The minute's upkeep removes a member past retention from the
    /// registry and from the store file, and leaves the others in both.
    #[test]
    fn the_upkeep_applies_retention_to_the_registry_and_the_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let keep = chrono::Duration::hours(72);
        let (mut center, _) = Center::open(
            &path,
            test_keys(1),
            t("2026-11-01T00:00:00Z")?,
            (keep, keep),
            crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
            &|| false,
        )?
        .ok_or("a center")?;
        for (member, at) in [
            ("old", "2026-11-01T00:00:00Z"),
            ("new", "2026-11-07T11:00:00Z"),
        ] {
            let batch = [Record::Heartbeat(hb("s", 1, at)?)];
            center.take(member, "192.0.2.1", t(at)?, &batch)?;
        }
        let gone = apply_retention(&mut center, t("2026-11-07T12:00:00Z")?, 72);
        assert_eq!(gone, vec!["old".to_string()], "only the old member");
        assert_eq!(center.registry.records().len(), 1, "one member left");
        drop(center);
        let mut members: Vec<String> = Store::open(&path, test_keys(1))?
            .1
            .into_iter()
            .map(|r| r.member)
            .collect();
        // A build with the history store keeps the heartbeat row that
        // waits for a filing before the member's record.
        members.dedup();
        assert_eq!(
            members,
            vec!["new".to_string()],
            "removed from the file, its waiting heartbeat row too, and the other stays in it"
        );
        Ok(())
    }

    /// The silence check returns the members silent now, so the next check
    /// logs only what changed.
    #[test]
    fn the_silence_check_returns_who_is_silent_now() -> Result<(), TestError> {
        let mut registry = Registry::default();
        for (member, at) in [
            ("quiet", "2026-11-07T12:00:00Z"),
            ("loud", "2026-11-07T12:01:00Z"),
        ] {
            let plan = registry.plan(member, "192.0.2.1", t(at)?, &[hb("s", 1, at)?]);
            registry.commit(plan);
        }
        let now = t("2026-11-07T12:01:31Z")?;
        let first = log_silence_changes(&registry, now, 3, &BTreeSet::new());
        assert_eq!(first, BTreeSet::from(["quiet".to_string()]), "{first:?}");
        let again = log_silence_changes(&registry, t("2026-11-07T11:00:00Z")?, 3, &first);
        assert!(
            again.is_empty(),
            "nobody silent before they were heard: {again:?}"
        );
        Ok(())
    }

    /// Plain HTTP is refused on any address but loopback; HTTPS anywhere.
    #[test]
    fn plain_http_is_refused_except_on_loopback() -> Result<(), TestError> {
        for (addr, tls, refused) in [
            ("127.0.0.1:8443", false, false),
            ("[::1]:8443", false, false),
            ("192.0.2.10:8443", false, true),
            ("0.0.0.0:8443", false, true),
            ("192.0.2.10:8443", true, false),
            ("0.0.0.0:8443", true, false),
        ] {
            let got = plain_http_refusal(addr.parse()?, tls);
            assert_eq!(got.is_some(), refused, "{addr} tls={tls}: {got:?}");
            if let Some(why) = got {
                assert!(why.contains("--tls-cert"), "{why}");
            }
        }
        Ok(())
    }
}

/// How the center runs: forgetting, silence after an outage, a store that
/// cannot be written, the routes about the center, clocks and the
/// alert evaluation.
#[cfg(test)]
#[path = "fleet_center_ops_tests.rs"]
mod ops_tests;

/// Who reads a center's routes, and the bound on its pulls.
#[cfg(test)]
#[path = "fleet_center_drill_tests.rs"]
mod drill_tests;

/// One behavior each, by category, for the center's rules (SUCCESS, FAILURE,
/// EDGE). The routes are driven in process through the router the center
/// serves, with no socket; the rules through their functions.
#[cfg(test)]
mod behavior_tests {
    use super::*;
    use tower::ServiceExt as _;

    pub(super) type TestError = Box<dyn std::error::Error>;

    /// The key tokens are minted with in these tests, derived at run time
    /// (a literal here is a hard-coded cryptographic value to CodeQL).
    pub(super) fn key() -> &'static [u8] {
        crate::test_material::key_bytes("fleet-center-behavior")
    }

    fn t(s: &str) -> Result<DateTime<Utc>, TestError> {
        Ok(DateTime::parse_from_rfc3339(s)?.with_timezone(&Utc))
    }

    fn hb(stream: &str, seq: u64, sent_at: &str) -> Result<Heartbeat, TestError> {
        Ok(Heartbeat {
            stream: stream.to_string(),
            seq,
            sent_at: t(sent_at)?,
            heartbeat_secs: 30,
            inventory: serde_json::json!({"node_name": "edge-a"}),
            calls: None,
            drill: None,
        })
    }

    fn record(v: serde_json::Value) -> String {
        let mut base = serde_json::json!({
            "schema_version": 1,
            "kind": "heartbeat",
            "stream": "s-1",
            "seq": 1,
            "sent_at": "2026-11-07T12:00:00Z",
            "heartbeat_secs": 30,
            "inventory": {"node_name": "edge-a"},
        });
        if let (Some(b), Some(o)) = (base.as_object_mut(), v.as_object()) {
            for (k, val) in o {
                b.insert(k.clone(), val.clone());
            }
        }
        base.to_string()
    }

    fn without(key: &str) -> String {
        let mut v: serde_json::Value =
            serde_json::from_str(&record(serde_json::json!({}))).unwrap_or_default();
        if let Some(o) = v.as_object_mut() {
            o.remove(key);
        }
        v.to_string()
    }

    fn token(id: &str, scope: &str, exp_offset: i64, audience: &str) -> String {
        crate::auth::mint(
            key(),
            id,
            Utc::now().timestamp() + exp_offset,
            audience,
            scope,
        )
    }

    pub(super) fn member(id: &str) -> String {
        token(
            id,
            crate::auth::SCOPE_FLEET_REPORT,
            3600,
            crate::auth::AUDIENCE_FLEET,
        )
    }

    /// A center state over a store in `dir`, `rate` requests per second.
    pub(super) fn state(dir: &Path, rate: u32) -> Result<CenterState, TestError> {
        state_with_intake(dir, rate, crate::app::fleet_intake::DEFAULT_INTAKE_BYTES)
    }

    /// [`state`] with an intake that holds at most `intake_bytes`.
    pub(super) fn state_with_intake(
        dir: &Path,
        rate: u32,
        intake_bytes: u64,
    ) -> Result<CenterState, TestError> {
        let (center, _) = Center::open(
            &dir.join("center.store"),
            test_keys(1),
            Utc::now(),
            (chrono::Duration::hours(72), chrono::Duration::hours(72)),
            intake_bytes,
            &|| false,
        )?
        .ok_or("a center")?;
        let verifier = Arc::new(center_verifier(key(), None));
        Ok(CenterState {
            center: Arc::new(parking_lot::Mutex::new(center)),
            watch: Arc::new(Watch::new(Utc::now(), serde_json::json!({}), None)),
            forget_after_days: DEFAULT_FORGET_AFTER_DAYS,
            gate: Arc::new(super::super::fleet_gate::Gate::new(
                Arc::clone(&verifier),
                rate,
                None,
            )),
            verifier,
            missed: 3,
            retention_hours: 72,
            calls_retention_days: 90,
            rollups_retention_days: 15,
            #[cfg(feature = "fleet-store")]
            calls_flush: std::time::Duration::from_secs(60),
            #[cfg(feature = "fleet-store")]
            history_max_bytes: None,
            #[cfg(feature = "fleet-store")]
            filing: Arc::new(parking_lot::Mutex::new(())),
            drill: Arc::new(crate::app::fleet_dialogs::DrillCenter::new(
                crate::app::fleet_dialogs::DrillSettings {
                    token_dir: Some(dir.to_path_buf()),
                    ca_file: None,
                    timeout: std::time::Duration::from_secs(2),
                    max_members: 2,
                    allow_loopback: true,
                    ask_ttl: std::time::Duration::from_secs(
                        crate::app::fleet_asks::DEFAULT_ASK_TTL_SECS,
                    ),
                },
            )),
            audit: Arc::new(parking_lot::Mutex::new(
                crate::app::fleet_dialogs::Audit::open(
                    &dir.join("center.store.audit"),
                    test_keys(1),
                    Utc::now(),
                    365,
                )?,
            )),
            audit_retention_days: 365,
        })
    }

    /// One request through the center's router: status and body.
    pub(super) async fn call(
        st: &CenterState,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Vec<u8>,
    ) -> Result<(u16, String), TestError> {
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 40000));
        call_from(st, peer, method, path, auth, axum::body::Body::from(body)).await
    }

    /// [`call`] from `peer`, with any body.
    pub(super) async fn call_from(
        st: &CenterState,
        peer: std::net::SocketAddr,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: axum::body::Body,
    ) -> Result<(u16, String), TestError> {
        let mut req = axum::http::Request::builder().method(method).uri(path);
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        let mut req = req.body(body)?;
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        let resp = router(st.clone()).oneshot(req).await?;
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await?;
        Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
    }

    pub(super) fn bearer(tok: &str) -> String {
        format!("Bearer {tok}")
    }

    fn line() -> Vec<u8> {
        (record(serde_json::json!({"sent_at": Utc::now().to_rfc3339()})) + "\n").into_bytes()
    }

    /// A heartbeat line of `stream` at `seq`, sent `ahead` past now.
    fn line_at(stream: &str, seq: u64, ahead: chrono::TimeDelta) -> String {
        record(serde_json::json!({
            "stream": stream,
            "seq": seq,
            "sent_at": (Utc::now() + ahead).to_rfc3339(),
        })) + "\n"
    }

    /// A record with a `sent_at` far in the future moves nothing the
    /// center decides later records by: once the member's clock is right
    /// its next positions are new, so is a new stream, so is another
    /// member's record, and all of it still holds after a restart. Only
    /// the position it was sent at is taken.
    #[tokio::test]
    async fn edge_a_far_future_sent_at_makes_no_later_record_a_duplicate() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let far = chrono::TimeDelta::days(365 * 70);
        let honest = chrono::TimeDelta::zero();
        let mut st = state(dir.path(), 100)?;
        let steps = [
            (
                "edge-a",
                "s-1",
                5,
                far,
                0,
                "the record of a clock far ahead",
            ),
            (
                "edge-a",
                "s-2",
                1,
                honest,
                0,
                "the first record of a new stream",
            ),
            (
                "edge-a",
                "s-1",
                6,
                honest,
                0,
                "the next one, clock corrected",
            ),
            ("edge-a", "s-1", 7, honest, 0, "the old stream again"),
            (
                "edge-a",
                "s-1",
                4,
                honest,
                0,
                "an earlier position that comes late",
            ),
            (
                "edge-b",
                "s-1",
                5,
                honest,
                0,
                "another member at the same position",
            ),
            (
                "edge-a",
                "s-1",
                5,
                honest,
                1,
                "the far record's position again",
            ),
        ];
        for (id, stream, seq, ahead, duplicate, what) in steps {
            let v = ingest_one(&st, id, &line_at(stream, seq, ahead)).await?;
            assert_eq!(v["duplicate"], duplicate, "{what}: {v}");
            assert_eq!(v["accepted"], 1 - duplicate, "{what}: {v}");
        }
        drop(st);
        st = state(dir.path(), 100)?;
        for (id, stream, seq, duplicate, what) in [
            ("edge-a", "s-1", 8, 0, "the old stream after a restart"),
            ("edge-a", "s-3", 1, 0, "a new stream after a restart"),
            ("edge-b", "s-1", 6, 0, "another member after a restart"),
            (
                "edge-a",
                "s-1",
                5,
                1,
                "the far record's position after a restart",
            ),
        ] {
            let v = ingest_one(&st, id, &line_at(stream, seq, honest)).await?;
            assert_eq!(v["duplicate"], duplicate, "{what}: {v}");
            assert_eq!(v["accepted"], 1 - duplicate, "{what}: {v}");
        }
        Ok(())
    }

    /// The same for call records and rollups: one far ahead leaves the
    /// next positions, a new stream and another member's records new.
    #[test]
    fn edge_a_far_future_call_or_rollup_makes_no_later_record_a_duplicate() -> Result<(), TestError>
    {
        let far = "2096-11-07T12:00:00Z";
        let now = t("2026-11-07T12:00:00Z")?;
        let mut calls = Registry::default();
        let mut rollups = Registry::default();
        for (id, stream, seq, sent_at, accepted, what) in [
            ("edge-a", "s-1", 5, far, 1, "the record far ahead"),
            (
                "edge-a",
                "s-2",
                1,
                "2026-11-07T12:00:02Z",
                1,
                "a new stream",
            ),
            (
                "edge-a",
                "s-1",
                6,
                "2026-11-07T12:00:01Z",
                1,
                "the next position",
            ),
            (
                "edge-a",
                "s-1",
                4,
                "2026-11-07T11:59:59Z",
                1,
                "an earlier position",
            ),
            (
                "edge-b",
                "s-1",
                5,
                "2026-11-07T12:00:02Z",
                1,
                "another member",
            ),
            (
                "edge-a",
                "s-1",
                5,
                "2026-11-07T12:00:03Z",
                0,
                "the same position again",
            ),
        ] {
            let call = call_in(stream, seq, sent_at)?;
            let plan = calls.plan_records(id, "192.0.2.1", now, &[call]);
            assert_eq!(
                (plan.accepted, plan.duplicate, plan.calls.len()),
                (accepted, 1 - accepted, accepted),
                "call record, {what}: {plan:?}"
            );
            calls.commit(plan);
            let rollup = Record::Rollup(RollupRecord {
                stream: stream.to_string(),
                seq,
                sent_at: t(sent_at)?,
                rollup: crate::app::fleet_rollups::Rollup {
                    start: now,
                    secs: 60,
                    capture_drops: 0,
                    buckets: Vec::new(),
                },
            });
            let plan = rollups.plan_records(id, "192.0.2.1", now, &[rollup]);
            assert_eq!(
                (plan.accepted, plan.duplicate, plan.rollups.len()),
                (accepted, 1 - accepted, accepted),
                "rollup, {what}: {plan:?}"
            );
            rollups.commit(plan);
        }
        Ok(())
    }

    /// One heartbeat line of `id` through the ingest route: the answer.
    async fn ingest_one(
        st: &CenterState,
        id: &str,
        line: &str,
    ) -> Result<serde_json::Value, TestError> {
        let auth = bearer(&member(id));
        let body = line.as_bytes().to_vec();
        let (status, body) = call(st, "POST", "/v1/fleet/ingest", Some(&auth), body).await?;
        assert_eq!(status, 200, "the ingest of {id} answers 200: {body}");
        Ok(serde_json::from_str(&body)?)
    }

    /// A reader token whose `members` claim reaches `edge-*` lists only
    /// those members, and is answered `403` about another on each route
    /// that names one; a token without the claim lists every member.
    #[tokio::test]
    async fn failure_a_reader_token_reads_only_the_members_its_claim_reaches()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 100)?;
        for id in ["edge-a", "west-a"] {
            let (status, body) = call(
                &st,
                "POST",
                "/v1/fleet/ingest",
                Some(&bearer(&member(id))),
                line(),
            )
            .await?;
            assert_eq!(status, 200, "{id} reports: {body}");
        }
        let patterns = ["edge-*".to_string()];
        let east = bearer(&crate::auth::mint_claims(
            key(),
            &crate::auth::MintClaims {
                id: "reader-east",
                iat_unix: Utc::now().timestamp(),
                exp_unix: Utc::now().timestamp() + 3600,
                audience: crate::auth::AUDIENCE_FLEET,
                scope: crate::auth::SCOPE_FULL,
                members: &patterns,
            },
        ));
        let listed = |body: &str| -> Result<Vec<String>, TestError> {
            let v: serde_json::Value = serde_json::from_str(body)?;
            Ok(v["members"]
                .as_array()
                .ok_or("a members list")?
                .iter()
                .filter_map(|row| row["member"].as_str().map(str::to_string))
                .collect())
        };
        let (status, body) = call(&st, "GET", "/v1/fleet/members", Some(&east), vec![]).await?;
        assert_eq!(status, 200, "the scoped reader lists: {body}");
        assert_eq!(listed(&body)?, ["edge-a"], "only the members it reaches");
        let mut paths = vec![
            "/v1/fleet/members?member=west-a",
            "/v1/fleet/members/west-a/history",
            "/v1/fleet/traffic?member=west-a",
        ];
        // A build without the history store answers these two `501` first.
        if HAS_HISTORY_STORE {
            paths.extend([
                "/v1/fleet/calls?member=west-a",
                "/v1/fleet/correlated?member=west-a&call_id=c-1",
            ]);
        }
        for path in paths {
            let (status, body) = call(&st, "GET", path, Some(&east), vec![]).await?;
            assert_eq!(status, 403, "{path} about a member out of reach: {body}");
            assert!(
                body.contains("members claim does not reach member"),
                "{path} names why: {body}"
            );
        }
        let one = "/v1/fleet/members?limit=1";
        let (status, body) = call(&st, "GET", one, Some(&east), vec![]).await?;
        assert_eq!(status, 200, "a page of the scoped reader: {body}");
        let v: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            (&v["more"], &v["next"]),
            (&serde_json::json!(false), &serde_json::Value::Null),
            "a page tells nothing of a member out of reach: {v}"
        );
        let every = bearer(&token(
            "reader",
            crate::auth::SCOPE_INVENTORY,
            3600,
            crate::auth::AUDIENCE_FLEET,
        ));
        let (status, body) = call(&st, "GET", "/v1/fleet/members", Some(&every), vec![]).await?;
        assert_eq!(status, 200, "the unscoped reader lists: {body}");
        assert_eq!(
            listed(&body)?,
            ["edge-a", "west-a"],
            "a token without the claim reaches every member"
        );
        Ok(())
    }

    /// The alerts of a scoped reader are about the members its token
    /// reaches only: neither a silent member nor a forgotten one out of
    /// its reach is named, and the center's own evaluation names both.
    #[tokio::test]
    async fn failure_a_scoped_readers_alerts_name_no_member_out_of_reach() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 100)?;
        for id in ["edge-a", "west-a"] {
            ingest_one(&st, id, &line_at("s-1", 1, chrono::TimeDelta::zero())).await?;
        }
        let now = Utc::now();
        for id in ["edge-gone", "west-gone"] {
            st.center.lock().forgotten.push((id.to_string(), now));
        }
        // Past three missed heartbeats, within `EXPIRED_ALERT_FOR`.
        let later = now + chrono::TimeDelta::minutes(5);
        let named = |scope| {
            let st = st.clone();
            async move {
                let query = crate::app::fleet_rollups::AlertQuery::default();
                let (fired, _) = evaluate(&st, later, query, scope)
                    .await
                    .map_err(|p| format!("the alerts: {:?}", p.detail))?;
                Ok::<_, TestError>(serde_json::to_string(&fired)?)
            }
        };
        let east = crate::auth::MemberScope::of(vec!["edge-*".to_string()]);
        let scoped = named(east).await?;
        assert!(
            scoped.contains("edge-a") && scoped.contains("edge-gone"),
            "the members in reach are named: {scoped}"
        );
        assert!(
            !scoped.contains("west-"),
            "no member out of reach is: {scoped}"
        );
        let all = named(crate::auth::MemberScope::default()).await?;
        assert!(
            all.contains("west-a") && all.contains("west-gone"),
            "an unscoped reader is told of every member: {all}"
        );
        Ok(())
    }

    /// `--alert-exec` runs a command, which a path sandbox over the
    /// center's own files would stop: `--sandbox required` refuses to
    /// start with it, and `best-effort` installs none.
    #[test]
    fn failure_a_required_sandbox_refuses_an_alert_command() {
        use crate::sandbox::{SandboxMode, SandboxPaths};
        let paths = SandboxPaths::default();
        let refused = install_sandbox(SandboxMode::Required, &paths, true);
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("--alert-exec") && e.contains("--sandbox required")),
            "the refusal names both flags: {refused:?}"
        );
        assert_eq!(
            install_sandbox(SandboxMode::BestEffort, &paths, true),
            Ok(()),
            "best-effort serves, without a sandbox"
        );
    }

    /// A repeat is counted in the member's row of the members answer.
    #[tokio::test]
    async fn success_repeats_are_counted_in_the_members_answer() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 100)?;
        let line = line_at("s-1", 1, chrono::TimeDelta::zero());
        for _ in 0..3 {
            ingest_one(&st, "edge-a", &line).await?;
        }
        ingest_one(&st, "edge-b", &line).await?;
        let reader = bearer(&token(
            "reader",
            crate::auth::SCOPE_INVENTORY,
            3600,
            crate::auth::AUDIENCE_FLEET,
        ));
        let (status, body) = call(&st, "GET", "/v1/fleet/members", Some(&reader), vec![]).await?;
        assert_eq!(status, 200, "the members answer: {body}");
        let v: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            (
                &v["members"][0]["verified"]["duplicates"],
                &v["members"][1]["verified"]["duplicates"]
            ),
            (&serde_json::json!(2), &serde_json::json!(0)),
            "each member's repeats are its own: {v}"
        );
        Ok(())
    }

    /// Repeats are logged at most once a minute a member, and every one of
    /// them is in some line: those within the minute are in the next line,
    /// or in the line of the center's stop.
    #[cfg(feature = "native")]
    #[test]
    fn edge_repeats_are_logged_once_a_minute_and_none_is_left_out() -> Result<(), TestError> {
        let at = t("2026-11-07T12:00:00Z")?;
        let after = |secs| at + chrono::TimeDelta::seconds(secs);
        let mut held = Duplicates::default();
        let lines = |held: &mut Duplicates, secs, all| {
            crate::test_utils::capture_logs(tracing::Level::INFO, || held.log(after(secs), all))
        };
        held.count("edge-a", 0);
        assert_eq!(lines(&mut held, 0, true), "", "no repeat, no line");
        held.count("edge-a", 3);
        let first = lines(&mut held, 1, false);
        assert!(
            first.contains("3 record(s) of member 'edge-a'") && first.contains("3 since"),
            "the first repeats are logged at once: {first}"
        );
        held.count("edge-a", 2);
        held.count("edge-b", 1);
        let second = lines(&mut held, 30, false);
        assert!(
            !second.contains("edge-a") && second.contains("1 record(s) of member 'edge-b'"),
            "within the minute edge-a waits and edge-b does not: {second}"
        );
        held.count("edge-a", 4);
        let third = lines(&mut held, 61, false);
        assert!(
            third.contains("6 record(s) of member 'edge-a'") && third.contains("9 since"),
            "the next line holds all that waited, and the total: {third}"
        );
        assert_eq!(lines(&mut held, 200, false), "", "nothing new, no line");
        held.count("edge-b", 1);
        held.count("edge-a", 1);
        lines(&mut held, 201, false);
        held.count("edge-a", 1);
        let last = lines(&mut held, 202, true);
        assert!(
            last.contains("1 record(s) of member 'edge-a'") && last.contains("11 since"),
            "the stop logs what still waits: {last}"
        );
        assert_eq!(held.of("edge-a"), 11, "the count is of every repeat");
        Ok(())
    }

    // ── SUCCESS ─────────────────────────────────────────────────────────

    /// A batch of exactly the most records parses.
    #[test]
    fn success_a_batch_at_the_record_limit_parses() -> Result<(), TestError> {
        let body: String = (1..=MAX_BATCH_RECORDS as u64)
            .map(|n| record(serde_json::json!({"seq": n})) + "\n")
            .collect();
        assert_eq!(
            parse_batch(body.as_bytes())?.len(),
            MAX_BATCH_RECORDS,
            "exactly the limit is accepted"
        );
        Ok(())
    }

    /// A gap in a stream's positions (heartbeats the member's cap dropped)
    /// is still new.
    #[test]
    fn success_a_gap_in_positions_is_new() -> Result<(), TestError> {
        let at = Cursor {
            stream: "s".into(),
            seq: 5,
            sent_at: t("2026-11-07T12:00:00Z")?,
        };
        assert!(
            admits(Some(&at), &hb("s", 9, "2026-11-07T12:02:00Z")?),
            "seq 9 after 5 is new"
        );
        Ok(())
    }

    /// Reopened, the registry holds the last record of each member in file
    /// order.
    #[test]
    fn success_the_last_record_per_member_wins() -> Result<(), TestError> {
        let reg = Registry::default();
        let a1 = reg
            .plan(
                "a",
                "192.0.2.1",
                t("2026-11-07T12:00:00Z")?,
                &[hb("s", 1, "2026-11-07T12:00:00Z")?],
            )
            .record
            .ok_or("a record")?;
        let a2 = reg
            .plan(
                "a",
                "192.0.2.2",
                t("2026-11-07T12:01:00Z")?,
                &[hb("s", 2, "2026-11-07T12:01:00Z")?],
            )
            .record
            .ok_or("a record")?;
        let reg = Registry::from_records(vec![a1, a2]);
        assert_eq!(reg.records()[0].peer, "192.0.2.2", "the later record");
        Ok(())
    }

    /// The members answer lists members by id.
    #[test]
    fn success_members_are_listed_by_id() -> Result<(), TestError> {
        let mut reg = Registry::default();
        for m in ["edge-c", "edge-a", "edge-b"] {
            let p = reg.plan(
                m,
                "192.0.2.1",
                t("2026-11-07T12:00:00Z")?,
                &[hb("s", 1, "2026-11-07T12:00:00Z")?],
            );
            reg.commit(p);
        }
        let v = reg.report(t("2026-11-07T12:00:01Z")?, 3, 72);
        let ids: Vec<&str> = v["members"]
            .as_array()
            .ok_or("members")?
            .iter()
            .filter_map(|r| r["member"].as_str())
            .collect();
        assert_eq!(ids, ["edge-a", "edge-b", "edge-c"], "sorted by member id");
        Ok(())
    }

    /// Call record `seq` of `stream`, sent at `sent_at`.
    fn call_in(stream: &str, seq: u64, sent_at: &str) -> Result<Record, TestError> {
        Ok(Record::Call(Box::new(CallRecord {
            stream: stream.to_string(),
            seq,
            sent_at: t(sent_at)?,
            selected_by: "failed".to_string(),
            call: serde_json::json!({"call_id": format!("{stream}-{seq}@example.com")}),
            keys: None,
        })))
    }

    /// The heartbeat at `seq` of `stream`, with its position in its
    /// inventory.
    fn beat_at(stream: &str, seq: u64, sent_at: &str) -> Result<Record, TestError> {
        let mut beat = hb(stream, seq, sent_at)?;
        beat.inventory = serde_json::json!({"node_name": "edge-a", "seq": seq});
        Ok(Record::Heartbeat(beat))
    }

    /// OPS-02: a member whose clock ran two hours ahead loses its spool and
    /// starts again with the right clock. Its new stream's heartbeats and
    /// call records are new, and none is dropped as a duplicate.
    #[test]
    fn success_a_new_stream_after_a_clock_set_back_is_accepted() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let p = reg.plan_records(
            "edge-f",
            "192.0.2.1",
            t("2026-12-19T12:00:00Z")?,
            &[beat_at("old", 116, "2026-12-19T14:00:00Z")?],
        );
        reg.commit(p);
        let p = reg.plan_records(
            "edge-f",
            "192.0.2.1",
            t("2026-12-19T12:01:00Z")?,
            &[
                beat_at("new", 1, "2026-12-19T12:01:00Z")?,
                call_in("new", 2, "2026-12-19T12:01:00Z")?,
            ],
        );
        assert_eq!(
            (p.accepted, p.duplicate, p.calls.len()),
            (2, 0, 1),
            "success the new stream's heartbeat and call record are new: {p:?}"
        );
        reg.commit(p);
        let record = reg.records()[0].clone();
        assert_eq!(
            (record.cursor.stream.as_str(), record.cursor.seq),
            ("new", 2),
            "success the member's position is in its new stream"
        );
        Ok(())
    }

    /// Records of one stream that arrive out of order are each accepted
    /// once, and an older heartbeat does not replace a newer one's
    /// inventory.
    #[test]
    fn success_records_of_a_stream_out_of_order_are_each_accepted_once() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let now = t("2026-12-19T12:00:00Z")?;
        let at = "2026-12-19T12:00:00Z";
        let p = reg.plan_records(
            "edge-a",
            "192.0.2.1",
            now,
            &[
                beat_at("s", 4, at)?,
                call_in("s", 1, at)?,
                call_in("s", 2, at)?,
                beat_at("s", 3, at)?,
            ],
        );
        assert_eq!(
            (p.accepted, p.duplicate, p.calls.len(), p.heartbeats.len()),
            (4, 0, 2, 2),
            "success every record is new once: {p:?}"
        );
        reg.commit(p);
        let record = reg.records()[0].clone();
        assert_eq!(
            (
                record.cursor.seq,
                record.inventory["seq"].as_u64(),
                record.heartbeats
            ),
            (4, Some(4), 2),
            "success the newest heartbeat stays what the member's record says"
        );
        let p = reg.plan_records(
            "edge-a",
            "192.0.2.1",
            now,
            &[
                call_in("s", 2, at)?,
                beat_at("s", 4, at)?,
                call_in("s", 5, at)?,
            ],
        );
        assert_eq!(
            (p.accepted, p.duplicate),
            (1, 2),
            "success a record sent again is a duplicate, and the next one is new"
        );
        Ok(())
    }

    /// A record of an old stream the center remembers is a duplicate when it
    /// was accepted, also after another stream started.
    #[test]
    fn success_a_replay_of_an_old_stream_is_a_duplicate() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let now = t("2026-12-19T12:00:00Z")?;
        let at = "2026-12-19T12:00:00Z";
        for record in [
            beat_at("a", 1, at)?,
            beat_at("a", 2, at)?,
            beat_at("b", 1, at)?,
        ] {
            let p = reg.plan_records("edge-a", "192.0.2.1", now, &[record]);
            reg.commit(p);
        }
        let p = reg.plan_records("edge-a", "192.0.2.1", now, &[beat_at("a", 2, at)?]);
        assert_eq!(
            (p.accepted, p.duplicate),
            (0, 1),
            "success the old stream's record sent again is a duplicate"
        );
        Ok(())
    }

    /// The positions outlast the store file: a member record written and
    /// read back still knows the positions accepted out of order.
    #[test]
    fn success_positions_outlast_the_store_file() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let now = t("2026-12-19T12:00:00Z")?;
        let at = "2026-12-19T12:00:00Z";
        let p = reg.plan_records("edge-a", "192.0.2.1", now, &[beat_at("s", 3, at)?]);
        reg.commit(p);
        let line = serde_json::to_string(reg.records()[0])?;
        let reg = Registry::from_records(vec![serde_json::from_str(&line)?]);
        let p = reg.plan_records(
            "edge-a",
            "192.0.2.1",
            now,
            &[call_in("s", 1, at)?, beat_at("s", 3, at)?],
        );
        assert_eq!(
            (p.accepted, p.duplicate),
            (1, 1),
            "success the earlier position is new and the one accepted is not"
        );
        Ok(())
    }

    /// FD-04: two processes that report under one member in turn are an
    /// identity conflict in the members answer; a restart with a new
    /// stream is not.
    #[test]
    fn success_two_streams_in_turn_are_an_identity_conflict() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let start = t("2026-12-19T12:00:00Z")?;
        for (n, stream) in ["a", "b", "a", "b"].into_iter().enumerate() {
            let secs = i64::try_from(n)? * 15;
            let now = start + chrono::Duration::seconds(secs);
            let seq = u64::try_from(n)? + 1;
            let p = reg.plan_records(
                "edge-a",
                "192.0.2.1",
                now,
                &[beat_at(stream, seq, "2026-12-19T12:00:00Z")?],
            );
            reg.commit(p);
        }
        let v = reg.report(start + chrono::Duration::seconds(45), 3, 72);
        assert_eq!(
            (
                &v["members"][0]["identity_conflict"],
                &v["members"][0]["streams_active"]
            ),
            (&serde_json::json!(true), &serde_json::json!(2)),
            "success the members answer names the conflict: {v}"
        );
        let mut restart = Registry::default();
        for (n, stream) in ["a", "b", "b"].into_iter().enumerate() {
            let now = start + chrono::Duration::seconds(i64::try_from(n)? * 15);
            let p = restart.plan_records(
                "edge-a",
                "192.0.2.1",
                now,
                &[beat_at(
                    stream,
                    u64::try_from(n)? + 1,
                    "2026-12-19T12:00:00Z",
                )?],
            );
            restart.commit(p);
        }
        let v = restart.report(start + chrono::Duration::seconds(30), 3, 72);
        assert_eq!(
            v["members"][0]["identity_conflict"],
            serde_json::json!(false),
            "success a restart with a new stream is no conflict: {v}"
        );
        Ok(())
    }

    /// Two members' plans are independent: one's cursor does not touch the
    /// other's.
    #[test]
    fn success_members_have_their_own_cursors() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let p = reg.plan(
            "a",
            "192.0.2.1",
            t("2026-11-07T12:00:00Z")?,
            &[hb("s", 5, "2026-11-07T12:00:00Z")?],
        );
        reg.commit(p);
        let p = reg.plan(
            "b",
            "192.0.2.2",
            t("2026-11-07T12:00:00Z")?,
            &[hb("s", 1, "2026-11-07T11:00:00Z")?],
        );
        assert_eq!(p.accepted, 1, "b's first record is new whatever a holds");
        Ok(())
    }

    /// A store in `dir` under `keys` with one heartbeat from each of
    /// `members` appended, and the path of its file.
    fn sealed_store(
        dir: &Path,
        keys: Arc<crate::app::fleet_seal::Keys>,
        members: &[&str],
    ) -> Result<PathBuf, TestError> {
        let path = dir.join("center.store");
        let (mut store, _) = Store::open(&path, keys)?;
        let mut reg = Registry::default();
        for m in members {
            let at = "2026-11-07T12:00:00Z";
            let p = reg.plan(m, "192.0.2.1", t(at)?, &[hb("s", 1, at)?]);
            store.append(p.record.as_ref().ok_or("r")?)?;
            reg.commit(p);
        }
        Ok(path)
    }

    /// The members a store file opens to under `keys`.
    fn members_of(
        path: &Path,
        keys: Arc<crate::app::fleet_seal::Keys>,
    ) -> Result<Vec<String>, String> {
        Store::open(path, keys).map(|(_, r)| r.into_iter().map(|r| r.member).collect())
    }

    /// Whether `needle` appears anywhere in the file.
    fn file_holds(path: &Path, needle: &[u8]) -> Result<bool, TestError> {
        Ok(std::fs::read(path)?
            .windows(needle.len())
            .any(|w| w == needle))
    }

    /// The store file is a sealed file and holds no member name, node name
    /// or address in clear, after an append and after a rewrite.
    #[test]
    fn success_the_store_file_is_sealed_and_holds_no_member_in_clear() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["edge-secret-a"])?;
        for needle in [
            &b"edge-secret-a"[..],
            b"192.0.2.1",
            b"\"member\"",
            b"node_name",
        ] {
            assert!(
                !file_holds(&path, needle)?,
                "{:?}",
                String::from_utf8_lossy(needle)
            );
        }
        assert_eq!(&std::fs::read(&path)?[..4], b"SNFS", "a sealed file");
        let (mut store, records) = Store::open(&path, test_keys(1))?;
        store.compact(&Registry::from_records(records))?;
        assert!(!file_holds(&path, b"edge-secret-a")?, "after a rewrite");
        assert_eq!(
            &std::fs::read(&path)?[..4],
            b"SNFS",
            "still a sealed file after a rewrite"
        );
        Ok(())
    }

    /// A store an earlier release wrote in clear is read, and the file is
    /// sealed by the time `open` returns.
    #[test]
    fn success_a_plaintext_store_is_imported_and_sealed() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let reg = Registry::default();
        let at = "2026-11-07T12:00:00Z";
        let p = reg.plan("edge-old", "192.0.2.7", t(at)?, &[hb("s", 1, at)?]);
        let line = serde_json::to_string(p.record.as_ref().ok_or("r")?)?;
        std::fs::write(&path, format!("{line}\n"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        assert_eq!(
            members_of(&path, test_keys(1))?,
            vec!["edge-old".to_string()],
            "the member the clear store held"
        );
        assert!(!file_holds(&path, b"edge-old")?, "no longer in clear");
        assert_eq!(
            members_of(&path, test_keys(1))?,
            vec!["edge-old".to_string()],
            "the member, read from the sealed file"
        );
        Ok(())
    }

    /// A store written under an earlier key opens when that key is listed
    /// as old, and is under the current key afterwards.
    #[test]
    fn success_a_store_under_an_old_key_opens_and_moves_to_the_current_key() -> Result<(), TestError>
    {
        use crate::app::fleet_seal::{Keys, MasterKey};
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a", "b"])?;
        let rotated = Arc::new(Keys::new(
            MasterKey::from_bytes([2; 32]),
            vec![MasterKey::from_bytes([1; 32])],
        ));
        assert_eq!(
            members_of(&path, rotated)?.len(),
            2,
            "both members, read under the old key"
        );
        assert_eq!(
            members_of(&path, test_keys(2))?.len(),
            2,
            "the new key alone now opens it"
        );
        assert!(
            members_of(&path, test_keys(1)).is_err(),
            "the old key no longer does"
        );
        Ok(())
    }

    /// A store under a key that is not loaded is refused: the message names
    /// the sealed layer, the file, the key id and the flag that fixes it.
    #[test]
    fn failure_a_store_under_a_key_that_is_not_loaded_names_the_key_and_the_flag()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a"])?;
        let before = std::fs::read(&path)?;
        let e = members_of(&path, test_keys(2)).err().unwrap_or_default();
        let id = test_keys(1).current().id().to_string();
        assert!(e.contains("sealed layer"), "{e}");
        assert!(e.contains("center.store"), "{e}");
        assert!(e.contains(&id), "{e}");
        assert!(e.contains("--store-old-key-file"), "{e}");
        assert_eq!(
            std::fs::read(&path)?,
            before,
            "a refused file is not touched"
        );
        Ok(())
    }

    /// One changed byte anywhere in the store refuses it, and the file is
    /// left as it was found.
    #[test]
    fn failure_a_modified_store_is_refused_as_the_sealed_layer() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a", "b"])?;
        let good = std::fs::read(&path)?;
        for at in [20, good.len() / 2, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 0x01;
            std::fs::write(&path, &bad)?;
            let e = members_of(&path, test_keys(1)).err().unwrap_or_default();
            assert!(
                e.contains("sealed layer") && e.contains("center.store"),
                "byte {at}: {e}"
            );
            assert_eq!(std::fs::read(&path)?, bad, "byte {at}: left as found");
        }
        Ok(())
    }

    /// A store cut inside the records it was rewritten with is refused as
    /// truncated.
    #[test]
    fn failure_a_truncated_store_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a", "b"])?;
        let (mut store, records) = Store::open(&path, test_keys(1))?;
        store.compact(&Registry::from_records(records))?;
        drop(store);
        let good = std::fs::read(&path)?;
        std::fs::write(&path, &good[..good.len() - 30])?;
        let e = members_of(&path, test_keys(1)).err().unwrap_or_default();
        assert!(e.contains("sealed layer") && e.contains("truncated"), "{e}");
        Ok(())
    }

    /// A sealed file of another kind, put where the store is, is refused.
    #[test]
    fn failure_an_intake_file_in_the_stores_place_is_refused() -> Result<(), TestError> {
        use crate::app::fleet_seal::{Kind, LogSealer, system_draw};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let keys = test_keys(1);
        let (mut sealer, header) = LogSealer::new(keys.current(), Kind::Intake, &system_draw)?;
        let mut bytes = header.to_vec();
        bytes.extend(sealer.base_end()?);
        std::fs::write(&path, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let e = members_of(&path, keys).err().unwrap_or_default();
        assert!(e.contains("sealed layer") && e.contains("intake"), "{e}");
        Ok(())
    }

    /// A sealed record that authenticates but is not a member record is
    /// refused by its position.
    #[test]
    fn failure_a_sealed_record_that_is_not_a_member_record_is_refused() -> Result<(), TestError> {
        use crate::app::fleet_seal::{Kind, LogSealer, system_draw};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let keys = test_keys(1);
        let (mut sealer, header) = LogSealer::new(keys.current(), Kind::Registry, &system_draw)?;
        let mut bytes = header.to_vec();
        bytes.extend(sealer.record(b"{\"not\":\"a member\"}")?);
        bytes.extend(sealer.base_end()?);
        std::fs::write(&path, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        let e = members_of(&path, keys).err().unwrap_or_default();
        assert!(
            e.contains("record 1") && e.contains("not a member record"),
            "{e}"
        );
        Ok(())
    }

    /// An append the center did not finish is dropped at the next start,
    /// and every record before it is kept.
    #[test]
    fn edge_a_torn_append_is_dropped_and_the_rest_kept() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a", "b"])?;
        // A part of a third record, and no count for it: the center
        // stopped while it wrote the record.
        let mut torn = std::fs::read(&path)?;
        torn.extend([0, 0, 2, 0, 9, 9, 9, 9, 9, 9, 9]);
        std::fs::write(&path, &torn)?;
        assert_eq!(
            members_of(&path, test_keys(1))?,
            vec!["a".to_string(), "b".to_string()],
            "the two whole appends"
        );
        Ok(())
    }

    /// A part cut from the last counted append is no unfinished write: the
    /// record was on disk whole before it was counted, so the store is
    /// refused.
    #[test]
    fn failure_a_counted_append_cut_short_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a", "b", "c"])?;
        let good = std::fs::read(&path)?;
        std::fs::write(&path, &good[..good.len() - 7])?;
        let e = members_of(&path, test_keys(1)).err().map(|e| e.to_string());
        assert!(
            e.as_deref()
                .is_some_and(|e| e.contains("sealed layer: the file was cut at its end")),
            "failure a counted append cut short is refused: {e:?}"
        );
        Ok(())
    }

    /// Every open writes the file again under a new data key, so a data key
    /// never seals for two processes: the same members, different bytes.
    #[test]
    fn edge_each_open_writes_the_file_under_a_new_data_key() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a"])?;
        let first = std::fs::read(&path)?;
        assert_eq!(members_of(&path, test_keys(1))?.len(), 1, "the one member");
        let second = std::fs::read(&path)?;
        assert_ne!(first[14..30], second[14..30], "a new file id");
        assert_ne!(first[30..91], second[30..91], "a new wrapped data key");
        Ok(())
    }

    /// A record appended after a rewrite is sealed for the rewritten file:
    /// the store reopens with the rewritten records and the appended one.
    #[test]
    fn edge_an_append_after_a_rewrite_reopens() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a"])?;
        let (mut store, records) = Store::open(&path, test_keys(1))?;
        let mut reg = Registry::from_records(records);
        store.compact(&reg)?;
        let at = "2026-11-07T12:00:05Z";
        let p = reg.plan("b", "192.0.2.2", t(at)?, &[hb("s", 1, at)?]);
        store.append(p.record.as_ref().ok_or("r")?)?;
        reg.commit(p);
        drop(store);
        assert_eq!(
            members_of(&path, test_keys(1))?,
            vec!["a".to_string(), "b".to_string()],
            "the rewritten member and the one appended after"
        );
        Ok(())
    }

    /// A staged rewrite that does not read back is refused before it can
    /// replace the store: changed bytes, a missing end, or a record short.
    #[test]
    fn failure_a_staged_rewrite_that_does_not_read_back_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a", "b"])?;
        let (mut store, records) = Store::open(&path, test_keys(1))?;
        store.compact(&Registry::from_records(records))?;
        let good = std::fs::read(&path)?;
        let keys = test_keys(1);
        assert!(
            staged_reads_back(&good, &keys, crate::app::fleet_seal::Kind::Registry, 2).is_ok(),
            "the rewrite reads back"
        );
        let mut changed = good.clone();
        changed[good.len() / 2] ^= 1;
        assert!(
            staged_reads_back(&changed, &keys, crate::app::fleet_seal::Kind::Registry, 2).is_err(),
            "a changed byte"
        );
        assert!(
            staged_reads_back(
                &good[..good.len() - 29],
                &keys,
                crate::app::fleet_seal::Kind::Registry,
                2
            )
            .is_err(),
            "no end of the base"
        );
        assert!(
            staged_reads_back(&good, &keys, crate::app::fleet_seal::Kind::Registry, 3).is_err(),
            "a record short"
        );
        Ok(())
    }

    /// A store an earlier release wrote in clear is still there, byte for
    /// byte, when the sealed copy staged beside it does not read back.
    #[test]
    fn failure_a_clear_store_is_kept_when_its_sealed_copy_does_not_read_back()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let reg = Registry::default();
        let at = "2026-11-07T12:00:00Z";
        let p = reg.plan("edge-old", "192.0.2.7", t(at)?, &[hb("s", 1, at)?]);
        let clear = format!(
            "{}\n",
            serde_json::to_string(p.record.as_ref().ok_or("r")?)?
        );
        std::fs::write(&path, &clear)?;
        let records = plaintext_records(clear.as_bytes())?;
        let damaged = |staged: &Path| {
            let mut bytes = std::fs::read(staged)?;
            let middle = bytes.len() / 2;
            bytes[middle] ^= 1;
            Ok(bytes)
        };
        let e = write_sealed_reading(
            &path,
            &test_keys(1),
            crate::app::fleet_seal::Kind::Registry,
            records
                .iter()
                .map(|r| serde_json::to_vec(r).map_err(std::io::Error::other)),
            &damaged,
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(e.starts_with("the staged store "), "refused: '{e}'");
        assert_eq!(std::fs::read(&path)?, clear.as_bytes(), "the clear store");
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1, "no staged file");
        Ok(())
    }

    /// The staged file of a rewrite is gone afterwards, so no second copy
    /// of the store is left beside it.
    #[test]
    fn edge_a_rewrite_leaves_no_staged_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = sealed_store(dir.path(), test_keys(1), &["a"])?;
        let (mut store, records) = Store::open(&path, test_keys(1))?;
        store.compact(&Registry::from_records(records))?;
        let names: Vec<String> = std::fs::read_dir(dir.path())?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["center.store".to_string()], "{names:?}");
        Ok(())
    }

    /// A rewritten store reopens to the same registry.
    #[test]
    fn success_a_compacted_store_reopens_the_same() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("s");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let mut reg = Registry::default();
        for m in ["a", "b"] {
            let p = reg.plan(
                m,
                "192.0.2.1",
                t("2026-11-07T12:00:00Z")?,
                &[hb("s", 1, "2026-11-07T12:00:00Z")?],
            );
            store.append(p.record.as_ref().ok_or("r")?)?;
            reg.commit(p);
        }
        store.compact(&reg)?;
        drop(store);
        let (_, loaded) = Store::open(&path, test_keys(1))?;
        assert_eq!(Registry::from_records(loaded), reg, "same registry");
        Ok(())
    }

    /// The ingest answers `200` with the member, and counts.
    #[tokio::test]
    async fn success_the_ingest_answers_the_counts() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let (status, body) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            line(),
        )
        .await?;
        assert_eq!(status, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            (
                v["member"].clone(),
                v["accepted"].clone(),
                v["duplicate"].clone()
            ),
            ("edge-a".into(), 1.into(), 0.into()),
            "{v}"
        );
        Ok(())
    }

    /// The `Bearer` scheme is matched without regard to case.
    #[tokio::test]
    async fn success_a_lowercase_bearer_scheme_is_accepted() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let auth = format!("bearer {}", member("edge-a"));
        let (status, body) = call(&st, "POST", "/v1/fleet/ingest", Some(&auth), line()).await?;
        assert_eq!(status, 200, "{body}");
        Ok(())
    }

    /// An `admin` token reads the members list.
    #[tokio::test]
    async fn success_an_admin_token_reads_the_members() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = token(
            "op",
            crate::auth::SCOPE_ADMIN,
            3600,
            crate::auth::AUDIENCE_API,
        );
        let (status, _) = call(
            &st,
            "GET",
            "/v1/fleet/members",
            Some(&bearer(&tok)),
            Vec::new(),
        )
        .await?;
        assert_eq!(status, 200, "admin reads the members");
        Ok(())
    }

    /// A heartbeat taken through the route is in the store file at once.
    #[tokio::test]
    async fn success_an_accepted_heartbeat_is_on_disk() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            line(),
        )
        .await?;
        let bytes = std::fs::read(dir.path().join("center.store"))?;
        let log = crate::app::fleet_seal::open_log(
            &bytes,
            &test_keys(1),
            crate::app::fleet_seal::Kind::Registry,
        )
        .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(log.records.last().ok_or("a record")?).into_owned();
        assert!(
            text.contains("\"member\":\"edge-a\""),
            "appended before the answer: {text}"
        );
        Ok(())
    }

    /// The members answer carries the center's settings.
    #[test]
    fn success_the_answer_carries_the_settings() -> Result<(), TestError> {
        let v = Registry::default().report(t("2026-11-07T12:00:00Z")?, 5, 24);
        assert_eq!(
            (
                v["silent_after_missed"].clone(),
                v["retention_hours"].clone(),
                v["now"].clone()
            ),
            (5.into(), 24.into(), "2026-11-07T12:00:00Z".into()),
            "{v}"
        );
        Ok(())
    }

    // ── FAILURE ─────────────────────────────────────────────────────────

    /// A body that is not UTF-8 is refused.
    #[test]
    fn failure_a_body_that_is_not_utf8_is_refused() {
        assert!(
            parse_batch(&[0xff, 0xfe, b'\n']).is_err_and(|e| e.contains("UTF-8")),
            "not UTF-8"
        );
    }

    /// A record without its `inventory` is refused, by line.
    #[test]
    fn failure_a_record_without_an_inventory_is_refused() {
        let body = without("inventory") + "\n";
        assert!(
            parse_batch(body.as_bytes())
                .is_err_and(|e| e == "line 1: inventory must be a JSON object"),
            "a missing field"
        );
    }

    /// An inventory of `null` is refused.
    #[test]
    fn failure_a_null_inventory_is_refused() {
        let body = record(serde_json::json!({"inventory": null}));
        assert!(
            parse_batch(body.as_bytes()).is_err_and(|e| e.contains("inventory")),
            "null inventory"
        );
    }

    /// No `Authorization` header: `401`.
    #[tokio::test]
    async fn failure_no_credential_is_401() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        assert_eq!(
            call(&st, "POST", "/v1/fleet/ingest", None, line()).await?.0,
            401,
            "no header"
        );
        Ok(())
    }

    /// A `Basic` credential: `401`.
    #[tokio::test]
    async fn failure_a_basic_credential_is_401() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let auth = format!("Basic {}", member("edge-a"));
        assert_eq!(
            call(&st, "POST", "/v1/fleet/ingest", Some(&auth), line())
                .await?
                .0,
            401,
            "Basic"
        );
        Ok(())
    }

    /// An expired member token: `401`.
    #[tokio::test]
    async fn failure_an_expired_token_is_401() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = token(
            "edge-a",
            crate::auth::SCOPE_FLEET_REPORT,
            -10,
            crate::auth::AUDIENCE_API,
        );
        assert_eq!(
            call(&st, "POST", "/v1/fleet/ingest", Some(&bearer(&tok)), line())
                .await?
                .0,
            401,
            "expired"
        );
        Ok(())
    }

    /// A member token minted for the MCP audience: `401`.
    #[tokio::test]
    async fn failure_an_mcp_audience_token_is_401() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = token(
            "edge-a",
            crate::auth::SCOPE_FLEET_REPORT,
            3600,
            crate::auth::AUDIENCE_MCP,
        );
        assert_eq!(
            call(&st, "POST", "/v1/fleet/ingest", Some(&bearer(&tok)), line())
                .await?
                .0,
            401,
            "mcp audience"
        );
        Ok(())
    }

    /// A token id longer than a member name: `403`.
    #[tokio::test]
    async fn failure_a_token_id_too_long_is_403() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = member(&"a".repeat(MAX_ID_LEN + 1));
        assert_eq!(
            call(&st, "POST", "/v1/fleet/ingest", Some(&bearer(&tok)), line())
                .await?
                .0,
            403,
            "65 characters"
        );
        Ok(())
    }

    /// A body past the limit: `413`, and nothing counted.
    #[tokio::test]
    async fn failure_an_oversized_body_is_413() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let body = vec![b'x'; MAX_INGEST_BYTES + 1];
        let (status, _) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            body,
        )
        .await?;
        assert_eq!(status, 413, "past MAX_INGEST_BYTES");
        Ok(())
    }

    /// Past the rate limit: `503`, before the credential is looked at.
    #[tokio::test]
    async fn failure_past_the_rate_limit_is_503() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 1)?;
        let auth = bearer(&member("edge-a"));
        call(&st, "POST", "/v1/fleet/ingest", Some(&auth), line()).await?;
        let (status, _) = call(&st, "POST", "/v1/fleet/ingest", None, line()).await?;
        assert_eq!(status, 503, "the second request in the second");
        Ok(())
    }

    /// A body that says when it was first read.
    struct Watched(Arc<std::sync::atomic::AtomicBool>);

    impl http_body::Body for Watched {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(None)
        }
    }

    /// A request to the ingest without a member's token is answered `401`
    /// before a byte of its body is read; so is one with a reader's token.
    #[tokio::test]
    async fn failure_a_request_without_a_members_token_is_401_before_its_body_is_read()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let peer = std::net::SocketAddr::from(([192, 0, 2, 1], 40000));
        let reader = bearer(&token(
            "op",
            crate::auth::SCOPE_FULL,
            3600,
            crate::auth::AUDIENCE_API,
        ));
        for auth in [None, Some(reader.as_str())] {
            let read = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let body = axum::body::Body::new(Watched(Arc::clone(&read)));
            let (status, _) = call_from(&st, peer, "POST", "/v1/fleet/ingest", auth, body).await?;
            assert_eq!(status, 401, "no member's token ({auth:?})");
            assert!(
                !read.load(std::sync::atomic::Ordering::SeqCst),
                "the body was not read ({auth:?})"
            );
        }
        Ok(())
    }

    /// Requests from more networks than the count before login holds do
    /// not lock a member out: the count forgets the network heard from
    /// longest ago.
    #[tokio::test]
    async fn success_a_flood_from_many_networks_does_not_lock_a_member_out() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 100)?;
        for n in 0..=super::super::fleet_gate::MAX_TRACKED {
            let network = u16::try_from(n)?;
            let peer = std::net::SocketAddr::from(([0x2001, 0xdb8, 0, network, 0, 0, 0, 1], 40000));
            let (status, _) = call_from(
                &st,
                peer,
                "POST",
                "/v1/fleet/ingest",
                None,
                axum::body::Body::empty(),
            )
            .await?;
            assert_eq!(status, 401, "flood request {n} ends at the token");
        }
        assert_eq!(
            st.gate.networks(),
            super::super::fleet_gate::MAX_TRACKED,
            "the count holds at most its bound"
        );
        let from = std::net::SocketAddr::from(([198, 51, 100, 7], 40000));
        let (status, body) = call_from(
            &st,
            from,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            axum::body::Body::from(line()),
        )
        .await?;
        assert_eq!(status, 200, "a member from a new network is taken: {body}");
        Ok(())
    }

    /// One token is counted as one, from however many addresses.
    #[tokio::test]
    async fn failure_one_token_past_the_rate_from_two_addresses_is_503() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 1)?;
        let auth = bearer(&member("edge-a"));
        let mut statuses = Vec::new();
        for last in [1, 2] {
            let peer = std::net::SocketAddr::from(([192, 0, 2, last], 40000));
            let body = axum::body::Body::from(line());
            statuses.push(
                call_from(&st, peer, "POST", "/v1/fleet/ingest", Some(&auth), body)
                    .await?
                    .0,
            );
        }
        assert_eq!(
            statuses,
            [200, 503],
            "the second request of the token in the second is over the rate"
        );
        Ok(())
    }

    /// Past the requests in flight: `503` with `Retry-After`, before the
    /// token is looked at.
    #[tokio::test]
    async fn failure_past_the_requests_in_flight_is_503() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let permits = st.gate.in_flight();
        let held =
            permits.try_acquire_many(u32::try_from(super::super::fleet_gate::MAX_IN_FLIGHT)?)?;
        let (status, body) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            line(),
        )
        .await?;
        assert_eq!(status, 503, "every permit is held: {body}");
        assert!(body.contains("try again"), "the answer says why: {body}");
        drop(held);
        let (status, body) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            line(),
        )
        .await?;
        assert_eq!(status, 200, "with the permits back: {body}");
        Ok(())
    }

    /// A member past its budget is answered `503` before its body is read.
    #[tokio::test]
    async fn failure_a_member_past_its_budget_is_503_before_its_body_is_read()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let now = std::time::Instant::now();
        let window = super::super::fleet_gate::MEMBER_WINDOW.as_secs();
        let spent = super::super::fleet_gate::MEMBER_RECORDS_PER_SEC * window;
        st.gate
            .budgets
            .lock()
            .spend("edge-a", 1, spent, now)
            .map_err(|secs| format!("the first batch is taken, not {secs}"))?;
        let read = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (status, body) = call_from(
            &st,
            std::net::SocketAddr::from(([127, 0, 0, 1], 40000)),
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            axum::body::Body::new(Watched(Arc::clone(&read))),
        )
        .await?;
        assert_eq!(status, 503, "edge-a spent its records: {body}");
        assert!(body.contains("send again"), "the answer says when: {body}");
        assert!(
            !read.load(std::sync::atomic::Ordering::SeqCst),
            "the body was not read"
        );
        let (status, body) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-b"))),
            line(),
        )
        .await?;
        assert_eq!(status, 200, "edge-b has its own budget: {body}");
        Ok(())
    }

    /// An inventory or a call past its size refuses the batch, naming the
    /// field and the line.
    #[test]
    fn failure_an_inventory_or_a_call_past_its_size_is_refused() {
        let big = "x".repeat(MAX_INVENTORY_BYTES);
        let body = record(serde_json::json!({"inventory": {"node_name": big}}));
        assert!(
            parse_batch(body.as_bytes())
                .is_err_and(|e| e.starts_with("line 1: inventory is") && e.contains("at most")),
            "an inventory past {MAX_INVENTORY_BYTES} bytes"
        );
        let body = call_with(|c| {
            c.insert(
                "call".into(),
                serde_json::json!({"note": "x".repeat(MAX_CALL_BYTES)}),
            );
        });
        assert!(
            parse_batch(body.as_bytes()).is_err_and(|e| e.starts_with("line 1: call is")),
            "a call past {MAX_CALL_BYTES} bytes"
        );
    }

    /// An ingest from a client whose verified certificate names `dns`.
    async fn ingest_with_cert(
        st: &CenterState,
        dns: Option<&str>,
        auth: &str,
    ) -> Result<(u16, String), TestError> {
        call_with_cert(st, dns, ("POST", "/v1/fleet/ingest"), auth, line()).await
    }

    /// `body` to the route of `at`, a method and a path, by `auth` over a connection whose
    /// certificate names `dns`, or that holds none.
    pub(super) async fn call_with_cert(
        st: &CenterState,
        dns: Option<&str>,
        at: (&str, &str),
        auth: &str,
        body: Vec<u8>,
    ) -> Result<(u16, String), TestError> {
        let mut req = axum::http::Request::builder()
            .method(at.0)
            .uri(at.1)
            .header("authorization", auth)
            .body(axum::body::Body::from(body))?;
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))));
        if let Some(dns) = dns {
            req.extensions_mut()
                .insert(crate::tls_listener::ClientIdentity {
                    subject: format!("CN={dns}"),
                    dns_names: vec![dns.to_string()],
                    uris: Vec::new(),
                });
        }
        let resp = router(st.clone()).oneshot(req).await?;
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await?;
        Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// With `--tls-bind-token-to-cert`, a member reports only with the
    /// certificate that names its token's id.
    #[tokio::test]
    async fn failure_a_token_on_another_members_certificate_is_403() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut st = state(dir.path(), 0)?;
        st.gate = Arc::new(crate::app::fleet_gate::Gate::new(
            Arc::clone(&st.verifier),
            0,
            Some(crate::config::CertBinding::SanDns),
        ));
        let auth = bearer(&member("edge-a"));
        let (status, body) = ingest_with_cert(&st, Some("edge-b"), &auth).await?;
        assert_eq!(status, 403, "edge-b's certificate with edge-a's token");
        assert!(body.contains("edge-a"), "the answer names the token's id");
        let (status, _) = ingest_with_cert(&st, None, &auth).await?;
        assert_eq!(status, 403, "no certificate");
        let (status, _) = ingest_with_cert(&st, Some("edge-a"), &auth).await?;
        assert_eq!(status, 200, "edge-a's own certificate");
        Ok(())
    }

    /// A `fleet-admin` token is refused by a center that binds no token to
    /// a certificate, and `admin` does not reach what it reaches.
    #[tokio::test]
    async fn failure_a_fleet_admin_token_without_binding_is_403() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = token(
            "op",
            crate::auth::SCOPE_FLEET_ADMIN,
            3600,
            crate::auth::AUDIENCE_FLEET,
        );
        let (status, body) = call(
            &st,
            "GET",
            "/v1/fleet/members",
            Some(&bearer(&tok)),
            Vec::new(),
        )
        .await?;
        assert_eq!(status, 403, "fleet-admin needs the binding: {body}");
        assert!(
            body.contains("--tls-bind-token-to-cert"),
            "the answer names the setting: {body}"
        );
        Ok(())
    }

    /// The center takes its own audience and, for this release, an `api`
    /// token; it refuses an MCP token and an instance's REST API refuses
    /// the center's.
    #[tokio::test]
    async fn success_the_center_takes_fleet_and_for_now_api_tokens() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        for (audience, want) in [
            (crate::auth::AUDIENCE_FLEET, 200),
            (crate::auth::AUDIENCE_API, 200),
            (crate::auth::AUDIENCE_MCP, 401),
        ] {
            let tok = token("edge-a", crate::auth::SCOPE_FLEET_REPORT, 3600, audience);
            let (status, body) =
                call(&st, "POST", "/v1/fleet/ingest", Some(&bearer(&tok)), line()).await?;
            assert_eq!(status, want, "audience {audience}: {body}");
        }
        Ok(())
    }

    /// The ingest takes `POST` only.
    #[tokio::test]
    async fn failure_get_on_the_ingest_is_405() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let (status, _) = call(
            &st,
            "GET",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            Vec::new(),
        )
        .await?;
        assert_eq!(status, 405, "GET");
        Ok(())
    }

    /// A store that cannot be written: `503`, and the heartbeat is not
    /// counted, so the member sends it again.
    #[tokio::test]
    async fn failure_an_unwritable_store_is_503_and_counts_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        std::fs::remove_file(dir.path().join("center.store"))?;
        std::fs::create_dir(dir.path().join("center.store"))?;
        let (status, _) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            line(),
        )
        .await?;
        assert_eq!(status, 503, "the append failed");
        assert!(
            st.center.lock().registry.records().is_empty(),
            "nothing counted"
        );
        Ok(())
    }

    /// A store path that is a directory is refused.
    #[test]
    fn failure_a_store_that_is_a_directory_is_refused() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        assert!(
            Store::open(dir.path(), test_keys(1)).is_err(),
            "a directory"
        );
        Ok(())
    }

    /// A route the center does not serve: `404`.
    #[tokio::test]
    async fn failure_an_unknown_route_is_404() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = token(
            "op",
            crate::auth::SCOPE_FULL,
            3600,
            crate::auth::AUDIENCE_API,
        );
        let (status, _) = call(&st, "GET", "/v1/dialogs", Some(&bearer(&tok)), Vec::new()).await?;
        assert_eq!(status, 404, "the center serves no dialogs");
        Ok(())
    }

    // ── EDGE ────────────────────────────────────────────────────────────

    /// Zero members: an empty list.
    #[tokio::test]
    async fn edge_zero_members_is_an_empty_list() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = token(
            "r",
            crate::auth::SCOPE_INVENTORY,
            3600,
            crate::auth::AUDIENCE_API,
        );
        let (_, body) = call(
            &st,
            "GET",
            "/v1/fleet/members",
            Some(&bearer(&tok)),
            Vec::new(),
        )
        .await?;
        let v: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(v["members"], serde_json::json!([]), "{v}");
        Ok(())
    }

    /// A member clock that was far ahead does not hold a new stream back:
    /// its records are new whatever they say of their send time (OPS-02).
    #[test]
    fn success_a_new_stream_behind_a_clock_far_ahead_is_new() -> Result<(), TestError> {
        let at = Cursor {
            stream: "s-1".into(),
            seq: 1,
            sent_at: t("2030-01-01T00:00:00Z")?,
        };
        assert!(
            admits(Some(&at), &hb("s-2", 1, "2026-11-07T12:00:00Z")?),
            "success a new stream sent before the newest send time is new"
        );
        Ok(())
    }

    /// A new stream sent at exactly the newest send time is new: a heartbeat
    /// sent by hand beside a running member is not a duplicate.
    #[test]
    fn edge_a_new_stream_at_the_same_instant_is_new() -> Result<(), TestError> {
        let at = Cursor {
            stream: "s-1".into(),
            seq: 1,
            sent_at: t("2026-11-07T12:00:00Z")?,
        };
        assert!(
            admits(Some(&at), &hb("s-2", 1, "2026-11-07T12:00:00Z")?),
            "edge a tie of send times is no duplicate"
        );
        Ok(())
    }

    /// The largest interval and count do not overflow the silence check.
    #[test]
    fn edge_the_silence_check_does_not_overflow() -> Result<(), TestError> {
        let last = t("2026-11-07T12:00:00Z")?;
        assert!(
            !is_silent(t("2026-11-08T12:00:00Z")?, last, u64::MAX, u32::MAX),
            "saturates rather than wraps"
        );
        Ok(())
    }

    /// Retention on an empty registry removes nothing.
    #[test]
    fn edge_retention_on_no_members_removes_nothing() -> Result<(), TestError> {
        let mut reg = Registry::default();
        assert!(
            reg.expire(t("2026-11-07T12:00:00Z")?, chrono::Duration::hours(1))
                .is_empty(),
            "none"
        );
        Ok(())
    }

    /// A member id of exactly 64 characters reports.
    #[tokio::test]
    async fn edge_a_64_character_member_reports() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = member(&"m".repeat(MAX_ID_LEN));
        assert_eq!(
            call(&st, "POST", "/v1/fleet/ingest", Some(&bearer(&tok)), line())
                .await?
                .0,
            200,
            "64"
        );
        Ok(())
    }

    /// Unicode in an inventory reaches the members answer unchanged.
    #[test]
    fn edge_unicode_in_the_inventory_is_kept() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let mut h = hb("s", 1, "2026-11-07T12:00:00Z")?;
        h.inventory = serde_json::json!({"node_name": "edge-zürich-東京"});
        let p = reg.plan("a", "192.0.2.1", t("2026-11-07T12:00:00Z")?, &[h]);
        reg.commit(p);
        let v = reg.report(t("2026-11-07T12:00:01Z")?, 3, 72);
        assert_eq!(
            v["members"][0]["self_reported"]["inventory"]["node_name"], "edge-zürich-東京",
            "{v}"
        );
        Ok(())
    }

    /// A record repeated inside one batch is counted once.
    #[test]
    fn edge_a_record_repeated_in_one_batch_counts_once() -> Result<(), TestError> {
        let reg = Registry::default();
        let h = hb("s", 1, "2026-11-07T12:00:00Z")?;
        let p = reg.plan(
            "a",
            "192.0.2.1",
            t("2026-11-07T12:00:00Z")?,
            &[h.clone(), h],
        );
        assert_eq!((p.accepted, p.duplicate), (1, 1), "{p:?}");
        Ok(())
    }

    /// The largest position is accepted, and nothing in that stream follows.
    #[test]
    fn edge_the_largest_position_ends_the_stream() -> Result<(), TestError> {
        let at = Cursor {
            stream: "s".into(),
            seq: u64::MAX,
            sent_at: t("2026-11-07T12:00:00Z")?,
        };
        assert!(
            !admits(Some(&at), &hb("s", u64::MAX, "2026-11-07T12:01:00Z")?),
            "no seq past MAX"
        );
        Ok(())
    }

    /// An empty store file opens with no members.
    #[test]
    fn edge_an_empty_store_opens_empty() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("s");
        Store::open(&path, test_keys(1))?;
        assert!(Store::open(&path, test_keys(1))?.1.is_empty(), "no records");
        Ok(())
    }

    /// Blank lines between the records of a store written in clear are
    /// passed over when it is imported.
    #[test]
    fn edge_blank_lines_in_the_store_are_passed_over() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("s");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let reg = Registry::default();
        let p = reg.plan(
            "a",
            "192.0.2.1",
            t("2026-11-07T12:00:00Z")?,
            &[hb("s", 1, "2026-11-07T12:00:00Z")?],
        );
        store.append(p.record.as_ref().ok_or("r")?)?;
        let text = format!(
            "{}\n",
            serde_json::to_string(p.record.as_ref().ok_or("r")?)?
        );
        std::fs::write(&path, format!("\n{text}\n\n{text}"))?;
        assert_eq!(
            Store::open(&path, test_keys(1))?.1.len(),
            2,
            "two records, blank lines skipped"
        );
        Ok(())
    }

    /// Rewriting an empty registry leaves a sealed store with no records.
    #[test]
    fn edge_compacting_no_members_leaves_an_empty_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("s");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        store.compact(&Registry::default())?;
        drop(store);
        assert_eq!(
            std::fs::read(&path)?.len(),
            crate::app::fleet_seal::HEADER_BYTES + 4 + 1 + 8 + 16,
            "a header and the end of an empty base"
        );
        assert!(Store::open(&path, test_keys(1))?.1.is_empty(), "no records");
        Ok(())
    }

    /// A receive time after `now` (the clock stepped back) reports zero
    /// seconds, never a negative age.
    #[test]
    fn edge_a_receive_time_in_the_future_reports_zero_seconds() -> Result<(), TestError> {
        let mut reg = Registry::default();
        let p = reg.plan(
            "a",
            "192.0.2.1",
            t("2026-11-07T12:10:00Z")?,
            &[hb("s", 1, "2026-11-07T12:10:00Z")?],
        );
        reg.commit(p);
        let v = reg.report(t("2026-11-07T12:00:00Z")?, 3, 72);
        assert_eq!(v["members"][0]["seconds_since_heartbeat"], 0, "{v}");
        Ok(())
    }

    /// Plain HTTP on a routable IPv6 address is refused.
    #[test]
    fn edge_plain_http_on_routable_ipv6_is_refused() -> Result<(), TestError> {
        assert!(
            plain_http_refusal("[2001:db8::1]:8444".parse()?, false).is_some(),
            "routable IPv6"
        );
        Ok(())
    }

    /// An IPv4-mapped IPv6 peer is reported as its IPv4 address.
    #[tokio::test]
    async fn edge_an_ipv4_mapped_peer_is_reported_as_ipv4() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let mut req = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/fleet/ingest")
            .header("authorization", bearer(&member("edge-a")))
            .body(axum::body::Body::from(line()))?;
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "[::ffff:192.0.2.7]:40000".parse::<std::net::SocketAddr>()?,
        ));
        router(st.clone()).oneshot(req).await?;
        assert_eq!(
            st.center.lock().registry.records()[0].peer,
            "192.0.2.7",
            "canonical"
        );
        Ok(())
    }

    /// A call line as a member writes it, for the call `call_id`.
    pub(super) fn call_line(
        stream: &str,
        seq: u64,
        sent_at: &str,
        call_id: &str,
    ) -> Result<String, TestError> {
        Ok(crate::app::fleet_calls::call_line(
            stream,
            seq,
            t(sent_at)?,
            "failed",
            &serde_json::json!({"call_id": call_id, "from": "sip:+12025550101@example.com"}),
            None,
        ))
    }

    /// A call record with `change` applied to the JSON a member writes.
    fn call_with(change: impl Fn(&mut serde_json::Map<String, serde_json::Value>)) -> String {
        let line = call_line("s-1", 1, "2026-11-07T12:00:00Z", "a@example.com").unwrap_or_default();
        let mut v: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
        if let Some(o) = v.as_object_mut() {
            change(o);
        }
        v.to_string()
    }

    /// Why the center refuses `body`.
    fn refusal(body: &str) -> String {
        parse_batch(body.as_bytes()).err().unwrap_or_default()
    }

    #[test]
    fn success_a_call_line_is_what_the_center_reads() -> Result<(), TestError> {
        let line = call_line("s-1", 7, "2026-11-07T12:00:00.5Z", "a@example.com")?;
        let got = parse_batch(line.as_bytes())?;
        let want = CallRecord {
            stream: "s-1".to_string(),
            seq: 7,
            sent_at: t("2026-11-07T12:00:00.5Z")?,
            selected_by: "failed".to_string(),
            call: serde_json::json!({"call_id": "a@example.com", "from": "sip:+12025550101@example.com"}),
            keys: None,
        };
        assert_eq!(
            got,
            vec![Record::Call(Box::new(want))],
            "success a call line is what the center reads"
        );
        Ok(())
    }

    #[test]
    fn success_a_body_of_heartbeats_and_calls_keeps_their_order() -> Result<(), TestError> {
        let body = format!(
            "{}\n{}{}\n",
            record(serde_json::json!({"seq": 1})),
            call_line("s-1", 2, "2026-11-07T12:00:01Z", "a@example.com")?,
            record(serde_json::json!({"seq": 3})),
        );
        let got = parse_batch(body.as_bytes())?;
        let kinds: Vec<bool> = got.iter().map(|r| r.call().is_some()).collect();
        assert_eq!(
            kinds,
            vec![false, true, false],
            "success a body of heartbeats and calls keeps their order"
        );
        assert_eq!(
            got[1].call().map(|c| c.seq),
            Some(2),
            "success a body of heartbeats and calls keeps their order"
        );
        assert_eq!(
            got[2].heartbeat().map(|h| h.seq),
            Some(3),
            "success a body of heartbeats and calls keeps their order"
        );
        Ok(())
    }

    #[test]
    fn success_a_call_line_with_keys_reads_back_with_them() -> Result<(), TestError> {
        let mut keys = crate::app::fleet_correlate::CallKeys::bare(t("2026-11-07T12:00:00Z")?);
        keys.session_ids = vec!["ab30317f1a784dc48ff824d0d3715d86".to_string()];
        let line = crate::app::fleet_calls::call_line(
            "s-1",
            1,
            t("2026-11-07T12:00:01Z")?,
            "failed",
            &serde_json::json!({"call_id": "a@example.com"}),
            Some(&keys),
        );
        let got = parse_batch(line.as_bytes())?;
        assert_eq!(
            got.first()
                .and_then(Record::call)
                .and_then(|c| c.keys.clone()),
            Some(keys),
            "the center keeps the keys the member sent"
        );
        Ok(())
    }

    #[test]
    fn failure_a_call_whose_keys_break_a_bound_is_refused_naming_the_list() {
        let icids: Vec<String> = (0..17).map(|i| format!("icid-{i}")).collect();
        let body = call_with(|o| {
            o.insert(
                "keys".to_string(),
                serde_json::json!({
                    "first_at": "2026-11-07T12:00:00Z",
                    "last_at": "2026-11-07T12:00:01Z",
                    "hop": {"src": "192.0.2.10", "dst": "192.0.2.20", "dst_port": 5060},
                    "icids": icids,
                }),
            );
        });
        assert_eq!(
            refusal(&body),
            "line 1: keys: icids holds 17 values; at most 16",
            "a call over a key bound is refused, and the list named"
        );
    }

    #[test]
    fn failure_keys_that_are_not_keys_refuse_the_record() {
        let body = call_with(|o| {
            o.insert(
                "keys".to_string(),
                serde_json::json!({"session_ids": ["x"]}),
            );
        });
        assert!(
            refusal(&body).starts_with("line 1: not a record"),
            "keys without their times are not keys: {}",
            refusal(&body)
        );
    }

    #[test]
    fn failure_a_call_record_without_its_call_is_refused() {
        let body = call_with(|o| {
            o.remove("call");
        });
        assert_eq!(
            refusal(&body),
            "line 1: call must be a JSON object",
            "failure a call record without its call is refused"
        );
    }

    #[test]
    fn failure_a_call_that_is_not_an_object_is_refused() {
        for value in [
            serde_json::json!("text"),
            serde_json::json!(null),
            serde_json::json!([1]),
        ] {
            let body = call_with(|o| {
                o.insert("call".to_string(), value.clone());
            });
            assert_eq!(
                refusal(&body),
                "line 1: call must be a JSON object",
                "{value}"
            );
        }
    }

    #[test]
    fn failure_a_call_record_must_say_what_selected_it() {
        let long = "x".repeat(65);
        // A C0 or C1 escape a member writes never reaches a reader's
        // terminal: the strict id refuses it.
        for value in [
            None,
            Some(""),
            Some("has space"),
            Some(long.as_str()),
            Some("failed\u{1b}[2J"),
            Some("failed\u{9b}"),
        ] {
            let body = call_with(|o| {
                o.remove("selected_by");
                if let Some(v) = value {
                    o.insert("selected_by".to_string(), serde_json::json!(v));
                }
            });
            assert_eq!(
                refusal(&body),
                "line 1: selected_by must be 1 to 64 letters, digits, '.', '_' or '-'",
                "{value:?}"
            );
        }
    }

    #[test]
    fn failure_a_record_of_an_unknown_kind_names_the_kinds_the_center_reads() {
        let body = record(serde_json::json!({"kind": "summary"}));
        assert_eq!(
            refusal(&body),
            "line 1: kind \"summary\"; this center accepts \"heartbeat\", \"call\" and \"rollup\"",
            "failure a record of an unknown kind names the kinds the center reads"
        );
    }

    #[test]
    fn failure_a_call_record_keeps_the_rules_of_its_position() {
        let no_seq = call_with(|o| {
            o.insert("seq".to_string(), serde_json::json!(0));
        });
        assert_eq!(
            refusal(&no_seq),
            "line 1: seq must be 1 or more",
            "failure a call record keeps the rules of its position"
        );
        let bad_time = call_with(|o| {
            o.insert("sent_at".to_string(), serde_json::json!("yesterday"));
        });
        assert!(
            refusal(&bad_time).contains("is not an RFC 3339 time"),
            "{}",
            refusal(&bad_time)
        );
        let version = call_with(|o| {
            o.insert("schema_version".to_string(), serde_json::json!(2));
        });
        assert!(
            refusal(&version).starts_with("line 1: schema_version 2;"),
            "{}",
            refusal(&version)
        );
    }

    #[test]
    fn edge_a_heartbeat_may_carry_the_members_call_counts() -> Result<(), TestError> {
        let counts = crate::app::fleet_calls::CallCounts {
            selected: 9,
            dropped_by_cap: 3,
            left_out: 1,
            spooled: 8,
        };
        let with = record(serde_json::json!({"calls": counts}));
        let got = parse_heartbeats(with.as_bytes())?;
        assert_eq!(
            got[0].calls,
            Some(counts),
            "edge a heartbeat may carry the members call counts"
        );
        let without = record(serde_json::json!({}));
        assert_eq!(
            parse_heartbeats(without.as_bytes())?[0].calls,
            None,
            "edge a heartbeat may carry the members call counts"
        );
        Ok(())
    }

    #[test]
    fn failure_call_counts_that_are_not_counts_refuse_the_heartbeat() {
        let body = record(serde_json::json!({"calls": {"selected": "many"}}));
        assert!(
            refusal(&body).starts_with("line 1: not a record"),
            "{}",
            refusal(&body)
        );
    }

    /// The call record at `seq` of stream `s`, sent at `sent_at`.
    fn call_at(seq: u64, sent_at: &str) -> Result<Record, TestError> {
        let line = call_line("s", seq, sent_at, &format!("call-{seq}@example.com"))?;
        Ok(parse_batch(line.as_bytes())?.remove(0))
    }

    /// A registry that took one heartbeat of stream `s` at position 1 from
    /// `edge-a`.
    fn registry_with_a_heartbeat() -> Result<Registry, TestError> {
        let mut reg = Registry::default();
        let first = [Record::Heartbeat(hb("s", 1, "2026-11-07T12:00:00Z")?)];
        let plan = reg.plan_records("edge-a", "192.0.2.7", t("2026-11-07T12:00:00Z")?, &first);
        reg.commit(plan);
        Ok(reg)
    }

    #[test]
    fn success_a_new_call_record_moves_the_position_and_goes_to_the_intake() -> Result<(), TestError>
    {
        let reg = registry_with_a_heartbeat()?;
        let batch = [
            call_at(2, "2026-11-07T12:00:05Z")?,
            call_at(3, "2026-11-07T12:00:06Z")?,
        ];
        let plan = reg.plan_records("edge-a", "192.0.2.7", t("2026-11-07T12:00:07Z")?, &batch);
        assert_eq!(
            (plan.accepted, plan.duplicate),
            (2, 0),
            "success a new call record moves the position and goes to the intake"
        );
        let seqs: Vec<u64> = plan.calls.iter().map(|c| c.seq).collect();
        assert_eq!(seqs, vec![2, 3], "both go to the intake, in order");
        let record = plan.record.ok_or("the member's record")?;
        assert_eq!(
            record.cursor.seq, 3,
            "success a new call record moves the position and goes to the intake"
        );
        assert_eq!(
            record.cursor.sent_at,
            t("2026-11-07T12:00:06Z")?,
            "success a new call record moves the position and goes to the intake"
        );
        assert_eq!(
            record.call_records, 2,
            "success a new call record moves the position and goes to the intake"
        );
        Ok(())
    }

    #[test]
    fn failure_a_replayed_call_record_is_a_duplicate_and_not_for_the_intake()
    -> Result<(), TestError> {
        let mut reg = registry_with_a_heartbeat()?;
        let batch = [call_at(2, "2026-11-07T12:00:05Z")?];
        let now = t("2026-11-07T12:00:07Z")?;
        let first = reg.plan_records("edge-a", "192.0.2.7", now, &batch);
        reg.commit(first);
        let again = reg.plan_records("edge-a", "192.0.2.7", now, &batch);
        assert_eq!(
            (again.accepted, again.duplicate),
            (0, 1),
            "failure a replayed call record is a duplicate and not for the intake"
        );
        assert!(
            again.calls.is_empty() && again.record.is_none(),
            "{again:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_a_batch_that_repeats_a_call_record_stores_it_once() -> Result<(), TestError> {
        let reg = registry_with_a_heartbeat()?;
        let batch = [
            call_at(2, "2026-11-07T12:00:05Z")?,
            call_at(2, "2026-11-07T12:00:05Z")?,
        ];
        let plan = reg.plan_records("edge-a", "192.0.2.7", t("2026-11-07T12:00:07Z")?, &batch);
        assert_eq!(
            (plan.accepted, plan.duplicate, plan.calls.len()),
            (1, 1, 1),
            "edge a batch that repeats a call record stores it once"
        );
        Ok(())
    }

    #[test]
    fn edge_a_call_record_does_not_count_as_a_heartbeat() -> Result<(), TestError> {
        let reg = registry_with_a_heartbeat()?;
        let batch = [call_at(2, "2026-11-07T12:00:05Z")?];
        let plan = reg.plan_records("edge-a", "198.51.100.9", t("2026-11-07T13:00:00Z")?, &batch);
        let record = plan.record.ok_or("the member's record")?;
        assert_eq!(
            record.heartbeats, 1,
            "edge a call record does not count as a heartbeat"
        );
        assert_eq!(
            record.received_at,
            t("2026-11-07T12:00:00Z")?,
            "silence is counted from heartbeats"
        );
        assert_eq!(record.peer, "192.0.2.7", "and so is the address");
        assert_eq!(
            record.inventory,
            serde_json::json!({"node_name": "edge-a"}),
            "edge a call record does not count as a heartbeat"
        );
        Ok(())
    }

    #[test]
    fn edge_a_call_record_before_any_heartbeat_makes_a_member_with_no_inventory()
    -> Result<(), TestError> {
        let reg = Registry::default();
        let now = t("2026-11-07T12:00:07Z")?;
        let plan = reg.plan_records(
            "edge-new",
            "192.0.2.7",
            now,
            &[call_at(5, "2026-11-07T12:00:05Z")?],
        );
        assert_eq!(
            plan.calls.len(),
            1,
            "edge a call record before any heartbeat makes a member with no inventory"
        );
        let record = plan.record.ok_or("the member's record")?;
        assert_eq!(
            (record.heartbeats, record.call_records),
            (0, 1),
            "edge a call record before any heartbeat makes a member with no inventory"
        );
        assert_eq!(
            record.inventory,
            serde_json::json!({}),
            "edge a call record before any heartbeat makes a member with no inventory"
        );
        assert_eq!(
            record.heartbeat_secs,
            crate::app::fleet_member::DEFAULT_HEARTBEAT_SECS,
            "edge a call record before any heartbeat makes a member with no inventory"
        );
        assert_eq!(
            record.received_at, now,
            "edge a call record before any heartbeat makes a member with no inventory"
        );
        Ok(())
    }

    #[test]
    fn success_a_heartbeat_after_calls_keeps_their_count_and_brings_the_members_own()
    -> Result<(), TestError> {
        let mut reg = registry_with_a_heartbeat()?;
        let now = t("2026-11-07T12:00:40Z")?;
        let calls = reg.plan_records(
            "edge-a",
            "192.0.2.7",
            now,
            &[call_at(2, "2026-11-07T12:00:05Z")?],
        );
        reg.commit(calls);
        let counts = crate::app::fleet_calls::CallCounts {
            selected: 4,
            spooled: 4,
            ..Default::default()
        };
        let mut beat = hb("s", 3, "2026-11-07T12:00:30Z")?;
        beat.calls = Some(counts);
        let plan = reg.plan_records("edge-a", "192.0.2.7", now, &[Record::Heartbeat(beat)]);
        let record = plan.record.clone().ok_or("the member's record")?;
        assert_eq!(
            (record.heartbeats, record.call_records),
            (2, 1),
            "success a heartbeat after calls keeps their count and brings the members own"
        );
        assert_eq!(
            record.calls,
            Some(counts),
            "success a heartbeat after calls keeps their count and brings the members own"
        );
        reg.commit(plan);
        let report = reg.report(now, 3, 72);
        let row = &report["members"][0];
        assert_eq!(row["verified"]["call_records"], 1, "{row}");
        assert_eq!(row["self_reported"]["calls"]["selected"], 4, "{row}");
        Ok(())
    }

    #[test]
    fn edge_a_store_record_written_before_call_records_reads_with_none() -> Result<(), TestError> {
        let old = serde_json::json!({
            "member": "edge-a", "received_at": "2026-11-07T12:00:00Z", "peer": "192.0.2.7",
            "heartbeats": 3, "heartbeat_secs": 30, "inventory": {},
            "cursor": {"stream": "s", "seq": 3, "sent_at": "2026-11-07T12:00:00Z"},
        });
        let record: MemberRecord = serde_json::from_value(old)?;
        assert_eq!(
            (record.call_records, record.calls),
            (0, None),
            "edge a store record written before call records reads with none"
        );
        Ok(())
    }

    /// The center in `dir` under key 1 as it stands at `now`.
    fn center_at(dir: &Path, now: &str) -> Result<Center, TestError> {
        let keep = chrono::Duration::hours(72);
        Ok(Center::open(
            &dir.join("center.store"),
            test_keys(1),
            t(now)?,
            (keep, keep),
            crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
            &|| false,
        )?
        .ok_or("a center")?
        .0)
    }

    /// The Call-IDs in the intake of the center in `dir`.
    pub(super) fn intake_ids(dir: &Path) -> Result<Vec<String>, TestError> {
        let path = crate::app::fleet_intake::path_for(&dir.join("center.store"));
        let bytes = std::fs::read(path)?;
        let log = crate::app::fleet_seal::open_log(
            &bytes,
            &test_keys(1),
            crate::app::fleet_seal::Kind::Intake,
        )
        .map_err(|e| e.to_string())?;
        let mut ids = Vec::new();
        for line in &log.records {
            let v: serde_json::Value = serde_json::from_slice(line)?;
            ids.push(
                v["call"]["call_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            );
        }
        Ok(ids)
    }

    #[test]
    fn success_taken_call_records_are_in_the_intake_before_the_answer() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        let batch = [
            Record::Heartbeat(hb("s", 1, "2026-11-07T12:00:00Z")?),
            call_at(2, "2026-11-07T12:00:05Z")?,
            call_at(3, "2026-11-07T12:00:06Z")?,
        ];
        let got = center.take("edge-a", "192.0.2.7", t("2026-11-07T12:00:07Z")?, &batch)?;
        assert_eq!(
            got,
            (3, 0, 2, 0),
            "success taken call records are in the intake before the answer"
        );
        assert_eq!(
            intake_ids(dir.path())?,
            vec!["call-2@example.com", "call-3@example.com"],
            "success taken call records are in the intake before the answer"
        );
        Ok(())
    }

    #[test]
    fn failure_a_replayed_batch_of_call_records_is_not_stored_twice() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        let batch = [
            call_at(1, "2026-11-07T12:00:05Z")?,
            call_at(2, "2026-11-07T12:00:06Z")?,
        ];
        let now = t("2026-11-07T12:00:07Z")?;
        assert_eq!(
            center.take("edge-a", "192.0.2.7", now, &batch)?,
            (2, 0, 2, 0),
            "failure a replayed batch of call records is not stored twice"
        );
        assert_eq!(
            center.take("edge-a", "192.0.2.7", now, &batch)?,
            (0, 2, 0, 0),
            "failure a replayed batch of call records is not stored twice"
        );
        assert_eq!(
            intake_ids(dir.path())?.len(),
            2,
            "failure a replayed batch of call records is not stored twice"
        );
        Ok(())
    }

    #[test]
    fn failure_a_replay_after_a_restart_is_not_stored_twice() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let batch = [call_at(1, "2026-11-07T12:00:05Z")?];
        let now = t("2026-11-07T12:00:07Z")?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        center.take("edge-a", "192.0.2.7", now, &batch)?;
        drop(center);
        let mut again = center_at(dir.path(), "2026-11-07T12:01:00Z")?;
        assert_eq!(
            again.take("edge-a", "192.0.2.7", now, &batch)?,
            (0, 1, 0, 0),
            "failure a replay after a restart is not stored twice"
        );
        assert_eq!(
            intake_ids(dir.path())?,
            vec!["call-1@example.com"],
            "failure a replay after a restart is not stored twice"
        );
        Ok(())
    }

    #[test]
    fn edge_a_record_stored_before_a_crash_noted_its_position_is_still_a_duplicate()
    -> Result<(), TestError> {
        // The center stopped after the intake held the record and before the
        // store held the member's new position.
        let dir = tempfile::tempdir()?;
        let batch = [call_at(1, "2026-11-07T12:00:05Z")?];
        let now = t("2026-11-07T12:00:07Z")?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        let call = batch[0].call().cloned().ok_or("a call")?;
        center
            .intake
            .append(&[crate::app::fleet_intake::IntakeRecord::new(
                "edge-a", now, call,
            )])?;
        drop(center);
        let mut again = center_at(dir.path(), "2026-11-07T12:01:00Z")?;
        assert_eq!(
            again.registry.records()[0].call_records,
            1,
            "counted from the intake"
        );
        assert_eq!(
            again.take("edge-a", "192.0.2.7", now, &batch)?,
            (0, 1, 0, 0),
            "edge a record stored before a crash noted its position is still a duplicate"
        );
        assert_eq!(
            intake_ids(dir.path())?.len(),
            1,
            "edge a record stored before a crash noted its position is still a duplicate"
        );
        Ok(())
    }

    #[test]
    fn edge_the_position_from_the_intake_is_in_the_store_after_the_start() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let now = t("2026-11-07T12:00:07Z")?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        let call = call_at(4, "2026-11-07T12:00:05Z")?
            .call()
            .cloned()
            .ok_or("a call")?;
        center
            .intake
            .append(&[crate::app::fleet_intake::IntakeRecord::new(
                "edge-a", now, call,
            )])?;
        drop(center);
        drop(center_at(dir.path(), "2026-11-07T12:01:00Z")?);
        let (_, records) = Store::open(&dir.path().join("center.store"), test_keys(1))?;
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(
            (records[0].cursor.seq, records[0].call_records),
            (4, 1),
            "edge the position from the intake is in the store after the start"
        );
        Ok(())
    }

    #[test]
    fn edge_retention_removes_old_call_records_and_keeps_new_ones() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut center = center_at(dir.path(), "2026-11-01T00:00:00Z")?;
        center.take(
            "edge-a",
            "192.0.2.7",
            t("2026-11-01T00:00:00Z")?,
            &[call_at(1, "2026-11-01T00:00:00Z")?],
        )?;
        center.take(
            "edge-a",
            "192.0.2.7",
            t("2026-11-03T12:00:00Z")?,
            &[call_at(2, "2026-11-03T12:00:00Z")?],
        )?;
        apply_retention(&mut center, t("2026-11-04T00:00:01Z")?, 72);
        assert_eq!(
            center.intake.records(),
            1,
            "edge retention removes old call records and keeps new ones"
        );
        assert_eq!(
            intake_ids(dir.path())?,
            vec!["call-2@example.com"],
            "edge retention removes old call records and keeps new ones"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn success_the_ingest_answers_with_the_call_records_it_stored() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = bearer(&token(
            "edge-a",
            crate::auth::SCOPE_FLEET_REPORT,
            3600,
            crate::auth::AUDIENCE_API,
        ));
        let body = format!(
            "{}{}",
            call_line("s", 1, "2026-11-07T12:00:05Z", "a@example.com")?,
            call_line("s", 2, "2026-11-07T12:00:06Z", "b@example.com")?
        );
        let (status, text) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&tok),
            body.clone().into_bytes(),
        )
        .await?;
        let v: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(
            (status, &v["accepted"], &v["duplicate"], &v["calls"]),
            (
                200,
                &serde_json::json!(2),
                &serde_json::json!(0),
                &serde_json::json!(2)
            ),
            "{text}"
        );
        let (_, text) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&tok),
            body.into_bytes(),
        )
        .await?;
        let v: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(
            (&v["accepted"], &v["duplicate"], &v["calls"]),
            (
                &serde_json::json!(0),
                &serde_json::json!(2),
                &serde_json::json!(0)
            ),
            "{text}"
        );
        assert_eq!(
            intake_ids(dir.path())?,
            vec!["a@example.com", "b@example.com"],
            "success the ingest answers with the call records it stored"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn success_the_members_answer_counts_the_intake() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let tok = bearer(&token(
            "edge-a",
            crate::auth::SCOPE_FLEET_REPORT,
            3600,
            crate::auth::AUDIENCE_API,
        ));
        let body = call_line("s", 1, "2026-11-07T12:00:05Z", "a@example.com")?;
        call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&tok),
            body.into_bytes(),
        )
        .await?;
        let reader = bearer(&token(
            "ops",
            crate::auth::SCOPE_INVENTORY,
            3600,
            crate::auth::AUDIENCE_API,
        ));
        let (status, text) =
            call(&st, "GET", "/v1/fleet/members", Some(&reader), Vec::new()).await?;
        let v: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(status, 200, "{text}");
        assert_eq!(v["intake"]["call_records"], 1, "{text}");
        assert!(
            v["intake"]["bytes"].as_u64().is_some_and(|b| b > 100),
            "{text}"
        );
        assert_eq!(v["intake"]["removed"], 0, "{text}");
        assert_eq!(v["members"][0]["verified"]["call_records"], 1, "{text}");
        Ok(())
    }

    /// When the intake cannot take a record, the member's position does not
    /// move: the record is refused whole, and taken as new when the member
    /// sends it again.
    #[cfg(unix)]
    #[test]
    fn failure_a_record_the_intake_could_not_take_leaves_the_position_where_it_was()
    -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir()?;
        let batch = [call_at(1, "2026-11-07T12:00:05Z")?];
        let now = t("2026-11-07T12:00:07Z")?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        let intake = crate::app::fleet_intake::path_for(&dir.path().join("center.store"));
        std::fs::set_permissions(&intake, std::fs::Permissions::from_mode(0o400))?;
        assert!(
            center.take("edge-a", "192.0.2.7", now, &batch).is_err(),
            "the intake cannot be appended to"
        );
        assert!(
            center.registry.records().is_empty(),
            "no position was noted"
        );
        drop(center);
        std::fs::set_permissions(&intake, std::fs::Permissions::from_mode(0o600))?;
        let mut again = center_at(dir.path(), "2026-11-07T12:01:00Z")?;
        assert_eq!(
            again.take("edge-a", "192.0.2.7", now, &batch)?,
            (1, 0, 1, 0),
            "the same record is new: neither file held it"
        );
        Ok(())
    }

    /// When the intake took a call record and the store then could not
    /// take the member's position, the member sends the record again. It
    /// is in the intake once.
    #[test]
    fn failure_a_record_the_intake_took_before_the_store_failed_is_not_stored_twice()
    -> Result<(), TestError> {
        use crate::app::fleet_log::faults::{real, refuse};
        let dir = tempfile::tempdir()?;
        let batch = [call_at(1, "2026-11-07T12:00:05Z")?];
        let now = t("2026-11-07T12:00:07Z")?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        center.store.log_mut().open_with(refuse(libc::EIO));
        assert!(
            center.take("edge-a", "192.0.2.7", now, &batch).is_err(),
            "the store cannot be appended to"
        );
        center.store.log_mut().open_with(real());
        center.take("edge-a", "192.0.2.7", now, &batch)?;
        assert_eq!(
            intake_ids(dir.path())?.len(),
            1,
            "failure a record the intake took before the store failed is not stored twice"
        );
        Ok(())
    }

    /// A center whose store failed after its intake took `calls` call
    /// records from `edge-a`, with the store's real file back in place.
    fn center_after_a_store_failure(
        dir: &Path,
        calls: u64,
    ) -> Result<(Center, Vec<Record>), TestError> {
        use crate::app::fleet_log::faults::{real, stop_at};
        let batch = (1..=calls)
            .map(|seq| call_at(seq, "2026-11-07T12:00:05Z"))
            .collect::<Result<Vec<_>, _>>()?;
        let mut center = center_at(dir, "2026-11-07T12:00:00Z")?;
        center.store.log_mut().open_with(stop_at(11, libc::ENOSPC));
        if center
            .take("edge-a", "192.0.2.7", t("2026-11-07T12:00:07Z")?, &batch)
            .is_ok()
        {
            return Err("the store did not fail".into());
        }
        center.store.log_mut().open_with(real());
        Ok((center, batch))
    }

    #[test]
    fn success_the_next_try_after_a_store_failure_is_acknowledged_as_duplicates()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut center, batch) = center_after_a_store_failure(dir.path(), 3)?;
        assert_eq!(
            center.take("edge-a", "192.0.2.7", t("2026-11-07T12:00:09Z")?, &batch)?,
            (0, 3, 0, 0),
            "success the next try after a store failure is acknowledged as duplicates"
        );
        assert_eq!(intake_ids(dir.path())?.len(), 3, "each record is held once");
        Ok(())
    }

    #[test]
    fn success_a_record_after_the_ones_the_intake_took_is_new_and_the_store_reopens()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (mut center, mut batch) = center_after_a_store_failure(dir.path(), 2)?;
        batch.push(call_at(3, "2026-11-07T12:00:06Z")?);
        assert_eq!(
            center.take("edge-a", "192.0.2.7", t("2026-11-07T12:00:09Z")?, &batch)?,
            (1, 2, 1, 0),
            "the third record is new"
        );
        drop(center);
        let mut again = center_at(dir.path(), "2026-11-07T12:01:00Z")?;
        assert_eq!(
            again.take("edge-a", "192.0.2.7", t("2026-11-07T12:01:01Z")?, &batch)?,
            (0, 3, 0, 0),
            "success a record after the ones the intake took is new and the store reopens"
        );
        assert_eq!(intake_ids(dir.path())?.len(), 3, "each record is held once");
        Ok(())
    }

    #[test]
    fn edge_a_center_stopped_after_a_store_failure_starts_with_each_record_once()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (center, batch) = center_after_a_store_failure(dir.path(), 2)?;
        drop(center);
        let mut again = center_at(dir.path(), "2026-11-07T12:01:00Z")?;
        assert_eq!(
            again.take("edge-a", "192.0.2.7", t("2026-11-07T12:01:01Z")?, &batch)?,
            (0, 2, 0, 0),
            "the records the intake holds are duplicates after the start"
        );
        assert_eq!(
            intake_ids(dir.path())?.len(),
            2,
            "edge a center stopped after a store failure starts with each record once"
        );
        Ok(())
    }

    #[test]
    fn edge_a_store_failure_counts_the_call_records_the_intake_took() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (center, _) = center_after_a_store_failure(dir.path(), 2)?;
        let records = center.registry.records();
        assert_eq!(
            records.iter().map(|r| r.call_records).collect::<Vec<_>>(),
            [2],
            "edge a store failure counts the call records the intake took"
        );
        Ok(())
    }

    #[test]
    fn failure_an_intake_failure_still_leaves_the_position_where_it_was() -> Result<(), TestError> {
        use crate::app::fleet_log::faults::{real, stop_at};
        let dir = tempfile::tempdir()?;
        let batch = [call_at(1, "2026-11-07T12:00:05Z")?];
        let now = t("2026-11-07T12:00:07Z")?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        center.intake.log_mut().open_with(stop_at(30, libc::ENOSPC));
        assert!(
            center.take("edge-a", "192.0.2.7", now, &batch).is_err(),
            "the intake cannot be appended to"
        );
        assert!(
            center.registry.records().is_empty(),
            "no position was noted"
        );
        center.intake.log_mut().open_with(real());
        assert_eq!(
            center.take("edge-a", "192.0.2.7", now, &batch)?,
            (1, 0, 1, 0),
            "failure an intake failure still leaves the position where it was"
        );
        assert_eq!(intake_ids(dir.path())?.len(), 1, "the record is held once");
        Ok(())
    }

    // ── THE HISTORY STORE ───────────────────────────────────────────────

    /// A token of `scope` for an operator.
    pub(super) fn operator(scope: &str) -> String {
        bearer(&token("ops", scope, 3600, crate::auth::AUDIENCE_API))
    }

    /// Post call records `from` to `to` of stream `s` as `member`, each
    /// sent now, and return the status.
    async fn push_calls(
        st: &CenterState,
        member_id: &str,
        from: u64,
        to: u64,
    ) -> Result<u16, TestError> {
        let mut body = String::new();
        for seq in from..=to {
            body.push_str(&call_line(
                "s",
                seq,
                &Utc::now().to_rfc3339(),
                &format!("call-{seq}@example.com"),
            )?);
            body.push('\n');
        }
        let (status, _) = call(
            st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member(member_id))),
            body.into_bytes(),
        )
        .await?;
        Ok(status)
    }

    /// `GET path` with a `full` token: the status and the JSON body.
    async fn get_json(st: &CenterState, path: &str) -> Result<(u16, serde_json::Value), TestError> {
        let (status, body) = call(
            st,
            "GET",
            path,
            Some(&operator(crate::auth::SCOPE_FULL)),
            Vec::new(),
        )
        .await?;
        Ok((status, serde_json::from_str(&body).unwrap_or_default()))
    }

    /// The positions of the calls in an answer of the calls route.
    #[cfg(feature = "fleet-store")]
    fn positions(answer: &serde_json::Value) -> Vec<u64> {
        answer["calls"]
            .as_array()
            .map(|calls| calls.iter().filter_map(|c| c["seq"].as_u64()).collect())
            .unwrap_or_default()
    }

    /// A center in `dir` that took a heartbeat and call records 2 to 4 of
    /// `edge-a`.
    #[cfg(feature = "fleet-store")]
    fn center_with_three_calls(dir: &Path) -> Result<Center, TestError> {
        let mut center = center_at(dir, "2026-11-07T12:00:00Z")?;
        let batch = [
            Record::Heartbeat(hb("s", 1, "2026-11-07T12:00:00Z")?),
            call_at(2, "2026-11-07T12:00:05Z")?,
            call_at(3, "2026-11-07T12:00:06Z")?,
            call_at(4, "2026-11-07T12:00:07Z")?,
        ];
        center.take("edge-a", "192.0.2.7", t("2026-11-07T12:00:08Z")?, &batch)?;
        Ok(center)
    }

    /// Every row the history store of `center` holds, as positions, newest
    /// first.
    #[cfg(feature = "fleet-store")]
    pub(super) fn filed_positions(center: &Center) -> Result<Vec<u64>, TestError> {
        let query = crate::app::fleet_history::Query {
            limit: 1000,
            ..crate::app::fleet_history::Query::all()
        };
        let answer = center
            .history
            .answer::<crate::app::fleet_intake::IntakeRecord>(
                &query,
                &center.history.list("calls", &query)?,
                Vec::new(),
            );
        if let Some((file, why)) = answer.refused.first() {
            return Err(format!("{file}: {why}").into());
        }
        Ok(answer.rows.iter().map(|r| r.seq).collect())
    }

    #[test]
    fn success_the_text_of_a_build_without_the_store_names_the_builds_that_have_it() {
        for needle in [
            "fleet-store",
            "GET /v1/fleet/calls and GET /v1/fleet/members/{id}/history answer 501",
            "keeps no heartbeat history",
            "musl",
            "-noaudio",
            "container image",
            "refuses call records and rollups with 422",
        ] {
            assert!(
                NO_HISTORY_STORE.contains(needle),
                "success the text says {needle:?}: {NO_HISTORY_STORE}"
            );
        }
        assert_eq!(
            HAS_HISTORY_STORE,
            cfg!(feature = "fleet-store"),
            "success the build knows whether it has the store"
        );
    }

    #[cfg(feature = "fleet-store")]
    #[test]
    fn success_a_filing_moves_the_intake_into_the_history_store() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut center = center_with_three_calls(dir.path())?;
        let filed = center.file_calls_here()?;
        assert_eq!(
            (filed.files, filed.rows, filed.already),
            (1, 3, 0),
            "success three call records are one file"
        );
        assert_eq!(center.intake.records(), 0, "success the intake is empty");
        assert_eq!(
            filed_positions(&center)?,
            vec![4, 3, 2],
            "success the history store holds the three records"
        );
        assert_eq!(
            center.filing,
            FilingCounts {
                files_written: 1,
                rows_filed: 3,
                ..FilingCounts::default()
            },
            "success and the center counted them"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[test]
    fn success_a_start_files_what_the_intake_held_at_the_stop() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        drop(center_with_three_calls(dir.path())?);
        let center = center_at(dir.path(), "2026-11-07T12:01:00Z")?;
        assert_eq!(
            center.intake.records(),
            3,
            "success the records waited in the intake over the stop"
        );
        let shared = parking_lot::Mutex::new(center);
        start_history(&shared, 90, 15, 72);
        let center = shared.into_inner();
        assert_eq!(center.intake.records(), 0, "success the start filed them");
        assert_eq!(
            filed_positions(&center)?,
            vec![4, 3, 2],
            "success into the history store"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn success_the_calls_route_answers_filed_and_waiting_rows() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        assert_eq!(
            push_calls(&st, "edge-a", 1, 3).await?,
            200,
            "success pushed"
        );
        st.center.lock().file_calls_here()?;
        assert_eq!(
            push_calls(&st, "edge-a", 4, 5).await?,
            200,
            "success pushed"
        );
        let (status, answer) = get_json(&st, "/v1/fleet/calls").await?;
        assert_eq!(status, 200, "success the route answers");
        assert_eq!(
            positions(&answer),
            vec![5, 4, 3, 2, 1],
            "success rows in files and rows still in the intake, newest first"
        );
        assert_eq!(answer["count"], 5, "success five rows");
        assert_eq!(answer["complete"], true, "success complete");
        assert_eq!(answer["files_read"], 1, "success from one file");
        assert_eq!(
            answer["calls"][0]["call"]["call_id"], "call-5@example.com",
            "success a row carries the call the member sent"
        );
        assert_eq!(
            answer["calls"][0]["selected_by"], "failed",
            "success and what selected it"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn success_the_calls_route_narrows_by_member_call_id_and_limit() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        push_calls(&st, "edge-a", 1, 4).await?;
        push_calls(&st, "edge-b", 1, 2).await?;
        st.center.lock().file_calls_here()?;
        let (_, by_member) = get_json(&st, "/v1/fleet/calls?member=edge-b").await?;
        assert_eq!(
            positions(&by_member),
            vec![2, 1],
            "success one member's rows"
        );
        assert_eq!(
            by_member["files_read"], 1,
            "success from that member's file alone"
        );
        let (_, by_call) = get_json(
            &st,
            "/v1/fleet/calls?member=edge-a&call_id=call-3%40example.com",
        )
        .await?;
        assert_eq!(positions(&by_call), vec![3], "success one call");
        let (_, limited) = get_json(&st, "/v1/fleet/calls?member=edge-a&limit=2").await?;
        assert_eq!(positions(&limited), vec![4, 3], "success the newest two");
        assert_eq!(limited["more"], true, "success and more exist");
        Ok(())
    }

    #[tokio::test]
    async fn success_the_members_report_says_what_the_history_store_did() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        push_calls(&st, "edge-a", 1, 3).await?;
        #[cfg(feature = "fleet-store")]
        st.center.lock().file_calls_here()?;
        let (status, body) = call(
            &st,
            "GET",
            "/v1/fleet/members",
            Some(&operator(crate::auth::SCOPE_INVENTORY)),
            Vec::new(),
        )
        .await?;
        assert_eq!(status, 200, "success the report answers");
        let report: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            report["history"]["available"], HAS_HISTORY_STORE,
            "success the report says whether this build has the store"
        );
        let filed = if HAS_HISTORY_STORE { 3 } else { 0 };
        assert_eq!(
            report["history"]["rows_filed"], filed,
            "success and how many call records it filed"
        );
        assert_eq!(
            report["intake"]["call_records"], 0,
            "success none waits: filed, or refused by a build without the store"
        );
        assert_eq!(
            report["history"]["retention_days"], 90,
            "success with the retention in days"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failure_the_calls_route_needs_a_token_that_reads_calls() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let (none, _) = call(&st, "GET", "/v1/fleet/calls", None, Vec::new()).await?;
        assert_eq!(none, 401, "failure no token");
        for scope in [
            crate::auth::SCOPE_INVENTORY,
            crate::auth::SCOPE_FLEET_REPORT,
            crate::auth::SCOPE_METRICS,
            crate::auth::SCOPE_READ,
            crate::auth::SCOPE_AUDIO,
        ] {
            let (status, body) = call(
                &st,
                "GET",
                "/v1/fleet/calls",
                Some(&operator(scope)),
                Vec::new(),
            )
            .await?;
            assert_eq!(
                status, 401,
                "failure a {scope} token does not read call records: {body}"
            );
        }
        Ok(())
    }

    #[cfg(not(feature = "fleet-store"))]
    #[tokio::test]
    async fn failure_a_build_without_the_store_refuses_call_records_and_takes_heartbeats()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let mut body = call_line("s", 1, &Utc::now().to_rfc3339(), "call-1@example.com")?;
        body.push('\n');
        let (status, answer) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            body.into_bytes(),
        )
        .await?;
        assert_eq!(
            status, 422,
            "failure a call record is refused, not acknowledged: {answer}"
        );
        let answer: serde_json::Value = serde_json::from_str(&answer)?;
        assert_eq!(
            answer["detail"], NO_STORE_REFUSAL,
            "failure the refusal says the center keeps no call records"
        );
        assert_eq!(
            st.center.lock().intake.records(),
            0,
            "failure the intake took nothing"
        );
        let (status, answer) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            line(),
        )
        .await?;
        assert_eq!(status, 200, "success a heartbeat alone is taken: {answer}");
        Ok(())
    }

    #[tokio::test]
    async fn failure_a_full_intake_refuses_call_records_and_the_members_report_counts_it()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state_with_intake(dir.path(), 0, 64)?;
        let status = push_calls(&st, "edge-a", 1, 3).await?;
        #[cfg(feature = "fleet-store")]
        assert_eq!(
            status, 503,
            "failure three call records do not fit in 64 bytes"
        );
        #[cfg(not(feature = "fleet-store"))]
        assert_eq!(
            status, 422,
            "failure a build without the store refuses them first"
        );
        let (status, answer) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("edge-a"))),
            line(),
        )
        .await?;
        assert_eq!(
            status, 200,
            "success a heartbeat is taken past the bound: {answer}"
        );
        let (_, report) = get_json(&st, "/v1/fleet/members").await?;
        let intake = &report["intake"];
        #[cfg(feature = "fleet-store")]
        assert_eq!(
            (
                intake["high_water_bytes"].clone(),
                intake["refused_batches"].clone(),
                intake["refused_records"].clone(),
                intake["removed"].clone()
            ),
            (64.into(), 1.into(), 3.into(), 0.into()),
            "failure the members report counts the refused batch and removes nothing: {intake}"
        );
        #[cfg(not(feature = "fleet-store"))]
        assert_eq!(
            intake["high_water_bytes"], 64,
            "edge the members report shows the bound: {intake}"
        );
        Ok(())
    }

    #[cfg(not(feature = "fleet-store"))]
    #[tokio::test]
    async fn failure_a_build_without_the_store_answers_501_and_says_why() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        push_calls(&st, "edge-a", 1, 2).await?;
        let (status, answer) = get_json(&st, "/v1/fleet/calls").await?;
        assert_eq!(status, 501, "failure no history store: not an empty list");
        assert_eq!(
            answer["detail"], NO_HISTORY_STORE,
            "failure the problem says which builds have the store"
        );
        assert!(
            !dir.path().join("center.store.parquet").exists(),
            "failure and no history directory was made"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn failure_a_bad_question_is_refused_naming_the_parameter() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        for (query, needle) in [
            ("limit=0", "limit"),
            ("membr=edge-a", "membr"),
            ("from=noon", "from"),
            ("member=a&member=b", "member"),
            ("from=2026-11-11T00:00:02Z&to=2026-11-11T00:00:01Z", "after"),
        ] {
            let (status, answer) = get_json(&st, &format!("/v1/fleet/calls?{query}")).await?;
            assert_eq!(status, 400, "failure ?{query} is a bad request");
            assert!(
                answer["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains(needle)),
                "failure ?{query} names {needle}: {answer}"
            );
        }
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[test]
    fn failure_a_filing_that_cannot_write_leaves_the_records_in_the_intake() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let mut center = center_with_three_calls(dir.path())?;
        // A file where the class directory goes.
        let class = center.history.dir().join("calls");
        std::fs::write(&class, b"in the way")?;
        let got = center.file_calls_here();
        assert!(got.is_err(), "failure the filing fails: {got:?}");
        assert_eq!(
            center.intake.records(),
            3,
            "failure the records stay in the intake"
        );
        assert_eq!(center.filing.failed, 1, "failure the failure is counted");
        std::fs::remove_file(&class)?;
        let filed = center.file_calls_here()?;
        assert_eq!(filed.rows, 3, "failure the next filing files them");
        assert_eq!(center.intake.records(), 0, "failure and empties the intake");
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn failure_a_changed_file_makes_the_answer_say_it_is_not_complete()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        push_calls(&st, "edge-a", 1, 3).await?;
        st.center.lock().file_calls_here()?;
        push_calls(&st, "edge-a", 4, 4).await?;
        let (_, before) = get_json(&st, "/v1/fleet/calls").await?;
        assert_eq!(before["complete"], true, "failure whole before the change");
        let listed = {
            let center = st.center.lock();
            center
                .history
                .list("calls", &crate::app::fleet_history::Query::all())?
        };
        let path = st.center.lock().history.dir().join(&listed[0].rel);
        let mut bytes = std::fs::read(&path)?;
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        std::fs::write(&path, bytes)?;
        let (status, after) = get_json(&st, "/v1/fleet/calls").await?;
        assert_eq!(status, 200, "failure the route still answers");
        assert_eq!(after["complete"], false, "failure and says it is not whole");
        assert_eq!(
            after["refused"][0]["file"],
            listed[0].rel.as_str(),
            "failure naming the file"
        );
        assert_eq!(
            positions(&after),
            vec![4],
            "failure with the rows it could read"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[test]
    fn edge_a_stop_between_filing_and_emptying_files_no_row_twice() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let center = center_with_three_calls(dir.path())?;
        // The files are written and the center stops before it empties the
        // intake.
        center.history.file(&center.intake.rows()?)?;
        drop(center);
        let mut again = center_at(dir.path(), "2026-11-07T12:01:00Z")?;
        assert_eq!(
            again.intake.records(),
            3,
            "edge the intake still holds them"
        );
        let filed = again.file_calls_here()?;
        assert_eq!(
            (filed.files, filed.rows, filed.already),
            (0, 0, 3),
            "edge the start files none of them a second time"
        );
        assert_eq!(again.intake.records(), 0, "edge and empties the intake");
        assert_eq!(
            filed_positions(&again)?,
            vec![4, 3, 2],
            "edge each row is in the store once"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[test]
    fn edge_an_empty_intake_files_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut center = center_at(dir.path(), "2026-11-07T12:00:00Z")?;
        let intake = crate::app::fleet_intake::path_for(&dir.path().join("center.store"));
        let before = std::fs::read(&intake)?;
        assert_eq!(
            center.file_calls_here()?,
            crate::app::fleet_history::Filed::default(),
            "edge nothing to file"
        );
        assert_eq!(
            std::fs::read(&intake)?,
            before,
            "edge and the intake file is not written again for nothing"
        );
        assert!(
            !center.history.dir().join("calls").exists(),
            "edge and no directory is made for nothing"
        );
        assert_eq!(
            center.filing,
            FilingCounts::default(),
            "edge nothing is counted"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn edge_rows_are_answered_before_any_filing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        push_calls(&st, "edge-a", 1, 2).await?;
        let (_, answer) = get_json(&st, "/v1/fleet/calls").await?;
        assert_eq!(
            positions(&answer),
            vec![2, 1],
            "edge a record is answered from the moment it is acknowledged"
        );
        assert_eq!(answer["files_read"], 0, "edge with no file read");
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn edge_a_row_in_a_file_and_in_the_intake_is_answered_once() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        push_calls(&st, "edge-a", 1, 3).await?;
        {
            let center = st.center.lock();
            center.history.file(&center.intake.rows()?)?;
        }
        let (_, answer) = get_json(&st, "/v1/fleet/calls").await?;
        assert_eq!(
            positions(&answer),
            vec![3, 2, 1],
            "edge filed and not yet removed from the intake: each row once"
        );
        Ok(())
    }

    #[cfg(feature = "fleet-store")]
    #[tokio::test]
    async fn edge_a_question_no_row_answers_is_an_empty_complete_answer() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        push_calls(&st, "edge-a", 1, 3).await?;
        st.center.lock().file_calls_here()?;
        let (status, answer) = get_json(&st, "/v1/fleet/calls?member=edge-z").await?;
        assert_eq!(status, 200, "edge a member with no rows is not an error");
        assert_eq!(answer["count"], 0, "edge no rows");
        assert_eq!(answer["complete"], true, "edge and the answer is whole");
        assert_eq!(
            answer["files_read"], 1,
            "edge the one file of the filing holds every member's rows and was opened"
        );
        Ok(())
    }
}

/// The heartbeat rows a center keeps for its history store, and the
/// registry it rebuilds from them.
#[cfg(test)]
mod heartbeat_rows_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    fn t(s: &str) -> Result<DateTime<Utc>, TestError> {
        Ok(DateTime::parse_from_rfc3339(s)?.with_timezone(&Utc))
    }

    /// The heartbeat at `seq` of stream `s`, sent at 12:00 plus `seq`
    /// seconds on 2026-11-11.
    fn beat(seq: u64) -> Result<Record, TestError> {
        Ok(Record::Heartbeat(Heartbeat {
            stream: "s".to_string(),
            seq,
            sent_at: t("2026-11-11T12:00:00Z")? + chrono::Duration::seconds(seq.cast_signed()),
            heartbeat_secs: 30,
            inventory: serde_json::json!({"host": "edge.example.com", "seq": seq}),
            calls: None,
            drill: None,
        }))
    }

    /// The call record at `seq` of stream `s`, sent as [`beat`] sends.
    fn call(seq: u64) -> Result<Record, TestError> {
        Ok(Record::Call(Box::new(CallRecord {
            stream: "s".to_string(),
            seq,
            sent_at: t("2026-11-11T12:00:00Z")? + chrono::Duration::seconds(seq.cast_signed()),
            selected_by: "failed".to_string(),
            call: serde_json::json!({"call_id": format!("call-{seq}@example.com")}),
            keys: None,
        })))
    }

    /// A member's record with `count` heartbeats, received `secs` seconds
    /// after 12:00 on 2026-11-11.
    fn row(member: &str, secs: i64, count: u64) -> Result<MemberRecord, TestError> {
        let at = t("2026-11-11T12:00:00Z")? + chrono::Duration::seconds(secs);
        Ok(MemberRecord {
            member: member.to_string(),
            received_at: at,
            peer: "192.0.2.10".to_string(),
            heartbeats: count,
            cursor: Cursor {
                stream: "s".to_string(),
                seq: count,
                sent_at: at,
            },
            heartbeat_secs: 30,
            inventory: serde_json::json!({"host": "edge.example.com"}),
            call_records: 0,
            positions: crate::app::fleet_positions::Positions::default(),
            calls: None,
        })
    }

    /// The counts of the heartbeats `rows` hold.
    fn counts(rows: &[MemberRecord]) -> Vec<u64> {
        rows.iter().map(|r| r.heartbeats).collect()
    }

    #[test]
    fn success_a_plan_lists_each_new_heartbeat_as_a_row() -> Result<(), TestError> {
        let now = t("2026-11-11T12:01:00Z")?;
        let plan = Registry::default().plan_records(
            "edge-a",
            "192.0.2.10",
            now,
            &[beat(1)?, beat(2)?, beat(3)?],
        );
        assert_eq!(
            counts(&plan.heartbeats),
            [1, 2, 3],
            "success one row for each heartbeat, in order, each with its own count"
        );
        assert_eq!(
            plan.heartbeats
                .iter()
                .map(|r| (r.cursor.seq, r.inventory["seq"].as_u64(), r.received_at))
                .collect::<Vec<_>>(),
            vec![(1, Some(1), now), (2, Some(2), now), (3, Some(3), now)],
            "success a row holds the position and inventory of its own heartbeat and the \
             receive time of the request"
        );
        assert_eq!(
            plan.heartbeats.last(),
            plan.record.as_ref(),
            "success and the last row is the record the registry then holds"
        );
        Ok(())
    }

    #[test]
    fn success_the_store_takes_the_rows_and_then_the_newest_record() -> Result<(), TestError> {
        let now = t("2026-11-11T12:01:00Z")?;
        let plan =
            Registry::default().plan_records("edge-a", "192.0.2.10", now, &[beat(1)?, beat(2)?]);
        assert_eq!(
            counts(&store_lines(&plan).into_iter().cloned().collect::<Vec<_>>()),
            [1, 2],
            "success a request of heartbeats alone appends its rows: the last is the newest \
             record"
        );
        Ok(())
    }

    #[test]
    fn success_waiting_rows_are_handed_out_in_order_and_leave_when_filed() -> Result<(), TestError>
    {
        let mut waiting = Waiting::default();
        for n in 1..=3 {
            waiting.push(row("edge-a", i64::try_from(n)?, n)?, 100, 1000);
        }
        let (first, rows) = waiting.snapshot();
        assert_eq!(
            (first, counts(&rows), waiting.len(), waiting.bytes()),
            (0, vec![1, 2, 3], 3, 300),
            "success the rows wait in the order they came, with their bytes counted"
        );
        waiting.filed(first, rows.len());
        assert_eq!(
            (waiting.len(), waiting.bytes(), waiting.removed()),
            (0, 0, 0),
            "success filed rows leave, and are not counted as removed by the bound"
        );
        assert!(waiting.is_empty(), "success nothing waits");
        Ok(())
    }

    #[test]
    fn success_a_member_row_holds_what_the_members_report_holds() -> Result<(), TestError> {
        let record = row("edge-a", 0, 7)?;
        let reg = Registry::from_records(vec![record.clone()]);
        let mut reported = reg.report(t("2026-11-11T12:00:10Z")?, 3, 72)["members"][0].clone();
        let row = member_json(&record);
        assert_eq!(
            (&row["member"], &row["verified"]["heartbeats"]),
            (&serde_json::json!("edge-a"), &serde_json::json!(7)),
            "success the row names the member and the count the center verified"
        );
        let fields = reported.as_object_mut().ok_or("an object")?;
        for measured in [
            "silent",
            "seconds_since_heartbeat",
            "streams_active",
            "identity_conflict",
            "clock_offset_secs",
        ] {
            fields.remove(measured);
        }
        assert_eq!(
            row, reported,
            "success a history row is the report's row without what is measured now"
        );
        Ok(())
    }

    #[test]
    fn success_a_restored_heartbeat_enters_a_registry_that_lacks_the_member()
    -> Result<(), TestError> {
        let mut reg = Registry::from_records(vec![row("edge-a", 0, 1)?]);
        assert!(
            reg.restore(row("edge-b", 5, 4)?),
            "success a member the registry lacks is taken"
        );
        assert_eq!(
            reg.records()
                .iter()
                .map(|r| (r.member.as_str(), r.heartbeats))
                .collect::<Vec<_>>(),
            vec![("edge-a", 1), ("edge-b", 4)],
            "success and is listed with the heartbeat it was restored from"
        );
        Ok(())
    }

    #[test]
    fn success_a_restored_heartbeat_replaces_an_older_record() -> Result<(), TestError> {
        let mut reg = Registry::from_records(vec![row("edge-a", 0, 1)?]);
        assert!(
            reg.restore(row("edge-a", 30, 2)?),
            "success a later heartbeat is taken"
        );
        assert_eq!(
            counts(&reg.records().into_iter().cloned().collect::<Vec<_>>()),
            [2],
            "success and replaces the older record"
        );
        Ok(())
    }

    #[test]
    fn failure_a_replayed_heartbeat_is_no_row() -> Result<(), TestError> {
        let now = t("2026-11-11T12:01:00Z")?;
        let mut reg = Registry::default();
        reg.commit(reg.plan_records("edge-a", "192.0.2.10", now, &[beat(1)?, beat(2)?]));
        let plan = reg.plan_records("edge-a", "192.0.2.10", now, &[beat(1)?, beat(2)?]);
        assert_eq!(
            (
                plan.duplicate,
                plan.heartbeats.len(),
                store_lines(&plan).len()
            ),
            (2, 0, 0),
            "failure a replay adds no row and appends nothing"
        );
        let plan = reg.plan_records("edge-a", "192.0.2.10", now, &[beat(2)?, beat(3)?]);
        assert_eq!(
            counts(&plan.heartbeats),
            [3],
            "failure and a request that mixes a replay with a new heartbeat adds the new one"
        );
        Ok(())
    }

    #[test]
    fn failure_rows_past_the_bound_leave_oldest_first_and_are_counted() -> Result<(), TestError> {
        let mut waiting = Waiting::default();
        for n in 1..=5 {
            waiting.push(row("edge-a", i64::try_from(n)?, n)?, 100, 300);
        }
        assert_eq!(
            (counts(&waiting.rows()), waiting.bytes(), waiting.removed()),
            (vec![3, 4, 5], 300, 2),
            "failure the two oldest rows left when the bound was passed, and are counted"
        );
        Ok(())
    }

    #[test]
    fn failure_a_row_larger_than_the_bound_does_not_wait() -> Result<(), TestError> {
        let mut waiting = Waiting::default();
        waiting.push(row("edge-a", 1, 1)?, 100, 300);
        waiting.push(row("edge-a", 2, 2)?, 301, 300);
        assert_eq!(
            (waiting.len(), waiting.bytes(), waiting.removed()),
            (0, 0, 2),
            "failure a row over the bound removes what waits and then itself"
        );
        Ok(())
    }

    #[test]
    fn failure_a_restored_heartbeat_older_than_the_registrys_is_not_taken() -> Result<(), TestError>
    {
        let mut reg = Registry::from_records(vec![row("edge-a", 30, 5)?]);
        assert!(
            !reg.restore(row("edge-a", 0, 4)?),
            "failure an older heartbeat is refused"
        );
        assert!(
            !reg.restore(row("edge-a", 30, 5)?),
            "failure and so is the heartbeat the registry already holds"
        );
        assert_eq!(
            reg.records()[0].heartbeats,
            5,
            "failure the registry keeps its record"
        );
        Ok(())
    }

    #[test]
    fn failure_a_store_append_that_fails_leaves_no_row_waiting() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let now = t("2026-11-11T12:01:00Z")?;
        let (mut center, _) = Center::open(
            &path,
            test_keys(1),
            now,
            (chrono::Duration::hours(72), chrono::Duration::hours(72)),
            crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
            &|| false,
        )?
        .ok_or("a center")?;
        center
            .store
            .log_mut()
            .open_with(crate::app::fleet_log::faults::refuse(libc::ENOSPC));
        let got = center.take("edge-a", "192.0.2.10", now, &[beat(1)?]);
        assert!(got.is_err(), "failure the request fails");
        assert_eq!(
            (center.waiting.len(), center.registry.records().len()),
            (0, 0),
            "failure a heartbeat the store did not take is no row and no member"
        );
        Ok(())
    }

    #[test]
    fn edge_a_call_record_is_no_row_and_follows_as_the_newest_record() -> Result<(), TestError> {
        let now = t("2026-11-11T12:01:00Z")?;
        let plan = Registry::default().plan_records(
            "edge-a",
            "192.0.2.10",
            now,
            &[beat(1)?, call(2)?, call(3)?],
        );
        assert_eq!(counts(&plan.heartbeats), [1], "edge the heartbeat is a row");
        let lines = store_lines(&plan);
        assert_eq!(
            lines
                .iter()
                .map(|r| (r.heartbeats, r.cursor.seq, r.call_records))
                .collect::<Vec<_>>(),
            vec![(1, 1, 0), (1, 3, 2)],
            "edge the store takes the heartbeat's row and then the record the call records \
             moved"
        );
        Ok(())
    }

    #[test]
    fn edge_a_request_of_call_records_alone_has_no_row() -> Result<(), TestError> {
        let now = t("2026-11-11T12:01:00Z")?;
        let plan =
            Registry::default().plan_records("edge-a", "192.0.2.10", now, &[call(1)?, call(2)?]);
        assert!(
            plan.heartbeats.is_empty(),
            "edge call records are no heartbeat rows"
        );
        assert_eq!(
            store_lines(&plan)
                .iter()
                .map(|r| (r.heartbeats, r.cursor.seq))
                .collect::<Vec<_>>(),
            vec![(0, 2)],
            "edge the store takes the member's one newest record"
        );
        Ok(())
    }

    #[test]
    fn edge_a_heartbeat_after_a_call_record_ends_the_lines() -> Result<(), TestError> {
        let now = t("2026-11-11T12:01:00Z")?;
        let plan = Registry::default().plan_records(
            "edge-a",
            "192.0.2.10",
            now,
            &[beat(1)?, call(2)?, beat(3)?],
        );
        assert_eq!(
            store_lines(&plan)
                .iter()
                .map(|r| (r.heartbeats, r.cursor.seq, r.call_records))
                .collect::<Vec<_>>(),
            vec![(1, 1, 0), (2, 3, 1)],
            "edge the last heartbeat's row is the newest record: it is appended once"
        );
        Ok(())
    }

    #[test]
    fn edge_a_rewrite_keeps_the_waiting_rows_before_the_registry() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let reg = Registry::from_records(vec![row("edge-a", 60, 3)?, row("edge-b", 0, 1)?]);
        let waiting = vec![row("edge-a", 0, 1)?, row("edge-a", 30, 2)?];
        store.compact_with(&reg, &waiting)?;
        drop(store);
        let (_, records) = Store::open(&path, test_keys(1))?;
        assert_eq!(
            records
                .iter()
                .map(|r| (r.member.as_str(), r.heartbeats))
                .collect::<Vec<_>>(),
            vec![("edge-a", 1), ("edge-a", 2), ("edge-a", 3), ("edge-b", 1)],
            "edge the file holds the waiting rows and then every member's newest record"
        );
        assert_eq!(
            Registry::from_records(records),
            reg,
            "edge and a start reads the same registry from it"
        );
        Ok(())
    }

    #[test]
    fn edge_rows_that_arrive_during_a_filing_stay_waiting() -> Result<(), TestError> {
        let mut waiting = Waiting::default();
        waiting.push(row("edge-a", 1, 1)?, 100, 1000);
        waiting.push(row("edge-a", 2, 2)?, 100, 1000);
        let (first, taken) = waiting.snapshot();
        waiting.push(row("edge-a", 3, 3)?, 100, 1000);
        waiting.filed(first, taken.len());
        assert_eq!(
            (counts(&waiting.rows()), waiting.bytes()),
            (vec![3], 100),
            "edge the row that came after the filing took its rows still waits"
        );
        let (first, taken) = waiting.snapshot();
        assert_eq!(
            (first, counts(&taken)),
            (2, vec![3]),
            "edge and the next filing takes it, at the number after the two that left"
        );
        Ok(())
    }

    #[test]
    fn edge_rows_the_bound_removed_during_a_filing_are_not_removed_twice() -> Result<(), TestError>
    {
        let mut waiting = Waiting::default();
        for n in 1..=3 {
            waiting.push(row("edge-a", i64::try_from(n)?, n)?, 100, 300);
        }
        let (first, taken) = waiting.snapshot();
        // Two more rows pass the bound: rows 1 and 2 leave.
        waiting.push(row("edge-a", 4, 4)?, 100, 300);
        waiting.push(row("edge-a", 5, 5)?, 100, 300);
        waiting.filed(first, taken.len());
        assert_eq!(
            (counts(&waiting.rows()), waiting.removed()),
            (vec![4, 5], 2),
            "edge only row 3, the one filed row still held, leaves: rows 4 and 5 wait"
        );
        waiting.filed(first, taken.len());
        assert_eq!(
            counts(&waiting.rows()),
            [4, 5],
            "edge and saying the same filing twice removes nothing more"
        );
        Ok(())
    }

    #[test]
    fn edge_a_restored_heartbeat_of_the_same_instant_wins_by_its_count() -> Result<(), TestError> {
        let mut reg = Registry::from_records(vec![row("edge-a", 30, 5)?]);
        assert!(
            reg.restore(row("edge-a", 30, 6)?),
            "edge at one receive time the higher count is the later heartbeat"
        );
        assert_eq!(reg.records()[0].heartbeats, 6, "edge and it is held");
        Ok(())
    }

    #[test]
    fn edge_nothing_to_append_writes_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("center.store");
        let (mut store, _) = Store::open(&path, test_keys(1))?;
        let before = std::fs::read(&path)?;
        assert_eq!(
            store.append_all(&[])?,
            Vec::<usize>::new(),
            "edge no record has no size"
        );
        assert_eq!(
            (store.appended(), std::fs::read(&path)? == before),
            (0, true),
            "edge and the file is as it was"
        );
        let first = row("edge-a", 0, 1)?;
        let second = row("edge-a", 30, 2)?;
        let sizes = store.append_all(&[&first, &second])?;
        assert_eq!(
            (sizes.len(), store.appended()),
            (2, 2),
            "edge two records are two lines, each with its size"
        );
        Ok(())
    }

    /// What needs the history store itself.
    #[cfg(feature = "fleet-store")]
    mod with_the_store {
        use super::*;
        use crate::app::fleet_history::{CLASS_MEMBERS, Query};

        /// The center whose store is in `dir`, opened at 12:00 plus `secs`
        /// seconds on 2026-11-11 with a retention of 72 hours.
        fn open(dir: &Path, secs: i64) -> Result<Center, TestError> {
            let now = t("2026-11-11T12:00:00Z")? + chrono::Duration::seconds(secs);
            let keep = chrono::Duration::hours(72);
            Ok(Center::open(
                &dir.join("center.store"),
                test_keys(1),
                now,
                (keep, keep),
                crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
                &|| false,
            )?
            .ok_or("a center")?
            .0)
        }

        /// Take `batch` as edge-a, `secs` seconds after 12:00.
        fn take(center: &mut Center, secs: i64, batch: &[Record]) -> Result<(), TestError> {
            let now = t("2026-11-11T12:00:00Z")? + chrono::Duration::seconds(secs);
            center.take("edge-a", "192.0.2.10", now, batch)?;
            Ok(())
        }

        /// File the heartbeats that wait in `center` and give it back.
        fn file(center: Center) -> (Center, Result<crate::app::fleet_history::Filed, String>) {
            let shared = parking_lot::Mutex::new(center);
            let filed = Center::file_heartbeats(&shared, &parking_lot::Mutex::new(()));
            (shared.into_inner(), filed)
        }

        /// The counts of edge-a's heartbeats the history store of `center`
        /// holds in files, newest first.
        fn filed_counts(center: &Center) -> Result<Vec<u64>, TestError> {
            let query = Query {
                member: Some("edge-a".to_string()),
                ..Query::all()
            };
            let files = center.history.list(CLASS_MEMBERS, &query)?;
            let answer = center
                .history
                .answer(&query, &files, Vec::<MemberRecord>::new());
            if let Some((file, why)) = answer.refused.first() {
                return Err(format!("{file}: {why}").into());
            }
            Ok(counts(&answer.rows))
        }

        #[test]
        fn success_the_center_files_the_heartbeats_that_wait() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?, beat(2)?])?;
            take(&mut center, 2, &[beat(3)?])?;
            assert_eq!(
                counts(&center.waiting.rows()),
                [1, 2, 3],
                "success every acknowledged heartbeat waits as a row"
            );
            let (center, filed) = file(center);
            let filed = filed?;
            assert_eq!(
                (filed.rows, filed.files),
                (3, 1),
                "success the rows of one day and member go into one file"
            );
            assert_eq!(
                (
                    center.waiting.len(),
                    center.filing.heartbeats_filed,
                    center.filing.heartbeat_files,
                    center.filing.failed
                ),
                (0, 3, 1, 0),
                "success nothing waits after, and the center counted the filing"
            );
            assert_eq!(
                filed_counts(&center)?,
                [3, 2, 1],
                "success the files hold the three heartbeats"
            );
            Ok(())
        }

        #[test]
        fn success_a_lost_store_file_is_rebuilt_from_the_newest_heartbeats() -> Result<(), TestError>
        {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            take(&mut center, 31, &[beat(2)?])?;
            // A history row keeps no positions: the newest position stands
            // for its stream, as in a store of release 0.5.300.
            let held = Registry::from_records(
                center
                    .registry
                    .records()
                    .into_iter()
                    .map(|r| MemberRecord {
                        positions: crate::app::fleet_positions::Positions::default(),
                        ..r.clone()
                    })
                    .collect(),
            );
            let (center, filed) = file(center);
            filed?;
            drop(center);
            std::fs::remove_file(dir.path().join("center.store"))?;
            let center = open(dir.path(), 600)?;
            assert_eq!(
                center.registry, held,
                "success the registry is what it was before the store file was lost"
            );
            assert!(
                !is_new(center.registry.records().first().copied(), "s", 2),
                "success the restored member still counts its newest record as a duplicate"
            );
            assert_eq!(
                center.filing.members_restored, 1,
                "success and the start counts the member it took from the history store"
            );
            assert!(
                center
                    .registry
                    .silent(t("2026-11-11T12:10:00Z")?, 3)
                    .is_empty(),
                "success a member is not silent the moment the center starts"
            );
            assert_eq!(
                center.registry.silent(t("2026-11-11T12:11:31Z")?, 3),
                ["edge-a"],
                "success it is silent once its intervals passed since the start"
            );
            Ok(())
        }

        #[test]
        fn failure_a_filing_that_fails_keeps_the_rows_waiting_and_is_counted()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            // A file where the class directory goes: no file can be written.
            std::fs::write(center.history.dir().join(CLASS_MEMBERS), b"")?;
            let (mut center, filed) = file(center);
            assert!(
                filed
                    .as_ref()
                    .is_err_and(|e| e.contains("the history store")),
                "failure the filing fails and names the history store: {filed:?}"
            );
            assert_eq!(
                (
                    counts(&center.waiting.rows()),
                    center.filing.failed,
                    center.filing.heartbeats_filed
                ),
                (vec![1], 1, 0),
                "failure the row still waits and the failure is counted"
            );
            std::fs::remove_file(center.history.dir().join(CLASS_MEMBERS))?;
            take(&mut center, 2, &[beat(2)?])?;
            let (center, filed) = file(center);
            assert_eq!(
                (filed?.rows, center.waiting.len()),
                (2, 0),
                "failure once the store can be written, the next filing files both rows"
            );
            Ok(())
        }

        #[test]
        fn failure_a_member_past_the_retention_is_not_restored() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            let (center, filed) = file(center);
            filed?;
            drop(center);
            std::fs::remove_file(dir.path().join("center.store"))?;
            // Four days later, with a retention of 72 hours.
            let center = open(dir.path(), 4 * 86_400)?;
            assert_eq!(
                (
                    center.registry.records().len(),
                    center.filing.members_restored
                ),
                (0, 0),
                "failure a member last heard before the retention is not listed again"
            );
            Ok(())
        }

        #[test]
        fn failure_a_heartbeat_file_that_does_not_open_restores_nothing_and_the_center_starts()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            let (center, filed) = file(center);
            filed?;
            let rel = center.history.list(CLASS_MEMBERS, &Query::all())?[0]
                .rel
                .clone();
            let path = center.history.dir().join(rel);
            drop(center);
            let mut bytes = std::fs::read(&path)?;
            let mid = bytes.len() / 2;
            bytes[mid] ^= 0x01;
            std::fs::write(&path, bytes)?;
            std::fs::remove_file(dir.path().join("center.store"))?;
            let center = open(dir.path(), 60)?;
            assert_eq!(
                (
                    center.registry.records().len(),
                    center.filing.members_restored
                ),
                (0, 0),
                "failure the center starts, with no member made up from a file it cannot read"
            );
            Ok(())
        }

        #[test]
        fn edge_a_store_file_behind_the_history_takes_the_newer_heartbeat() -> Result<(), TestError>
        {
            let dir = tempfile::tempdir()?;
            let store = dir.path().join("center.store");
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            let old = std::fs::read(&store)?;
            take(&mut center, 31, &[beat(2)?, beat(3)?])?;
            let (center, filed) = file(center);
            filed?;
            drop(center);
            // An earlier copy of the store file is put back.
            std::fs::write(&store, old)?;
            let center = open(dir.path(), 60)?;
            let record = center.registry.records()[0].clone();
            assert_eq!(
                (record.heartbeats, record.cursor.seq),
                (3, 3),
                "edge the newest heartbeat is the history's, not the older store file's"
            );
            assert_eq!(center.filing.members_restored, 1, "edge and it is counted");
            let replay = center.registry.plan_records(
                "edge-a",
                "192.0.2.10",
                record.received_at,
                &[beat(3)?],
            );
            assert_eq!(
                (replay.accepted, replay.duplicate),
                (0, 1),
                "edge a replay of the heartbeat the old file lacked is a duplicate"
            );
            Ok(())
        }

        #[test]
        fn edge_a_store_file_ahead_of_the_history_keeps_its_record() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            let (mut center, filed) = file(center);
            filed?;
            take(&mut center, 31, &[beat(2)?])?;
            drop(center);
            let center = open(dir.path(), 60)?;
            assert_eq!(
                (
                    center.registry.records()[0].heartbeats,
                    center.filing.members_restored
                ),
                (2, 0),
                "edge the store file's later heartbeat stands and nothing is restored"
            );
            assert_eq!(
                counts(&center.waiting.rows()),
                [1, 2],
                "edge every heartbeat the store file held waits again for the filing"
            );
            Ok(())
        }

        #[test]
        fn edge_call_records_filed_after_the_newest_heartbeat_move_the_position()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            take(&mut center, 2, &[call(2)?, call(3)?])?;
            center.file_calls_here()?;
            let (center, filed) = file(center);
            filed?;
            drop(center);
            std::fs::remove_file(dir.path().join("center.store"))?;
            let center = open(dir.path(), 60)?;
            let record = center.registry.records()[0].clone();
            assert_eq!(
                (record.heartbeats, record.cursor.seq, record.call_records),
                (1, 3, 2),
                "edge the position is past the two call records filed after the heartbeat"
            );
            let replay = center.registry.plan_records(
                "edge-a",
                "192.0.2.10",
                record.received_at,
                &[call(2)?, call(3)?],
            );
            assert_eq!(
                (replay.accepted, replay.calls.len()),
                (0, 0),
                "edge so a replay of them stores no call record twice"
            );
            Ok(())
        }

        #[test]
        fn edge_a_start_files_the_rows_the_store_file_held_once() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?, beat(2)?])?;
            take(&mut center, 2, &[call(3)?])?;
            // Stopped before any filing: the rows are in the store file.
            drop(center);
            let center = open(dir.path(), 60)?;
            assert_eq!(
                counts(&center.waiting.rows()),
                [1, 2],
                "edge every heartbeat of the store file waits once: the record a call moved \
                 is the heartbeat before it"
            );
            let (center, filed) = file(center);
            let filed = filed?;
            assert_eq!(
                (filed.rows, filed.already),
                (2, 0),
                "edge the two heartbeats are filed, each once"
            );
            drop(center);
            let center = open(dir.path(), 120)?;
            let (center, filed) = file(center);
            let filed = filed?;
            assert_eq!(
                (filed.rows, filed.files, filed.already > 0),
                (0, 0, true),
                "edge a second start files no row twice"
            );
            assert_eq!(filed_counts(&center)?, [2, 1], "edge two rows are held");
            Ok(())
        }

        #[test]
        fn success_heartbeat_days_past_the_retention_hours_are_removed() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?, call(2)?])?;
            center.file_calls_here()?;
            let (center, filed) = file(center);
            filed?;
            let now = t("2026-11-11T12:00:00Z")?;
            let (shared, gate) = (parking_lot::Mutex::new(center), parking_lot::Mutex::new(()));
            expire_history(
                &shared,
                &gate,
                now + chrono::Duration::hours(83),
                90,
                15,
                72,
            );
            assert_eq!(
                filed_counts(&shared.lock())?,
                [1],
                "success 83 hours later the 11th still holds an hour within 72: the day stays"
            );
            expire_history(
                &shared,
                &gate,
                now + chrono::Duration::hours(84),
                90,
                15,
                72,
            );
            let center = shared.into_inner();
            assert_eq!(
                filed_counts(&center)?,
                Vec::<u64>::new(),
                "success once every hour of the day is past 72 hours, its heartbeats are removed"
            );
            let calls = center
                .history
                .list(crate::app::fleet_history::CLASS_CALLS, &Query::all())?;
            assert_eq!(
                calls.len(),
                1,
                "success the call record of that day stays: its retention is 90 days"
            );
            Ok(())
        }

        #[test]
        fn edge_a_start_lets_no_row_past_the_retention_wait() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            drop(center);
            // Four days later, with a retention of 72 hours.
            let center = open(dir.path(), 4 * 86_400)?;
            assert!(
                center.waiting.is_empty(),
                "edge a heartbeat of a member past the retention does not wait for a filing"
            );
            Ok(())
        }

        #[test]
        fn edge_a_record_without_a_heartbeat_does_not_wait() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[call(1)?])?;
            assert!(
                center.waiting.is_empty(),
                "edge a call record adds no heartbeat row"
            );
            drop(center);
            let center = open(dir.path(), 60)?;
            assert!(
                center.waiting.is_empty(),
                "edge and a start does not take the member's record for one"
            );
            Ok(())
        }

        #[test]
        fn edge_a_stop_between_a_rewrite_and_a_filing_loses_no_row() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut center = open(dir.path(), 0)?;
            take(&mut center, 1, &[beat(1)?])?;
            take(&mut center, 31, &[beat(2)?])?;
            // The upkeep rewrites the store file while the rows wait.
            let now = t("2026-11-11T12:01:00Z")?;
            apply_retention(&mut center, now, 72);
            drop(center);
            let center = open(dir.path(), 120)?;
            let (center, filed) = file(center);
            assert_eq!(
                filed?.rows, 2,
                "edge both rows are in the rewritten store file and are filed by the next start"
            );
            assert_eq!(filed_counts(&center)?, [2, 1], "edge each once");
            Ok(())
        }
    }
}

/// A filing of call records does not hold the center's lock while it
/// reads the intake and writes the history store: pushes, status
/// requests and questions are answered while a filing is stopped at a
/// [`FilingStep`] by the test.
#[cfg(all(test, feature = "fleet-store"))]
mod filing_lock_tests {
    use super::behavior_tests::{
        TestError, bearer, call, call_line, filed_positions, intake_ids, member, operator, state,
    };
    use super::*;
    use std::sync::mpsc;

    /// How long a request may take to be answered before a test says
    /// it was not: a bound on a failing run, not a wait of a passing
    /// one.
    const ANSWER: std::time::Duration = std::time::Duration::from_secs(60);

    /// A filing stopped by a test. Dropped, it lets the filing go on.
    struct Stopped {
        /// Says which step the filing reached.
        reached: mpsc::Receiver<FilingStep>,
        /// Lets the filing go on from the step it reached.
        go_on: mpsc::Sender<()>,
    }

    impl Stopped {
        /// Wait until the filing is stopped at a step, and return it.
        fn wait(&self) -> Result<FilingStep, TestError> {
            Ok(self.reached.recv_timeout(ANSWER)?)
        }

        /// Let the filing go on from the step it is stopped at.
        fn go_on(&self) -> Result<(), TestError> {
            Ok(self.go_on.send(())?)
        }
    }

    /// Have each filing of call records of `st` stop at every step in
    /// `at` until the test lets it go on.
    fn stop_filings(st: &CenterState, at: &'static [FilingStep]) -> Stopped {
        let (reach, reached) = mpsc::channel();
        let (go_on, gone_on) = mpsc::channel::<()>();
        let gone_on = parking_lot::Mutex::new(gone_on);
        st.center.lock().hook = Some(Arc::new(move |step| {
            if at.contains(&step) {
                let _ = reach.send(step);
                let _ = gone_on.lock().recv();
            }
        }));
        Stopped { reached, go_on }
    }

    /// A filing of the call records of `st` on a thread of its own.
    fn filing(
        st: &CenterState,
    ) -> std::thread::JoinHandle<Result<crate::app::fleet_history::Filed, String>> {
        let st = st.clone();
        std::thread::spawn(move || Center::file_calls(&st.center, &st.filing))
    }

    /// What `filing` returned.
    fn ended(
        filing: std::thread::JoinHandle<Result<crate::app::fleet_history::Filed, String>>,
    ) -> Result<crate::app::fleet_history::Filed, TestError> {
        Ok(filing.join().map_err(|_| "the filing panicked")??)
    }

    /// A runtime of `workers` threads that answer requests.
    fn runtime(workers: usize) -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
    }

    /// The answer to a request, when it comes.
    type Answered = mpsc::Receiver<Result<(u16, String), String>>;

    /// Send one request to the center of `st` on `rt`.
    fn ask(
        rt: &tokio::runtime::Runtime,
        st: &CenterState,
        method: &'static str,
        path: &'static str,
        auth: String,
        body: Vec<u8>,
    ) -> Answered {
        let (answer, answered) = mpsc::channel();
        let st = st.clone();
        rt.spawn(async move {
            let got = call(&st, method, path, Some(&auth), body)
                .await
                .map_err(|e| e.to_string());
            let _ = answer.send(got);
        });
        answered
    }

    /// The answer to a request, or an error when none came in time.
    fn answer(answered: &Answered, what: &str) -> Result<(u16, String), TestError> {
        match answered.recv_timeout(ANSWER) {
            Ok(got) => Ok(got?),
            Err(_) => Err(format!("{what} was not answered while the filing was stopped").into()),
        }
    }

    /// The body of a push of the call records `from` to `to`.
    fn calls_body(from: u64, to: u64) -> Result<Vec<u8>, TestError> {
        let mut body = String::new();
        for seq in from..=to {
            body.push_str(&call_line(
                "s",
                seq,
                &Utc::now().to_rfc3339(),
                &format!("call-{seq}@example.com"),
            )?);
            body.push('\n');
        }
        Ok(body.into_bytes())
    }

    /// Push the call records `from` to `to` of member `edge-a` to the
    /// center of `st` on `rt`.
    fn push(
        rt: &tokio::runtime::Runtime,
        st: &CenterState,
        from: u64,
        to: u64,
    ) -> Result<Answered, TestError> {
        Ok(ask(
            rt,
            st,
            "POST",
            "/v1/fleet/ingest",
            bearer(&member("edge-a")),
            calls_body(from, to)?,
        ))
    }

    /// A center in `dir/sub` that took the call records 1 to 3, on a
    /// runtime of two threads.
    fn with_three(dir: &Path) -> Result<(tokio::runtime::Runtime, CenterState), TestError> {
        let sub = dir.join("sub");
        std::fs::create_dir(&sub)?;
        let rt = runtime(2)?;
        let st = state(&sub, 0)?;
        let pushed = answer(&push(&rt, &st, 1, 3)?, "the first push")?;
        assert_eq!(pushed.0, 200, "the first push is taken: {}", pushed.1);
        Ok((rt, st))
    }

    /// The positions of every call record the history store of `st`
    /// holds, oldest first.
    fn filed(st: &CenterState) -> Result<Vec<u64>, TestError> {
        let mut positions = filed_positions(&st.center.lock())?;
        positions.reverse();
        Ok(positions)
    }

    #[test]
    fn success_a_push_is_answered_while_a_filing_is_stopped() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let filing = filing(&st);
        assert_eq!(
            stopped.wait()?,
            FilingStep::Taken,
            "success the filing is stopped"
        );
        let pushed = answer(&push(&rt, &st, 4, 5)?, "a push")?;
        assert_eq!(
            pushed.0, 200,
            "success a push is answered while a filing is stopped: {}",
            pushed.1
        );
        assert_eq!(
            st.center.lock().intake.records(),
            5,
            "success the intake holds five"
        );
        stopped.go_on()?;
        assert_eq!(
            ended(filing)?.rows,
            3,
            "success the filing files its three records"
        );
        assert_eq!(
            st.center.lock().intake.records(),
            2,
            "success the later two stay"
        );
        Ok(())
    }

    #[test]
    fn success_a_status_request_is_answered_while_a_filing_is_stopped() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let filing = filing(&st);
        stopped.wait()?;
        let asked = ask(
            &rt,
            &st,
            "GET",
            "/v1/fleet/members",
            operator(crate::auth::SCOPE_INVENTORY),
            Vec::new(),
        );
        let (status, body) = answer(&asked, "a status request")?;
        assert_eq!(status, 200, "success a status request is answered: {body}");
        let report: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            report["intake"]["call_records"], 3,
            "success a status request is answered while a filing is stopped: {body}"
        );
        stopped.go_on()?;
        ended(filing)?;
        Ok(())
    }

    #[test]
    fn success_more_status_requests_than_workers_are_answered_during_a_filing()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let filing = filing(&st);
        stopped.wait()?;
        // Sixteen requests on a runtime of two threads.
        let asked: Vec<Answered> = (0..16)
            .map(|_| {
                ask(
                    &rt,
                    &st,
                    "GET",
                    "/v1/fleet/members",
                    operator(crate::auth::SCOPE_INVENTORY),
                    Vec::new(),
                )
            })
            .collect();
        for (n, asked) in asked.iter().enumerate() {
            let (status, body) = answer(asked, "a status request")?;
            assert_eq!(
                status, 200,
                "success status request {n} of 16 is answered during a filing: {body}"
            );
        }
        stopped.go_on()?;
        ended(filing)?;
        Ok(())
    }

    #[test]
    fn success_a_question_is_answered_while_a_filing_is_stopped() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let filing = filing(&st);
        stopped.wait()?;
        let asked = ask(
            &rt,
            &st,
            "GET",
            "/v1/fleet/calls",
            operator(crate::auth::SCOPE_FULL),
            Vec::new(),
        );
        let (status, body) = answer(&asked, "a question")?;
        let got: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            (status, &got["count"]),
            (200, &serde_json::json!(3)),
            "success a question is answered while a filing is stopped: {body}"
        );
        stopped.go_on()?;
        ended(filing)?;
        Ok(())
    }

    #[test]
    fn success_the_centers_lock_is_free_at_each_step_of_a_filing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken, FilingStep::Written]);
        let filing = filing(&st);
        for step in [FilingStep::Taken, FilingStep::Written] {
            assert_eq!(stopped.wait()?, step, "success the filing reaches {step:?}");
            assert!(
                st.center.try_lock().is_some(),
                "success the center's lock is free at {step:?}"
            );
            assert!(
                st.filing.try_lock().is_none(),
                "success the filing gate is held at {step:?}"
            );
            stopped.go_on()?;
        }
        ended(filing)?;
        assert!(
            st.filing.try_lock().is_some(),
            "success the gate is free after the filing"
        );
        Ok(())
    }

    #[test]
    fn success_records_pushed_during_a_filing_are_filed_by_the_next() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let first = filing(&st);
        stopped.wait()?;
        assert_eq!(
            answer(&push(&rt, &st, 4, 5)?, "a push")?.0,
            200,
            "success pushed"
        );
        stopped.go_on()?;
        assert_eq!(
            ended(first)?.rows,
            3,
            "success the first filing files three"
        );
        st.center.lock().hook = None;
        let next = Center::file_calls(&st.center, &st.filing)?;
        assert_eq!(
            (next.rows, next.already),
            (2, 0),
            "success the next files the two"
        );
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3, 4, 5],
            "success records pushed during a filing are filed by the next"
        );
        assert_eq!(
            st.center.lock().intake.records(),
            0,
            "success the intake is empty"
        );
        Ok(())
    }

    #[test]
    fn success_a_push_after_the_files_are_written_stays_in_the_intake() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Written]);
        let filing = filing(&st);
        assert_eq!(
            stopped.wait()?,
            FilingStep::Written,
            "success the files are written"
        );
        assert_eq!(
            answer(&push(&rt, &st, 4, 4)?, "a push")?.0,
            200,
            "success pushed"
        );
        stopped.go_on()?;
        assert_eq!(ended(filing)?.rows, 3, "success three were filed");
        assert_eq!(
            intake_ids(&dir.path().join("sub"))?,
            vec!["call-4@example.com"],
            "success a push after the files are written stays in the intake"
        );
        Ok(())
    }

    #[test]
    fn success_a_filing_counts_what_it_filed() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let filed = Center::file_calls(&st.center, &st.filing)?;
        assert_eq!(
            (filed.files, filed.rows, filed.already),
            (1, 3, 0),
            "success three rows"
        );
        let center = st.center.lock();
        assert_eq!(
            (
                center.filing.files_written,
                center.filing.rows_filed,
                center.filing.failed
            ),
            (1, 3, 0),
            "success a filing counts what it filed"
        );
        Ok(())
    }

    #[test]
    fn success_an_upkeep_pass_files_the_call_records() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let due = Due {
            filing: true,
            retention: true,
        };
        let silent = upkeep_pass(&st, Utc::now(), BTreeSet::new(), due);
        assert!(silent.is_empty(), "success no member is silent");
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3],
            "success an upkeep pass files the call records"
        );
        assert_eq!(
            st.center.lock().intake.records(),
            0,
            "success the intake is empty"
        );
        Ok(())
    }

    #[test]
    fn success_an_upkeep_pass_is_stopped_with_the_centers_lock_free() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let pass = {
            let st = st.clone();
            std::thread::spawn(move || {
                let due = Due {
                    filing: true,
                    retention: true,
                };
                upkeep_pass(&st, Utc::now(), BTreeSet::new(), due)
            })
        };
        stopped.wait()?;
        assert_eq!(
            answer(&push(&rt, &st, 4, 4)?, "a push")?.0,
            200,
            "success a push is answered while an upkeep pass files"
        );
        stopped.go_on()?;
        pass.join().map_err(|_| "the pass panicked")?;
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3],
            "success the pass filed the three"
        );
        Ok(())
    }

    #[test]
    fn success_a_question_between_the_write_and_the_end_shows_each_record_once()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Written]);
        let filing = filing(&st);
        stopped.wait()?;
        let asked = ask(
            &rt,
            &st,
            "GET",
            "/v1/fleet/calls",
            operator(crate::auth::SCOPE_FULL),
            Vec::new(),
        );
        let (status, body) = answer(&asked, "a question")?;
        let got: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            (status, &got["count"]),
            (200, &serde_json::json!(3)),
            "success a question between the write and the end shows each record once: {body}"
        );
        stopped.go_on()?;
        ended(filing)?;
        Ok(())
    }

    #[test]
    fn success_a_stop_of_the_center_files_what_a_filing_left() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        Center::file_calls(&st.center, &st.filing)?;
        assert_eq!(
            answer(&push(&rt, &st, 4, 4)?, "a push")?.0,
            200,
            "success pushed"
        );
        rewrite_on_exit(&st);
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3, 4],
            "success a stop of the center files what a filing left"
        );
        Ok(())
    }

    #[test]
    fn failure_a_filing_that_cannot_write_counts_and_leaves_the_records() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let class = st.center.lock().history.dir().join("calls");
        std::fs::write(&class, b"in the way")?;
        let got = Center::file_calls(&st.center, &st.filing);
        assert!(got.is_err(), "failure the filing fails: {got:?}");
        let held = st.center.lock().intake.records();
        assert_eq!(
            (held, st.center.lock().filing.failed),
            (3, 1),
            "failure a filing that cannot write counts and leaves the records"
        );
        std::fs::remove_file(&class)?;
        assert_eq!(
            Center::file_calls(&st.center, &st.filing)?.rows,
            3,
            "failure the next filing files them"
        );
        Ok(())
    }

    #[test]
    fn failure_an_intake_that_cannot_be_written_again_keeps_its_records() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let (sub, moved) = (dir.path().join("sub"), dir.path().join("moved"));
        {
            let (sub, moved) = (sub.clone(), moved.clone());
            st.center.lock().hook = Some(Arc::new(move |step| {
                if step == FilingStep::Written {
                    // The files are written; the intake's directory
                    // goes away before the intake is written again.
                    let _ = std::fs::rename(&sub, &moved);
                }
            }));
        }
        let got = Center::file_calls(&st.center, &st.filing);
        assert!(
            got.as_ref().is_err_and(|e| e.starts_with("the intake '")),
            "failure the filing fails at the intake: {got:?}"
        );
        let held = st.center.lock().intake.records();
        assert_eq!(
            (held, st.center.lock().filing.failed),
            (3, 1),
            "failure an intake that cannot be written again keeps its records"
        );
        std::fs::rename(&moved, &sub)?;
        st.center.lock().hook = None;
        let next = Center::file_calls(&st.center, &st.filing)?;
        assert_eq!(
            (next.rows, next.already),
            (0, 3),
            "failure the next filing files nothing twice"
        );
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3],
            "failure the store holds each record once"
        );
        assert_eq!(
            st.center.lock().intake.records(),
            0,
            "failure and the intake is empty"
        );
        Ok(())
    }

    #[test]
    fn failure_a_stop_between_the_write_and_the_end_files_nothing_twice() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let taken = st
            .center
            .lock()
            .take_calls()
            .ok_or("no records were taken")?;
        let written = taken.write()?;
        assert_eq!(written.filed.rows, 3, "failure the files are written");
        // The center stops here: the intake was not told.
        drop(st);
        drop(rt);
        let st = state(&dir.path().join("sub"), 0)?;
        assert_eq!(
            st.center.lock().intake.records(),
            3,
            "failure the intake holds them"
        );
        let next = Center::file_calls(&st.center, &st.filing)?;
        assert_eq!(
            (next.rows, next.already),
            (0, 3),
            "failure a stop between the write and the end files nothing twice"
        );
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3],
            "failure the store holds each record once"
        );
        Ok(())
    }

    #[test]
    fn failure_records_pushed_during_a_filing_that_fails_are_kept() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let filing = filing(&st);
        stopped.wait()?;
        assert_eq!(
            answer(&push(&rt, &st, 4, 5)?, "a push")?.0,
            200,
            "failure pushed"
        );
        let class = st.center.lock().history.dir().join("calls");
        std::fs::write(&class, b"in the way")?;
        stopped.go_on()?;
        assert!(ended(filing).is_err(), "failure the filing fails");
        assert_eq!(
            st.center.lock().intake.records(),
            5,
            "failure all five are held"
        );
        std::fs::remove_file(&class)?;
        st.center.lock().hook = None;
        assert_eq!(
            Center::file_calls(&st.center, &st.filing)?.rows,
            5,
            "failure records pushed during a filing that fails are kept"
        );
        Ok(())
    }

    #[test]
    fn failure_a_filing_whose_intake_is_away_is_counted() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let intake = crate::app::fleet_intake::path_for(&dir.path().join("sub/center.store"));
        std::fs::remove_file(&intake)?;
        let got = Center::file_calls(&st.center, &st.filing);
        assert!(
            got.as_ref().is_err_and(|e| e.starts_with("the intake '")),
            "failure the filing names the intake: {got:?}"
        );
        assert_eq!(
            st.center.lock().filing.failed,
            1,
            "failure a filing whose intake is away is counted"
        );
        Ok(())
    }

    #[test]
    fn failure_a_question_says_503_when_the_intake_is_away() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let intake = crate::app::fleet_intake::path_for(&dir.path().join("sub/center.store"));
        std::fs::remove_file(&intake)?;
        let asked = ask(
            &rt,
            &st,
            "GET",
            "/v1/fleet/calls",
            operator(crate::auth::SCOPE_FULL),
            Vec::new(),
        );
        let (status, body) = answer(&asked, "a question")?;
        assert_eq!(
            status, 503,
            "failure a question says 503 when the intake is away: {body}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_question_says_503_when_a_waiting_record_was_changed() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let intake = crate::app::fleet_intake::path_for(&dir.path().join("sub/center.store"));
        let mut bytes = std::fs::read(&intake)?;
        let at = bytes.len().saturating_sub(40);
        bytes[at] ^= 0x01;
        std::fs::write(&intake, bytes)?;
        let asked = ask(
            &rt,
            &st,
            "GET",
            "/v1/fleet/calls",
            operator(crate::auth::SCOPE_FULL),
            Vec::new(),
        );
        let (status, body) = answer(&asked, "a question")?;
        assert_eq!(
            status, 503,
            "failure a question says 503 when a waiting record was changed: {body}"
        );
        assert!(
            !body.contains("center.store"),
            "failure the answer names no file: {body}"
        );
        Ok(())
    }

    #[test]
    fn failure_a_changed_intake_fails_the_filing_and_is_left() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let intake = crate::app::fleet_intake::path_for(&dir.path().join("sub/center.store"));
        let mut bytes = std::fs::read(&intake)?;
        let at = bytes.len().saturating_sub(40);
        bytes[at] ^= 0x01;
        std::fs::write(&intake, &bytes)?;
        let got = Center::file_calls(&st.center, &st.filing);
        assert!(
            got.as_ref().is_err_and(|e| e.contains("sealed layer")),
            "failure a changed intake fails the filing: {got:?}"
        );
        assert_eq!(
            std::fs::read(&intake)?,
            bytes,
            "failure and is left as it was"
        );
        assert!(filed(&st)?.is_empty(), "failure nothing was filed");
        Ok(())
    }

    #[test]
    fn edge_a_filing_of_an_empty_intake_takes_no_step() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let steps = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&steps);
        st.center.lock().hook = Some(Arc::new(move |_| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
        let filed = Center::file_calls(&st.center, &st.filing)?;
        assert_eq!((filed.files, filed.rows), (0, 0), "edge nothing is filed");
        assert_eq!(
            steps.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "edge a filing of an empty intake takes no step"
        );
        Ok(())
    }

    #[test]
    fn edge_a_filing_takes_each_step_once_in_order() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let steps = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen = Arc::clone(&steps);
        st.center.lock().hook = Some(Arc::new(move |step| seen.lock().push(step)));
        Center::file_calls(&st.center, &st.filing)?;
        assert_eq!(
            *steps.lock(),
            vec![FilingStep::Taken, FilingStep::Written],
            "edge a filing takes each step once in order"
        );
        Ok(())
    }

    #[test]
    fn edge_an_upkeep_pass_with_nothing_due_files_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        upkeep_pass(&st, Utc::now(), BTreeSet::new(), Due::default());
        assert_eq!(
            st.center.lock().intake.records(),
            3,
            "edge an upkeep pass with nothing due files nothing"
        );
        assert!(
            filed(&st)?.is_empty(),
            "edge the history store holds no record"
        );
        Ok(())
    }

    #[test]
    fn edge_pushes_at_both_steps_of_a_filing_are_each_filed_once() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken, FilingStep::Written]);
        let first = filing(&st);
        stopped.wait()?;
        assert_eq!(
            answer(&push(&rt, &st, 4, 5)?, "a push")?.0,
            200,
            "edge pushed at taken"
        );
        stopped.go_on()?;
        stopped.wait()?;
        assert_eq!(
            answer(&push(&rt, &st, 6, 7)?, "a push")?.0,
            200,
            "edge pushed at written"
        );
        stopped.go_on()?;
        assert_eq!(ended(first)?.rows, 3, "edge the first filing files three");
        st.center.lock().hook = None;
        let next = Center::file_calls(&st.center, &st.filing)?;
        assert_eq!(
            (next.rows, next.already),
            (4, 0),
            "edge the next files the four"
        );
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3, 4, 5, 6, 7],
            "edge pushes at both steps of a filing are each filed once"
        );
        Ok(())
    }

    #[test]
    fn edge_a_replayed_push_during_a_filing_is_a_duplicate() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let filing = filing(&st);
        stopped.wait()?;
        let (status, body) = answer(&push(&rt, &st, 1, 3)?, "a replayed push")?;
        let got: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            (status, &got["duplicate"], &got["calls"]),
            (200, &serde_json::json!(3), &serde_json::json!(0)),
            "edge a replayed push during a filing is a duplicate: {body}"
        );
        stopped.go_on()?;
        ended(filing)?;
        assert_eq!(
            st.center.lock().intake.records(),
            0,
            "edge the intake is empty"
        );
        Ok(())
    }

    #[test]
    fn edge_a_filing_started_while_another_is_stopped_runs_after_it() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Taken]);
        let first = filing(&st);
        stopped.wait()?;
        assert_eq!(
            answer(&push(&rt, &st, 4, 4)?, "a push")?.0,
            200,
            "edge pushed"
        );
        let second = filing(&st);
        stopped.go_on()?;
        // The second filing stops at the same step, after the first
        // ended: the gate lets one run at a time.
        stopped.wait()?;
        assert!(
            first.is_finished() || st.filing.try_lock().is_none(),
            "edge one at a time"
        );
        stopped.go_on()?;
        let (first, second) = (ended(first)?, ended(second)?);
        assert_eq!(
            (first.rows, second.rows, second.already),
            (3, 1, 0),
            "edge a filing started while another is stopped runs after it"
        );
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3, 4],
            "edge each record is filed once"
        );
        Ok(())
    }

    #[test]
    fn edge_a_status_request_between_the_write_and_the_end_counts_the_intake()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Written]);
        let filing = filing(&st);
        stopped.wait()?;
        let asked = ask(
            &rt,
            &st,
            "GET",
            "/v1/fleet/members",
            operator(crate::auth::SCOPE_INVENTORY),
            Vec::new(),
        );
        let (_, body) = answer(&asked, "a status request")?;
        let report: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            (
                &report["intake"]["call_records"],
                &report["history"]["rows_filed"]
            ),
            (&serde_json::json!(3), &serde_json::json!(0)),
            "edge a status request between the write and the end counts the intake: {body}"
        );
        stopped.go_on()?;
        ended(filing)?;
        Ok(())
    }

    #[test]
    fn edge_retention_waits_for_a_filing_and_the_lock_stays_free() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let stopped = stop_filings(&st, &[FilingStep::Written]);
        let filing = filing(&st);
        stopped.wait()?;
        let retention = {
            let st = st.clone();
            std::thread::spawn(move || {
                expire_history(&st.center, &st.filing, Utc::now(), 90, 15, 72);
            })
        };
        assert!(
            st.center.try_lock().is_some(),
            "edge the center's lock is free while retention waits for a filing"
        );
        stopped.go_on()?;
        ended(filing)?;
        retention.join().map_err(|_| "retention panicked")?;
        assert_eq!(
            filed(&st)?,
            vec![1, 2, 3],
            "edge retention removed no new record"
        );
        Ok(())
    }

    #[test]
    fn edge_retention_does_not_run_while_the_filing_gate_is_held() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (_rt, st) = with_three(dir.path())?;
        let (done, was_done) = mpsc::channel();
        let gate = st.filing.lock();
        let retention = {
            let st = st.clone();
            std::thread::spawn(move || {
                expire_history(&st.center, &st.filing, Utc::now(), 90, 15, 72);
                let _ = done.send(());
            })
        };
        // A pass that took no gate ends at once and says so here. A pass
        // that waits for the gate says nothing, however long this waits.
        assert!(
            was_done
                .recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "edge retention does not run while the filing gate is held"
        );
        drop(gate);
        retention.join().map_err(|_| "retention panicked")?;
        assert!(
            was_done.try_recv().is_ok(),
            "edge it runs once the gate is free"
        );
        Ok(())
    }

    #[test]
    fn edge_the_end_of_a_filing_does_not_read_the_intake_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (rt, st) = with_three(dir.path())?;
        let intake = crate::app::fleet_intake::path_for(&dir.path().join("sub/center.store"));
        let (reach, reached) = mpsc::channel();
        let (go_on, gone_on) = mpsc::channel::<()>();
        let gone_on = parking_lot::Mutex::new(gone_on);
        let file = intake.clone();
        st.center.lock().hook = Some(Arc::new(move |step| match step {
            FilingStep::Taken => {
                let _ = reach.send(());
                let _ = gone_on.lock().recv();
            }
            FilingStep::Written => {
                // The intake file can no longer be read whole.
                if let Ok(mut bytes) = std::fs::read(&file) {
                    let at = bytes.len().saturating_sub(40);
                    bytes[at] ^= 0x01;
                    let _ = std::fs::write(&file, bytes);
                }
            }
        }));
        let filing = filing(&st);
        reached.recv_timeout(ANSWER)?;
        assert_eq!(
            answer(&push(&rt, &st, 4, 4)?, "a push")?.0,
            200,
            "edge pushed"
        );
        go_on.send(())?;
        assert_eq!(
            ended(filing)?.rows,
            3,
            "edge the end of a filing does not read the intake file"
        );
        assert_eq!(
            intake_ids(&dir.path().join("sub"))?,
            vec!["call-4@example.com"],
            "edge the intake is written again with the record that arrived"
        );
        Ok(())
    }
}

/// The start of a center while it rebuilds its member registry: every
/// request is answered `503` with `Retry-After` and the cause, a stop ends
/// the rebuild through the handler, and a stop after it waits for the
/// start's filing and rewrites the store.
#[cfg(test)]
mod rebuild_window_tests {
    use super::behavior_tests::{TestError, bearer, member, operator, state};
    use super::*;
    use std::sync::OnceLock;
    use tower::ServiceExt as _;

    /// How long a test waits for an answer or an exit before it fails: a
    /// bound on a failing run, not a wait of a passing one.
    const BOUND: std::time::Duration = std::time::Duration::from_secs(60);

    /// The routes of a center that has not opened yet.
    fn empty() -> (Arc<OnceLock<axum::Router>>, axum::Router) {
        let slot = Arc::new(OnceLock::new());
        let front = front_router(Arc::clone(&slot));
        (slot, front)
    }

    /// One request through `front`: status, `Retry-After`, content type and
    /// body.
    async fn ask(
        front: &axum::Router,
        method: &str,
        path: &str,
        auth: Option<&str>,
    ) -> Result<(u16, Option<String>, Option<String>, String), TestError> {
        let mut req = axum::http::Request::builder().method(method).uri(path);
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        let mut req = req.body(axum::body::Body::empty())?;
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40000,
            ))));
        let resp = front.clone().oneshot(req).await?;
        let header = |name: axum::http::HeaderName| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let retry = header(axum::http::header::RETRY_AFTER);
        let kind = header(axum::http::header::CONTENT_TYPE);
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await?;
        Ok((
            status,
            retry,
            kind,
            String::from_utf8_lossy(&bytes).into_owned(),
        ))
    }

    /// A listener on a port of loopback the system picks, kept open.
    fn listener() -> Result<(crate::output::api::ApiListener, String), TestError> {
        let verifier = crate::auth::TokenVerifier::new(crate::auth::VerifierConfig {
            signing_keys: vec![b"fleet-rebuild-window".to_vec()],
            static_keys: Vec::new(),
            revoked_file: None,
            audience: crate::auth::AUDIENCE_API.to_string(),
        });
        let listener = crate::output::api::prepare_listener(
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            &verifier,
            &crate::output::api::ApiServerConfig::default(),
        )?;
        let addr = listener.local_addr()?.to_string();
        Ok((listener, addr))
    }

    /// One HTTP exchange with a server on `addr`: status, the head and the
    /// body.
    async fn exchange(
        addr: &str,
        path: &str,
        auth: &str,
    ) -> Result<(u16, String, String), TestError> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut s = tokio::time::timeout(BOUND, tokio::net::TcpStream::connect(addr)).await??;
        let ask = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: {auth}\r\nConnection: \
             close\r\n\r\n"
        );
        s.write_all(ask.as_bytes()).await?;
        let mut raw = Vec::new();
        tokio::time::timeout(BOUND, s.read_to_end(&mut raw)).await??;
        let raw = String::from_utf8(raw)?;
        let (head, body) = raw.split_once("\r\n\r\n").ok_or("an HTTP answer")?;
        let status = head.split_whitespace().nth(1).ok_or("a status")?.parse()?;
        Ok((status, head.to_string(), body.to_string()))
    }

    /// A start a test holds: it says when it began, and waits for the test
    /// to let it end with the answer the test gives.
    struct HeldStart {
        /// Says the start began.
        began: std::sync::mpsc::Receiver<()>,
        /// Ends the start with this answer.
        end: std::sync::mpsc::Sender<Result<Option<CenterState>, String>>,
    }

    /// An open for [`serve_through_the_rebuild`] held by the test, and
    /// whether it saw a stop asked for. With `until_stopped` it first asks
    /// `stopped` until a stop is asked for, as the rebuild does between
    /// files (an error at [`BOUND`]); then it waits for the test's answer.
    fn held(until_stopped: bool) -> (HeldStart, Arc<std::sync::atomic::AtomicBool>, Open) {
        let (began_tx, began) = std::sync::mpsc::channel();
        let (end, end_rx) = std::sync::mpsc::channel();
        let saw_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw = Arc::clone(&saw_stop);
        let open = move |stopped: &dyn Fn() -> bool| {
            let _ = began_tx.send(());
            if until_stopped {
                let deadline = std::time::Instant::now() + BOUND;
                while !stopped() {
                    if std::time::Instant::now() > deadline {
                        return Err("no stop reached the start".to_string());
                    }
                    std::thread::yield_now();
                }
            }
            saw.store(stopped(), std::sync::atomic::Ordering::SeqCst);
            end_rx
                .recv_timeout(BOUND)
                .map_err(|e| format!("the test did not end the start: {e}"))?
        };
        (HeldStart { began, end }, saw_stop, Box::new(open))
    }

    /// The open [`serve_through_the_rebuild`] is given.
    type Open = Box<dyn FnOnce(&dyn Fn() -> bool) -> Result<Option<CenterState>, String> + Send>;

    /// A stop a test asks for, and the future the center waits on.
    fn stop() -> (
        tokio::sync::oneshot::Sender<()>,
        impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        (tx, async move {
            let _ = rx.await;
        })
    }

    /// Wait in a blocking thread for the held start to begin.
    async fn began(start: HeldStart) -> Result<HeldStart, TestError> {
        Ok(
            tokio::task::spawn_blocking(move || start.began.recv_timeout(BOUND).map(|()| start))
                .await??,
        )
    }

    // ── SUCCESS ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn success_before_the_center_opens_a_request_is_answered_503_with_retry_after()
    -> Result<(), TestError> {
        let (_slot, front) = empty();
        let tok = operator(crate::auth::SCOPE_INVENTORY);
        let (status, retry, _, _) = ask(&front, "GET", "/v1/fleet/members", Some(&tok)).await?;
        assert_eq!(
            (status, retry.as_deref()),
            (503, Some("5")),
            "success 503 with Retry-After of five seconds"
        );
        Ok(())
    }

    #[tokio::test]
    async fn success_the_503_is_a_problem_naming_the_rebuild() -> Result<(), TestError> {
        let (_slot, front) = empty();
        let (_, _, kind, body) = ask(&front, "POST", "/v1/fleet/ingest", None).await?;
        let body: serde_json::Value = serde_json::from_str(&body)?;
        assert_eq!(
            kind.as_deref(),
            Some("application/problem+json"),
            "success a problem body"
        );
        assert_eq!(
            (
                body["type"].as_str(),
                body["status"].as_u64(),
                body["detail"].as_str()
            ),
            (
                Some("https://sipnab.com/problems/unavailable"),
                Some(503),
                Some(REBUILDING)
            ),
            "success its kind, status and cause: {body}"
        );
        assert_eq!(
            REBUILDING,
            if HAS_HISTORY_STORE {
                "the center is rebuilding its member list from the history store"
            } else {
                "the center is opening its store"
            },
            "success the cause in the user's words"
        );
        Ok(())
    }

    #[tokio::test]
    async fn success_every_method_and_path_is_answered_503_while_the_center_opens()
    -> Result<(), TestError> {
        let (_slot, front) = empty();
        let paths = [
            "/v1/fleet/ingest",
            "/v1/fleet/members",
            "/v1/fleet/members/edge-a/history",
            "/v1/fleet/calls?member=edge-a",
            "/",
            "/no/such/route",
        ];
        for method in ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            for path in paths {
                let (status, retry, _, _) = ask(&front, method, path, None).await?;
                assert_eq!(
                    (status, retry.as_deref()),
                    (503, Some("5")),
                    "success {method} {path} is answered 503 with Retry-After"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn success_once_the_center_is_open_its_routes_answer() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (slot, front) = empty();
        slot.set(router(state(dir.path(), 100)?))
            .map_err(|_| "the slot was empty")?;
        let tok = operator(crate::auth::SCOPE_INVENTORY);
        let (status, retry, _, body) = ask(&front, "GET", "/v1/fleet/members", Some(&tok)).await?;
        assert_eq!(
            (status, retry),
            (200, None),
            "success the members route answers, without Retry-After: {body}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn success_a_request_during_the_rebuild_is_answered_503_on_the_listener()
    -> Result<(), TestError> {
        let (listener, addr) = listener()?;
        let (slot, front) = empty();
        let (start, _saw, open) = held(false);
        let (stop_tx, stop) = stop();
        let served = tokio::spawn(serve_through_the_rebuild(
            listener,
            front,
            slot,
            stop,
            open,
            "serving".to_string(),
        ));
        let start = began(start).await?;
        let (status, head, body) = exchange(&addr, "/v1/fleet/members", "Bearer x").await?;
        assert_eq!(
            status, 503,
            "success 503 during the rebuild: {head}\n{body}"
        );
        assert!(
            head.lines()
                .any(|l| l.eq_ignore_ascii_case("retry-after: 5")),
            "success with Retry-After: {head}"
        );
        assert!(
            body.contains(REBUILDING),
            "success and the cause in the body: {body}"
        );
        start.end.send(Ok(None))?;
        let _ = stop_tx.send(());
        let code = tokio::time::timeout(BOUND, served).await??;
        assert_eq!(code, 0, "success and the center ends");
        Ok(())
    }

    #[tokio::test]
    async fn success_a_stop_during_the_rebuild_is_seen_by_it_and_exits_0() -> Result<(), TestError>
    {
        let (listener, _addr) = listener()?;
        let (slot, front) = empty();
        let (start, saw_stop, open) = held(true);
        let (stop_tx, stop) = stop();
        let served = tokio::spawn(serve_through_the_rebuild(
            listener,
            front,
            slot,
            stop,
            open,
            "serving".to_string(),
        ));
        let start = began(start).await?;
        stop_tx.send(()).map_err(|()| "the center took no stop")?;
        // The start asks between files until it sees the stop, then ends
        // as a stopped rebuild does: with no center.
        start.end.send(Ok(None))?;
        let code = tokio::time::timeout(BOUND, served).await??;
        assert_eq!(code, 0, "success a stop during the rebuild exits 0");
        assert!(
            saw_stop.load(std::sync::atomic::Ordering::SeqCst),
            "success and the rebuild was told to stop"
        );
        Ok(())
    }

    #[tokio::test]
    async fn success_after_the_rebuild_the_routes_answer_and_a_stop_rewrites_the_store()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (listener, addr) = listener()?;
        let (slot, front) = empty();
        let (start, _saw, open) = held(false);
        let (stop_tx, stop) = stop();
        let served = tokio::spawn(serve_through_the_rebuild(
            listener,
            front,
            slot,
            stop,
            open,
            "serving".to_string(),
        ));
        let start = began(start).await?;
        let st = state(dir.path(), 100)?;
        let store = dir.path().join("center.store");
        let before = std::fs::read(&store)?;
        start.end.send(Ok(Some(st)))?;
        let tok = operator(crate::auth::SCOPE_INVENTORY);
        let deadline = std::time::Instant::now() + BOUND;
        let answered = loop {
            let (status, _, body) = exchange(&addr, "/v1/fleet/members", &tok).await?;
            if status != 503 || std::time::Instant::now() > deadline {
                break (status, body);
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(answered.0, 200, "success the routes answer: {}", answered.1);
        stop_tx.send(()).map_err(|()| "the center took no stop")?;
        let code = tokio::time::timeout(BOUND, served).await??;
        assert_eq!(code, 0, "success a stop exits 0");
        assert_ne!(
            std::fs::read(&store)?,
            before,
            "success the store is rewritten on the way out"
        );
        Ok(())
    }

    // ── FAILURE ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn failure_once_open_a_request_without_a_token_is_401_not_503() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (slot, front) = empty();
        slot.set(router(state(dir.path(), 100)?))
            .map_err(|_| "the slot was empty")?;
        let (status, retry, _, _) = ask(&front, "GET", "/v1/fleet/members", None).await?;
        assert_eq!(
            (status, retry),
            (401, None),
            "failure the route's own refusal, not the rebuild's"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failure_once_open_an_unknown_path_is_404_not_503() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (slot, front) = empty();
        slot.set(router(state(dir.path(), 100)?))
            .map_err(|_| "the slot was empty")?;
        let (status, retry, _, _) = ask(&front, "GET", "/no/such/route", None).await?;
        assert_eq!(
            (status, retry),
            (404, None),
            "failure an unknown path is the router's 404"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failure_a_start_refused_during_the_rebuild_exits_2() -> Result<(), TestError> {
        let (listener, _addr) = listener()?;
        let (slot, front) = empty();
        let (start, _saw, open) = held(false);
        let (_stop_tx, stop) = stop();
        let served = tokio::spawn(serve_through_the_rebuild(
            listener,
            front,
            slot,
            stop,
            open,
            "serving".to_string(),
        ));
        let start = began(start).await?;
        start
            .end
            .send(Err("--store 'center.store': refused".to_string()))?;
        let code = tokio::time::timeout(BOUND, served).await??;
        assert_eq!(code, 2, "failure a refused start exits 2");
        Ok(())
    }

    #[tokio::test]
    async fn failure_a_start_that_panics_exits_2() -> Result<(), TestError> {
        let (listener, _addr) = listener()?;
        let (slot, front) = empty();
        let (_stop_tx, stop) = stop();
        let open = |_: &dyn Fn() -> bool| -> Result<Option<CenterState>, String> {
            panic!("a start that panics, by the test")
        };
        let code = tokio::time::timeout(
            BOUND,
            serve_through_the_rebuild(listener, front, slot, stop, open, "serving".to_string()),
        )
        .await?;
        assert_eq!(code, 2, "failure a start that panics exits 2");
        Ok(())
    }

    // ── EDGE ────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn edge_a_stop_while_the_start_files_waits_for_it_then_rewrites() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let (listener, _addr) = listener()?;
        let (slot, front) = empty();
        let (start, saw_stop, open) = held(true);
        let (stop_tx, stop) = stop();
        let served = tokio::spawn(serve_through_the_rebuild(
            listener,
            front,
            slot,
            stop,
            open,
            "serving".to_string(),
        ));
        let start = began(start).await?;
        stop_tx.send(()).map_err(|()| "the center took no stop")?;
        // The start sees the stop; its rebuild had ended, so what is left of
        // it (the filing) runs on, and the center does not end before it.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(
            !served.is_finished(),
            "edge the center waits for the start it began"
        );
        let st = state(dir.path(), 100)?;
        let store = dir.path().join("center.store");
        let before = std::fs::read(&store)?;
        start.end.send(Ok(Some(st)))?;
        let code = tokio::time::timeout(BOUND, served).await??;
        assert_eq!(code, 0, "edge a stop exits 0");
        assert!(
            saw_stop.load(std::sync::atomic::Ordering::SeqCst),
            "edge the start was told of the stop"
        );
        assert_ne!(
            std::fs::read(&store)?,
            before,
            "edge and the store is rewritten once the start has ended"
        );
        Ok(())
    }

    #[tokio::test]
    async fn edge_a_query_and_a_trailing_slash_are_answered_503_too() -> Result<(), TestError> {
        let (_slot, front) = empty();
        let member_auth = bearer(&member("edge-a"));
        for path in ["/v1/fleet/members/", "/v1/fleet/calls?from=x&to=y", "//"] {
            let (status, _, _, body) = ask(&front, "GET", path, Some(&member_auth)).await?;
            assert_eq!(status, 503, "edge {path} is answered 503: {body}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn edge_the_retry_after_is_a_whole_number_of_seconds() -> Result<(), TestError> {
        let (_slot, front) = empty();
        let (_, retry, _, _) = ask(&front, "GET", "/", None).await?;
        let secs: u64 = retry.ok_or("a Retry-After")?.parse()?;
        assert!(
            (1..=60).contains(&secs),
            "edge between one second and a minute: {secs}"
        );
        assert_eq!(
            secs, RETRY_DURING_REBUILD_SECS,
            "edge and it is the constant"
        );
        Ok(())
    }

    /// The start itself, with the history store.
    #[cfg(feature = "fleet-store")]
    mod with_the_store {
        use super::*;

        /// 12:00 plus `secs` seconds on 2026-11-11.
        fn at(secs: i64) -> Result<DateTime<Utc>, TestError> {
            Ok(
                DateTime::parse_from_rfc3339("2026-11-11T12:00:00Z")?.with_timezone(&Utc)
                    + chrono::Duration::seconds(secs),
            )
        }

        /// The heartbeat `count` of `member`, received `secs` seconds after
        /// 12:00.
        fn beat(member: &str, secs: i64, count: u64) -> Result<MemberRecord, TestError> {
            Ok(MemberRecord {
                member: member.to_string(),
                received_at: at(secs)?,
                peer: "192.0.2.10".to_string(),
                heartbeats: count,
                cursor: Cursor {
                    stream: "s".to_string(),
                    seq: count,
                    sent_at: at(secs)?,
                },
                heartbeat_secs: 30,
                inventory: serde_json::json!({"host": "edge.example.com"}),
                call_records: 0,
                positions: crate::app::fleet_positions::Positions::default(),
                calls: None,
            })
        }

        /// A store in `dir` with no store file, and three files of
        /// heartbeats of edge-a and edge-b in its history.
        fn lost_store_file(dir: &Path) -> Result<PathBuf, TestError> {
            let store = dir.join("center.store");
            let history = crate::app::fleet_history::History::open(&store, test_keys(1))?;
            for filing in 0..3_u64 {
                let secs = i64::try_from(filing)? * 60;
                history.file(&[
                    beat("edge-a", secs, filing + 1)?,
                    beat("edge-b", secs + 1, filing + 1)?,
                ])?;
            }
            Ok(store)
        }

        /// The center of `store` opened at 13:00, asking `stopped`.
        fn open(
            store: &Path,
            stopped: &dyn Fn() -> bool,
        ) -> Result<Option<(Center, Vec<String>)>, TestError> {
            Ok(Center::open(
                store,
                test_keys(1),
                at(3600)?,
                (chrono::Duration::hours(72), chrono::Duration::hours(72)),
                crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
                stopped,
            )?)
        }

        /// The members the store file holds.
        fn stored(store: &Path) -> Result<Vec<String>, TestError> {
            let (_, records) = Store::open(store, test_keys(1))?;
            Ok(records.into_iter().map(|r| r.member).collect())
        }

        #[test]
        fn success_a_start_never_stopped_restores_the_members_of_the_history()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let store = lost_store_file(dir.path())?;
            let (center, _) = open(&store, &|| false)?.ok_or("a center")?;
            assert_eq!(
                center.filing.members_restored, 2,
                "success both members taken from the history"
            );
            drop(center);
            assert_eq!(
                stored(&store)?.len(),
                2,
                "success and written to the store file"
            );
            Ok(())
        }

        #[test]
        fn failure_a_start_stopped_during_the_rebuild_opens_no_center() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let store = lost_store_file(dir.path())?;
            assert!(
                open(&store, &|| true)?.is_none(),
                "failure a stopped start gives no center"
            );
            Ok(())
        }

        #[test]
        fn edge_a_stopped_start_writes_no_member_and_no_intake() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let store = lost_store_file(dir.path())?;
            let asked = std::cell::Cell::new(0_usize);
            let stopped = || {
                asked.set(asked.get() + 1);
                asked.get() > 1
            };
            assert!(open(&store, &stopped)?.is_none(), "edge stopped");
            assert_eq!(
                stored(&store)?,
                Vec::<String>::new(),
                "edge the store file holds what it held: no member"
            );
            assert!(
                !crate::app::fleet_intake::path_for(&store).exists(),
                "edge and no intake was written"
            );
            Ok(())
        }

        #[test]
        fn edge_a_stop_while_the_positions_are_moved_opens_no_center() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let store = lost_store_file(dir.path())?;
            let history = crate::app::fleet_history::History::open(&store, test_keys(1))?;
            history.file(&[crate::app::fleet_intake::IntakeRecord {
                kind: crate::app::fleet_intake::IntakeKind::Call,
                member: "edge-a".to_string(),
                received_at: at(300)?,
                stream: "s".to_string(),
                seq: 1,
                sent_at: at(300)?,
                selected_by: "failed".to_string(),
                call: serde_json::json!({"call_id": "call-1@example.com"}),
                keys: None,
            }])?;
            // Three heartbeat files are read; the stop is asked for at the
            // first file of call records.
            let asked = std::cell::Cell::new(0_usize);
            let stopped = || {
                asked.set(asked.get() + 1);
                asked.get() > 3
            };
            assert!(
                open(&store, &stopped)?.is_none(),
                "edge a stop at the call records ends the start too"
            );
            assert_eq!(
                asked.get(),
                4,
                "edge at the fourth ask, the first call file"
            );
            assert_eq!(
                stored(&store)?,
                Vec::<String>::new(),
                "edge and the store file holds no member"
            );
            Ok(())
        }

        #[test]
        fn edge_a_start_after_a_stopped_one_restores_as_a_first_one() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let store = lost_store_file(dir.path())?;
            assert!(
                open(&store, &|| true)?.is_none(),
                "edge the first is stopped"
            );
            let (center, _) = open(&store, &|| false)?.ok_or("a center")?;
            assert_eq!(
                center.filing.members_restored, 2,
                "edge the next start restores both members"
            );
            Ok(())
        }
    }
}

/// A rewritten store is durable only once its directory is synced: the
/// rename that publishes it can be lost by a crash until then.
#[cfg(all(test, unix))]
mod dir_sync_tests {
    use super::*;
    use crate::capture::atomic::unreadable::Unreadable;

    type TestError = Box<dyn std::error::Error>;

    /// A store rewritten into a directory the sync cannot open is an error,
    /// and the new store is at its name.
    #[test]
    fn a_store_rewrite_whose_directory_cannot_be_synced_fails() -> Result<(), TestError> {
        if !crate::test_prereq::not_root(crate::privilege::is_root()) {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let store = dir.path().join("store");
        std::fs::create_dir(&store)?;
        let path = store.join("center.store");
        let result = {
            let _guard = Unreadable::new(&store)?;
            write_sealed_reading(
                &path,
                &test_keys(1),
                crate::app::fleet_seal::Kind::Registry,
                std::iter::empty(),
                &|staged| std::fs::read(staged),
            )
        };
        let err = match result {
            Ok(_) => return Err("a store whose directory was not synced is not written".into()),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
        assert!(path.is_file(), "the new store is at its name");
        assert_eq!(
            std::fs::read_dir(&store)?.count(),
            1,
            "only the store, no staged file"
        );
        Ok(())
    }
}

/// Rollups at the center: `POST /v1/fleet/ingest` takes them without
/// counting them as call records, and `GET /v1/fleet/traffic` and
/// `GET /v1/fleet/alerts` answer from them, before and after filing.
#[cfg(all(test, feature = "fleet-store"))]
mod rollup_route_tests {
    use super::behavior_tests::{TestError, bearer, call, member, operator, state};
    use super::*;
    use crate::app::fleet_rollups::{
        Bucket, BucketKey, Counts, Rollup, interval_start, rollup_line,
    };

    /// A rollup of the minute before now: `calls` calls to `hop`, `answered`
    /// of them answered.
    fn rollup(hop: &str, calls: u64, answered: u64) -> Rollup {
        Rollup {
            start: interval_start(Utc::now(), 60) - chrono::Duration::seconds(60),
            secs: 60,
            capture_drops: 0,
            buckets: vec![Bucket {
                key: BucketKey {
                    next_hop: hop.to_string(),
                    to_domain: "example.net".to_string(),
                    response_class: "2xx".to_string(),
                    codec: "PCMA".to_string(),
                },
                counts: Counts {
                    calls,
                    answered,
                    ner_ok: calls,
                    ..Counts::default()
                },
            }],
        }
    }

    /// Post `body` as `member_id`: status and JSON answer.
    async fn post(
        st: &CenterState,
        member_id: &str,
        body: String,
    ) -> Result<(u16, serde_json::Value), TestError> {
        let (status, text) = call(
            st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member(member_id))),
            (body + "\n").into_bytes(),
        )
        .await?;
        Ok((status, serde_json::from_str(&text).unwrap_or_default()))
    }

    /// `GET path` with an `inventory` token: status and JSON answer.
    async fn get(st: &CenterState, path: &str) -> Result<(u16, serde_json::Value), TestError> {
        let (status, text) = call(
            st,
            "GET",
            path,
            Some(&operator(crate::auth::SCOPE_INVENTORY)),
            Vec::new(),
        )
        .await?;
        Ok((status, serde_json::from_str(&text).unwrap_or_default()))
    }

    #[tokio::test]
    async fn success_a_rollup_is_taken_and_is_not_a_call_record() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let line = rollup_line("s", 1, Utc::now(), &rollup("192.0.2.20", 4, 3));
        let (status, answer) = post(&st, "edge-a", line).await?;
        assert_eq!(
            (status, &answer["rollups"], &answer["calls"]),
            (200, &serde_json::json!(1), &serde_json::json!(0)),
            "success one rollup, no call record: {answer}"
        );
        let (_, text) = call(
            &st,
            "GET",
            "/v1/fleet/calls",
            Some(&operator(crate::auth::SCOPE_FULL)),
            Vec::new(),
        )
        .await?;
        let calls: serde_json::Value = serde_json::from_str(&text)?;
        assert_eq!(
            calls["count"], 0,
            "success the calls route lists no rollup: {calls}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn success_traffic_sums_the_members_rollups() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        post(
            &st,
            "edge-a",
            rollup_line("s", 1, Utc::now(), &rollup("192.0.2.20", 4, 3)),
        )
        .await?;
        post(
            &st,
            "edge-b",
            rollup_line("s", 1, Utc::now(), &rollup("192.0.2.21", 6, 3)),
        )
        .await?;
        let (status, answer) = get(&st, "/v1/fleet/traffic?group_by=member").await?;
        assert_eq!(status, 200, "success the route answers: {answer}");
        assert_eq!(
            answer["total"]["calls"], 10,
            "success both members: {answer}"
        );
        assert_eq!(
            answer["total"]["answered"], 6,
            "success answered summed: {answer}"
        );
        assert_eq!(answer["members"], 2, "success two members: {answer}");
        let (_, one) = get(&st, "/v1/fleet/traffic?member=edge-b").await?;
        assert_eq!(one["total"]["calls"], 6, "success one member's: {one}");
        Ok(())
    }

    #[tokio::test]
    async fn success_filed_rollups_answer_as_waiting_ones_did() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        post(
            &st,
            "edge-a",
            rollup_line("s", 1, Utc::now(), &rollup("192.0.2.20", 4, 3)),
        )
        .await?;
        let (_, before) = get(&st, "/v1/fleet/traffic?group_by=next_hop").await?;
        start_history(&st.center, 90, 15, 72);
        assert_eq!(
            st.center.lock().intake.records(),
            0,
            "success the start filed it"
        );
        let (_, after) = get(&st, "/v1/fleet/traffic?group_by=next_hop").await?;
        assert_eq!(after["total"], before["total"], "success the same total");
        assert_eq!(after["groups"], before["groups"], "success the same groups");
        assert_eq!(
            after["files_read"], 1,
            "success read from one file: {after}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn edge_a_rollup_sent_again_is_a_duplicate() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let line = rollup_line("s", 1, Utc::now(), &rollup("192.0.2.20", 4, 3));
        post(&st, "edge-a", line.clone()).await?;
        let (_, again) = post(&st, "edge-a", line).await?;
        assert_eq!(
            (&again["duplicate"], &again["rollups"]),
            (&serde_json::json!(1), &serde_json::json!(0)),
            "edge not stored twice: {again}"
        );
        let (_, answer) = get(&st, "/v1/fleet/traffic").await?;
        assert_eq!(answer["total"]["calls"], 4, "edge counted once: {answer}");
        Ok(())
    }

    #[tokio::test]
    async fn edge_no_rollup_is_an_empty_total_and_no_alert() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let (status, traffic) = get(&st, "/v1/fleet/traffic").await?;
        assert_eq!(
            (status, &traffic["total"]["calls"]),
            (200, &serde_json::json!(0)),
            "edge an empty total: {traffic}"
        );
        let (status, alerts) = get(&st, "/v1/fleet/alerts").await?;
        assert_eq!(
            (status, &alerts["count"]),
            (200, &serde_json::json!(0)),
            "edge no alert: {alerts}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failure_a_rollup_that_fails_its_checks_refuses_the_batch() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let mut bad = rollup("192.0.2.20", 4, 3);
        bad.secs = 7200;
        let (status, answer) = post(&st, "edge-a", rollup_line("s", 1, Utc::now(), &bad)).await?;
        assert_eq!(status, 400, "failure refused: {answer}");
        let (_, traffic) = get(&st, "/v1/fleet/traffic").await?;
        assert_eq!(
            traffic["total"]["calls"], 0,
            "failure nothing stored: {traffic}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failure_a_bad_parameter_is_400() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        for path in [
            "/v1/fleet/traffic?group_by=caller",
            "/v1/fleet/traffic?limit=0",
            "/v1/fleet/traffic?from=yesterday",
            "/v1/fleet/alerts?recent_mins=0",
            "/v1/fleet/alerts?baseline_hours=169",
        ] {
            let (status, _) = get(&st, path).await?;
            assert_eq!(status, 400, "failure {path} is refused");
        }
        Ok(())
    }

    #[tokio::test]
    async fn failure_the_routes_need_an_inventory_token() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        for path in ["/v1/fleet/traffic", "/v1/fleet/alerts"] {
            let (none, _) = call(&st, "GET", path, None, Vec::new()).await?;
            assert_eq!(none, 401, "failure {path} without a token");
            let (as_member, _) = call(
                &st,
                "GET",
                path,
                Some(&bearer(&member("edge-a"))),
                Vec::new(),
            )
            .await?;
            assert_eq!(as_member, 401, "failure {path} with a member's token");
        }
        Ok(())
    }
}

/// `GET /v1/fleet/correlated`: the other legs of a call, joined across
/// members by the keys their call records carry.
#[cfg(all(test, feature = "fleet-store"))]
mod correlated_route_tests {
    use super::behavior_tests::{TestError, bearer, call, member, operator, state};
    use super::*;
    use crate::app::fleet_correlate::CallKeys;

    const U1: &str = "ab30317f1a784dc48ff824d0d3715d86";
    const U2: &str = "47755a9de7794ba387653f2099600ef2";

    /// Push the call `call_id` as `member_id`, at position `seq`, with
    /// `keys`; the center's status.
    async fn push(
        st: &CenterState,
        member_id: &str,
        seq: u64,
        call_id: &str,
        keys: Option<&CallKeys>,
    ) -> Result<u16, TestError> {
        let line = crate::app::fleet_calls::call_line(
            "s",
            seq,
            Utc::now(),
            "failed",
            &serde_json::json!({"call_id": call_id}),
            keys,
        );
        let (status, _) = call(
            st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member(member_id))),
            line.into_bytes(),
        )
        .await?;
        Ok(status)
    }

    /// Keys of a call that started a minute ago, with these Session-ID UUIDs.
    fn keys(session_ids: &[&str]) -> CallKeys {
        let mut keys = CallKeys::bare(Utc::now() - chrono::Duration::seconds(60));
        keys.session_ids = session_ids.iter().map(|s| (*s).to_string()).collect();
        keys
    }

    /// `GET path` with a token of `scope`: status and JSON answer.
    async fn get(
        st: &CenterState,
        path: &str,
        scope: &str,
    ) -> Result<(u16, serde_json::Value), TestError> {
        let (status, text) = call(st, "GET", path, Some(&operator(scope)), Vec::new()).await?;
        Ok((status, serde_json::from_str(&text).unwrap_or_default()))
    }

    #[tokio::test]
    async fn success_the_leg_on_another_member_is_joined_and_the_decoy_is_not()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        assert_eq!(
            push(&st, "sbc", 1, "a@sbc", Some(&keys(&[U1, U2]))).await?,
            200,
            "sbc"
        );
        assert_eq!(
            push(&st, "pbx", 1, "b@pbx", Some(&keys(&[U2]))).await?,
            200,
            "pbx"
        );
        assert_eq!(
            push(&st, "pbx", 2, "decoy@pbx", Some(&keys(&[]))).await?,
            200,
            "decoy"
        );
        let (status, answer) = get(
            &st,
            "/v1/fleet/correlated?member=sbc&call_id=a%40sbc",
            crate::auth::SCOPE_FULL,
        )
        .await?;
        assert_eq!(status, 200, "answered: {answer}");
        let legs: Vec<(&str, &str, &str)> = answer["legs"]
            .as_array()
            .map(|legs| {
                legs.iter()
                    .filter_map(|l| {
                        Some((
                            l["member"].as_str()?,
                            l["call_id"].as_str()?,
                            l["strategy"].as_str()?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            legs,
            [("pbx", "b@pbx", "session_id")],
            "one leg, not the decoy: {answer}"
        );
        assert_eq!(
            (
                &answer["keyed"],
                &answer["complete"],
                &answer["source"]["keyed"]
            ),
            (
                &serde_json::json!(1),
                &serde_json::json!(true),
                &serde_json::json!(true)
            ),
            "only the record that shares a value is compared; the decoy shares none: {answer}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn failure_an_unknown_call_is_404_and_an_inventory_token_is_refused()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let path = "/v1/fleet/correlated?member=sbc&call_id=none";
        let (status, answer) = get(&st, path, crate::auth::SCOPE_FULL).await?;
        assert_eq!(status, 404, "no such record: {answer}");
        let (status, _) = get(&st, path, crate::auth::SCOPE_INVENTORY).await?;
        assert_eq!(
            status, 401,
            "the answer names calls; inventory does not read them"
        );
        let (status, answer) = get(
            &st,
            "/v1/fleet/correlated?member=sbc&call_id=a&window_secs=59",
            crate::auth::SCOPE_FULL,
        )
        .await?;
        assert_eq!(status, 400, "a window under 60 s is refused: {answer}");
        Ok(())
    }

    #[tokio::test]
    async fn success_an_answer_names_the_members_whose_call_records_wait() -> Result<(), TestError>
    {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        let inventory = serde_json::json!({"fleet_report": {
            "waiting_call_batches": 4, "oldest_waiting_at": "2026-12-19T07:00:00Z"}});
        let line = crate::app::fleet_member::heartbeat_line("s", 1, Utc::now(), 30, &inventory);
        let (status, _) = call(
            &st,
            "POST",
            "/v1/fleet/ingest",
            Some(&bearer(&member("pbx"))),
            line.into_bytes(),
        )
        .await?;
        assert_eq!(status, 200, "the PBX's heartbeat");
        let source = keys(&[U1]);
        assert_eq!(
            push(&st, "sbc", 1, "a@sbc", Some(&source)).await?,
            200,
            "sbc"
        );
        let (status, answer) = get(
            &st,
            "/v1/fleet/correlated?member=sbc&call_id=a%40sbc&window_secs=600",
            crate::auth::SCOPE_FULL,
        )
        .await?;
        assert_eq!(status, 200, "answered: {answer}");
        assert_eq!(
            (&answer["members_waiting"], &answer["total_waiting"]),
            (
                &serde_json::json!([{"member": "pbx", "waiting_call_batches": 4,
                    "oldest_waiting_at": "2026-12-19T07:00:00Z"}]),
                &serde_json::json!(1)
            ),
            "no leg from the PBX may mean its leg has not arrived: {answer}"
        );
        let spans = crate::app::fleet_correlate::search_spans(
            &source,
            answer["source"]["received_at"]
                .as_str()
                .ok_or("a receive time")?
                .parse()?,
            600,
        );
        let want: Vec<serde_json::Value> = spans
            .iter()
            .map(|(from, to)| serde_json::json!({"from": from, "to": to}))
            .collect();
        assert_eq!(
            answer["searched"],
            serde_json::Value::Array(want),
            "the search is set by the call's time and its receipt: {answer}"
        );
        Ok(())
    }

    /// What the walk asks of the route `path`: a question about every member
    /// in reach, whether the answer to an unscoped reader names a member,
    /// and a question that names `west-a`, when the route takes one.
    fn asks(path: &str) -> Option<(&'static str, bool, Option<&'static str>)> {
        Some(match path {
            "/v1/fleet/members" => (
                "/v1/fleet/members",
                true,
                Some("/v1/fleet/members?member=west-a"),
            ),
            "/v1/fleet/members/{id}/history" => (
                "/v1/fleet/members/edge-a/history",
                false,
                Some("/v1/fleet/members/west-a/history"),
            ),
            "/v1/fleet/calls" => (
                "/v1/fleet/calls?versions=all",
                true,
                Some("/v1/fleet/calls?member=west-a"),
            ),
            "/v1/fleet/correlated" => (
                "/v1/fleet/correlated?member=edge-a&call_id=a%40edge",
                true,
                Some("/v1/fleet/correlated?member=west-a&call_id=b%40west"),
            ),
            "/v1/fleet/traffic" => (
                "/v1/fleet/traffic?group_by=member,to_domain",
                true,
                Some("/v1/fleet/traffic?member=west-a"),
            ),
            "/v1/fleet/alerts" => ("/v1/fleet/alerts", true, None),
            "/metrics" => ("/metrics", false, None),
            "/v1/inventory" => ("/v1/inventory", false, None),
            "/v1/fleet/dialogs" => (
                "/v1/fleet/dialogs?call_id=a%40x&from=2026-12-19T10:00:00Z&to=2026-12-19T11:00:00Z",
                true,
                Some(
                    "/v1/fleet/dialogs?call_id=a%40x&from=2026-12-19T10:00:00Z\
                     &to=2026-12-19T11:00:00Z&member=west-a",
                ),
            ),
            // Holds the drill-downs the walk asked just before.
            "/v1/fleet/audit" => ("/v1/fleet/audit", true, None),
            _ => return None,
        })
    }

    /// Every route a reader asks applies the `members` claim of its token,
    /// from the intake and from the filed history alike: no answer holds
    /// anything of a member out of reach, and a question that names one is
    /// refused. A route the walk does not know fails it.
    #[tokio::test]
    async fn failure_no_reader_route_answers_about_a_member_out_of_reach() -> Result<(), TestError>
    {
        use crate::app::fleet_rollups::{
            Bucket, BucketKey, Counts, Rollup, interval_start, rollup_line,
        };
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        // Both members hold a leg of one call, a waiting batch and a rollup.
        for (id, domain, call_id) in [("edge-a", "edge", "a@edge"), ("west-a", "west", "b@west")] {
            let now = Utc::now();
            let inventory = serde_json::json!({
                "node_name": format!("{domain}-node"),
                "fleet_report": {"waiting_call_batches": 2},
            });
            let rollup = Rollup {
                start: interval_start(now, 60) - chrono::Duration::seconds(60),
                secs: 60,
                capture_drops: 0,
                buckets: vec![Bucket {
                    key: BucketKey {
                        next_hop: "192.0.2.20".to_string(),
                        to_domain: format!("{domain}.example.net"),
                        response_class: "2xx".to_string(),
                        codec: "PCMA".to_string(),
                    },
                    counts: Counts {
                        calls: 1,
                        ..Counts::default()
                    },
                }],
            };
            let batch = [
                crate::app::fleet_member::heartbeat_line("s", 1, now, 30, &inventory),
                rollup_line("s", 2, now, &rollup),
            ]
            .join("\n");
            let (status, body) = call(
                &st,
                "POST",
                "/v1/fleet/ingest",
                Some(&bearer(&member(id))),
                (batch + "\n").into_bytes(),
            )
            .await?;
            assert_eq!(status, 200, "{id} reports: {body}");
            assert_eq!(
                push(&st, id, 3, call_id, Some(&keys(&[U1]))).await?,
                200,
                "{id} pushes its leg"
            );
            st.center
                .lock()
                .forgotten
                .push((format!("{domain}-gone"), now));
        }
        let reader = |members: &[String]| {
            bearer(&crate::auth::mint_claims(
                super::behavior_tests::key(),
                &crate::auth::MintClaims {
                    id: "reader",
                    iat_unix: Utc::now().timestamp(),
                    exp_unix: Utc::now().timestamp() + 3600,
                    audience: crate::auth::AUDIENCE_FLEET,
                    // It reaches every route the walk asks.
                    scope: crate::auth::SCOPE_ADMIN,
                    members,
                },
            ))
        };
        let (east, every) = (reader(&["edge-*".to_string()]), reader(&[]));
        for held_in in ["the intake", "the history files"] {
            if held_in == "the history files" {
                start_history(&st.center, 90, 15, 72);
                assert_eq!(st.center.lock().intake.records(), 0, "the start filed all");
            }
            for (route, _) in reader_routes() {
                let (path, names_members, named) =
                    asks(route).ok_or_else(|| format!("the walk asks nothing of {route}"))?;
                let (status, all) = call(&st, "GET", path, Some(&every), Vec::new()).await?;
                assert_eq!(status, 200, "{path} from {held_in}, unscoped: {all}");
                assert_eq!(
                    all.contains("west"),
                    names_members,
                    "{path} from {held_in}: what an unscoped reader is told: {all}"
                );
                let (status, scoped) = call(&st, "GET", path, Some(&east), Vec::new()).await?;
                assert_eq!(status, 200, "{path} from {held_in}, scoped: {scoped}");
                assert!(
                    !scoped.contains("west"),
                    "{path} from {held_in} tells of a member out of reach: {scoped}"
                );
                assert!(
                    !names_members || scoped.contains("edge"),
                    "{path} from {held_in} tells of the member in reach: {scoped}"
                );
                if let Some(path) = named {
                    let (status, body) = call(&st, "GET", path, Some(&east), Vec::new()).await?;
                    assert_eq!(status, 403, "{path} from {held_in}: {body}");
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn edge_a_call_pushed_without_keys_is_answered_with_no_legs() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let st = state(dir.path(), 0)?;
        assert_eq!(
            push(&st, "sbc", 1, "a@sbc", None).await?,
            200,
            "an older member"
        );
        assert_eq!(
            push(&st, "pbx", 1, "b@pbx", Some(&keys(&[U1]))).await?,
            200,
            "pbx"
        );
        let (status, answer) = get(
            &st,
            "/v1/fleet/correlated?member=sbc&call_id=a%40sbc",
            crate::auth::SCOPE_FULL,
        )
        .await?;
        assert_eq!(
            (status, &answer["source"]["keyed"], &answer["legs"]),
            (200, &serde_json::json!(false), &serde_json::json!([])),
            "nothing to join by: {answer}"
        );
        Ok(())
    }
}
