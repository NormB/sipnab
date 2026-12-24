// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A fleet member's answer to a drill-down: the calls of a time window it
//! still holds, from its memory and then from its capture files.
//!
//! A fleet center asks for a call it does not hold
//! ([`super::fleet_dialogs`]). The member answers on its REST API,
//! `GET /v1/fleet/drill`, to a token of scope `fleet-drill` and no other.
//! The answer is built here, by [`answer`], from what the question
//! ([`DrillQuery`]) names: a Call-ID or a filter, and a window.
//!
//! # Where the answer comes from
//!
//! First the dialogs the run holds in memory, each as the member's own REST
//! dialog answer, so the center and the member cannot disagree about a call
//! the member still holds. Then, when `[fleet] drill_history` is on and the
//! window starts before what memory holds, the capture files the run writes
//! with `-O` and `--split`: only the files whose packets overlap the window
//! are read, oldest first, until `[fleet] drill_max_mib` of them is read. A
//! call found there is marked `capture_files` and names what such a file
//! cannot fill (`media`, when the files hold no RTP of it).
//!
//! # A partial answer never reads as a whole one
//!
//! `complete` is false, with each reason in `incomplete`, when the window
//! starts before the member holds anything, the dialog store refused dialogs
//! at its cap, more dialogs matched than the answer lists, the byte cap or
//! the deadline cut the read of the files, a file could not be read, or the
//! answer was cut to fit the center's body limit. An answer that found
//! nothing for a window wholly before what the member holds is `aged_out`.
//!
//! # The fleet history's own pruning rule
//!
//! `--split-keep` deletes only files the running process created, so files
//! of an earlier run are never pruned. With `drill_history` on, [`prune`]
//! deletes every file of the `-O` base ([`crate::capture::writer::is_rotation_of`])
//! last written more than `[fleet] history_hours` ago, whichever run wrote
//! it, and never the newest, which the writer may still hold open.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::rtp::stream_store::StreamStore;
use crate::sip::dialog_store::DialogStore;

/// Wire-format version of a drill answer.
pub const DRILL_SCHEMA_VERSION: u32 = 1;

/// The member's drill route.
pub const ROUTE: &str = "/v1/fleet/drill";

/// The longest window one question may name, in seconds: a day.
pub const MAX_WINDOW_SECS: i64 = 86_400;

/// Dialogs an answer lists when the question names no limit.
pub const DEFAULT_LIMIT: usize = 20;

/// The most dialogs one answer lists.
pub const MAX_LIMIT: usize = 100;

/// The longest Call-ID a question may name, in characters.
pub const MAX_CALL_ID_CHARS: usize = 512;

/// The longest filter a question may carry, in characters.
pub const MAX_FILTER_CHARS: usize = 2048;

/// `[fleet] history_hours` when unset.
pub const DEFAULT_HISTORY_HOURS: u32 = 24;

/// The most `[fleet] history_hours` accepts: a week.
pub const MAX_HISTORY_HOURS: u32 = 168;

/// `[fleet] drill_max_mib` when unset.
pub const DEFAULT_MAX_MIB: u64 = 64;

/// The most `[fleet] drill_max_mib` accepts.
pub const MAX_MAX_MIB: u64 = 4096;

/// The largest answer, in bytes: the center's body limit less 64 KiB, so an
/// answer that travels back through a relayed ask, wrapped with its ask id,
/// fits it too.
pub const MAX_ANSWER_BYTES: usize = super::fleet_center::MAX_INGEST_BYTES - 64 * 1024;

/// How long one read of the capture files may take.
///
/// Not a setting: the center waits [`super::fleet_dialogs`]'s pull timeout
/// for the whole answer, and a read past it would answer nobody.
pub const READ_DEADLINE: Duration = Duration::from_secs(15);

/// Dialogs the scratch store of one read of the capture files holds.
const SCRATCH_DIALOGS: usize = 100_000;

/// Bytes of a capture file read to find its first packet's time.
const HEAD_BYTES: u64 = 64 * 1024;

/// Set while a drill-down reads capture files: one read at a time.
static READING: AtomicBool = AtomicBool::new(false);

/// What a drill-down asks a member: a Call-ID or a filter, in a window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrillQuery {
    /// The Call-ID asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    /// A filter expression (docs/filter-dsl.md) the dialogs must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// The window's start: a dialog that began at this time or later.
    #[serde(rename = "from")]
    pub after: DateTime<Utc>,
    /// The window's end: a dialog that began before this time.
    #[serde(rename = "to")]
    pub before: DateTime<Utc>,
    /// The most dialogs the answer lists.
    pub limit: usize,
}

impl DrillQuery {
    /// The question the parameters of a drill route spell, checked.
    ///
    /// # Errors
    ///
    /// A time that is not RFC 3339, a window that is empty, reversed or
    /// longer than [`MAX_WINDOW_SECS`], neither `call_id` nor `filter`, a
    /// Call-ID or filter too long or holding a control character, a filter
    /// that does not compile, or a limit outside 1 to [`MAX_LIMIT`]. The
    /// message names the parameter.
    pub fn new(
        call_id: Option<&str>,
        filter: Option<&str>,
        after: Option<&str>,
        before: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Self, String> {
        let time = |name: &str, value: Option<&str>| {
            let value = value.ok_or_else(|| format!("{name} is required: an RFC 3339 time"))?;
            crate::cursor::parse_instant(value).map_err(|e| format!("{name}: {e}"))
        };
        let query = Self {
            call_id: call_id.map(str::to_string),
            filter: filter.map(str::to_string),
            after: time("from", after)?,
            before: time("to", before)?,
            limit: limit.unwrap_or(DEFAULT_LIMIT),
        };
        query.check()?;
        Ok(query)
    }

    /// Check a question, as [`DrillQuery::new`] does, for one that arrived
    /// whole (a relayed ask).
    ///
    /// # Errors
    ///
    /// As [`DrillQuery::new`].
    pub fn check(&self) -> Result<(), String> {
        let span = self.before.signed_duration_since(self.after).num_seconds();
        if self.before <= self.after {
            return Err("to must be later than from".to_string());
        }
        if span > MAX_WINDOW_SECS {
            return Err(format!(
                "the window is {span} s; one drill-down asks for at most {MAX_WINDOW_SECS} s"
            ));
        }
        if self.call_id.is_none() && self.filter.is_none() {
            return Err("name a call_id or a filter".to_string());
        }
        if let Some(call_id) = &self.call_id {
            check_text("call_id", call_id, MAX_CALL_ID_CHARS)?;
        }
        if let Some(filter) = &self.filter {
            check_text("filter", filter, MAX_FILTER_CHARS)?;
            crate::sip::dsl::FilterExpr::parse(filter).map_err(|e| format!("filter: {e:#}"))?;
        }
        if !(1..=MAX_LIMIT).contains(&self.limit) {
            return Err(format!("limit {} is outside 1 to {MAX_LIMIT}", self.limit));
        }
        Ok(())
    }

    /// The drill route with this question as its query string.
    #[must_use]
    pub fn target(&self) -> String {
        use super::fleet_query::encode;
        let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        let mut out = format!(
            "{ROUTE}?from={}&to={}&limit={}",
            encode(&secs(self.after)),
            encode(&secs(self.before)),
            self.limit
        );
        if let Some(call_id) = &self.call_id {
            out.push_str("&call_id=");
            out.push_str(&encode(call_id));
        }
        if let Some(filter) = &self.filter {
            out.push_str("&filter=");
            out.push_str(&encode(filter));
        }
        out
    }

    /// Whether `call_id` and `start` are what the question asks for, apart
    /// from its filter.
    fn admits(&self, call_id: &str, start: DateTime<Utc>) -> bool {
        self.call_id.as_deref().is_none_or(|asked| asked == call_id)
            && start >= self.after
            && start < self.before
    }
}

/// The value of each parameter of `names` in the query string's `pairs`,
/// in the order of `names`.
///
/// # Errors
///
/// A parameter is given twice or is not one of `names`.
pub fn named_params<'a>(
    pairs: &'a [(String, String)],
    names: &[&str],
) -> Result<Vec<Option<&'a str>>, String> {
    let mut values = vec![None; names.len()];
    for (name, value) in pairs {
        let shown = || name.chars().take(64).collect::<String>();
        let place = names.iter().position(|n| n == name).ok_or_else(|| {
            format!(
                "{:?} is not a parameter of this route; it takes {}",
                shown(),
                names.join(", ")
            )
        })?;
        if values[place].replace(value.as_str()).is_some() {
            return Err(format!("parameter {:?} is given twice", shown()));
        }
    }
    Ok(values)
}

/// The number the parameter `name` holds.
///
/// # Errors
///
/// It is not a whole number.
pub fn number_param(name: &str, value: Option<&str>) -> Result<Option<u64>, String> {
    value
        .map(|text| {
            text.parse()
                .map_err(|_| format!("{name} must be a whole number"))
        })
        .transpose()
}

/// The number a `limit` parameter holds. One past `usize` is past every
/// limit's most, so it is refused as too large.
///
/// # Errors
///
/// It is not a whole number.
pub fn limit_param(value: Option<&str>) -> Result<Option<usize>, String> {
    let limit = number_param("limit", value)?;
    Ok(limit.map(|limit| usize::try_from(limit).unwrap_or(usize::MAX)))
}

/// Refuse a text parameter that is empty, longer than `max` characters or
/// holds a control character.
fn check_text(name: &str, value: &str, max: usize) -> Result<(), String> {
    let chars = value.chars().count();
    if chars == 0 || chars > max {
        return Err(format!("{name} must be 1 to {max} characters"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{name} holds a control character"));
    }
    Ok(())
}

/// The capture files a member reads for a drill-down and prunes:
/// `[fleet] drill_history`, the files of the run's `-O` base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPlan {
    /// The `-O` path; its rotations are beside it.
    pub base: PathBuf,
    /// `[fleet] history_hours`: files last written longer ago are deleted.
    pub hours: u32,
    /// `[fleet] drill_max_mib`, in bytes: what one drill-down reads at most.
    pub max_bytes: u64,
}

impl HistoryPlan {
    /// The fleet history `[fleet]` asks for, or `None` when
    /// `drill_history` is off.
    ///
    /// # Errors
    ///
    /// `history_hours` or `drill_max_mib` out of range, or `drill_history`
    /// on without a capture file to read: no `-O` path, `-O -`, or no
    /// `--split`. The message names the setting.
    pub fn resolve(
        keys: &crate::config::FleetConfig,
        output: Option<&str>,
        split: bool,
    ) -> Result<Option<Self>, String> {
        let hours = keys.history_hours.unwrap_or(DEFAULT_HISTORY_HOURS);
        if !(1..=MAX_HISTORY_HOURS).contains(&hours) {
            return Err(format!(
                "[fleet] history_hours {hours} is outside 1 to {MAX_HISTORY_HOURS}"
            ));
        }
        let mib = keys.drill_max_mib.unwrap_or(DEFAULT_MAX_MIB);
        if !(1..=MAX_MAX_MIB).contains(&mib) {
            return Err(format!(
                "[fleet] drill_max_mib {mib} is outside 1 to {MAX_MAX_MIB}"
            ));
        }
        if keys.drill_history != Some(true) {
            return Ok(None);
        }
        let base = match output {
            Some(path) if path != "-" && !path.is_empty() => PathBuf::from(path),
            _ => {
                return Err(
                    "[fleet] drill_history needs -O FILE: the capture files a drill-down reads \
                     are the ones this run writes"
                        .to_string(),
                );
            }
        };
        if !split {
            return Err(
                "[fleet] drill_history needs --split: the files are pruned whole, so they must \
                 rotate"
                    .to_string(),
            );
        }
        Ok(Some(Self {
            base,
            hours,
            max_bytes: mib * crate::capture::writer::BYTES_PER_MIB,
        }))
    }
}

/// One capture file of the fleet history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryFile {
    /// The file.
    pub path: PathBuf,
    /// Its size.
    pub bytes: u64,
    /// When its first packet was captured, when its head says.
    pub first: Option<DateTime<Utc>>,
    /// When it was last written: no packet in it is later.
    pub last: DateTime<Utc>,
}

/// The files of `base` in its directory, oldest last write first: regular
/// files only, never a link.
///
/// # Errors
///
/// The directory cannot be read.
pub fn history_files(base: &Path) -> std::io::Result<Vec<HistoryFile>> {
    let dir = match base.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !crate::capture::writer::is_rotation_of(base, &name) {
            continue;
        }
        let path = entry.path();
        // Not followed: a link put among the files names some other file.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        files.push(HistoryFile {
            first: first_packet_time(&path),
            path,
            bytes: meta.len(),
            last: DateTime::<Utc>::from(modified),
        });
    }
    crate::sort::sort_by_dyn(&mut files, &mut |a: &HistoryFile, b| {
        a.last.cmp(&b.last).then_with(|| a.path.cmp(&b.path))
    });
    Ok(files)
}

/// When the first packet of the capture file at `path` was captured, read
/// from its head: classic pcap in either byte order and either precision,
/// or pcapng. `None` when the head holds no packet or is neither.
#[must_use]
pub fn first_packet_time(path: &Path) -> Option<DateTime<Utc>> {
    use std::io::Read as _;
    let mut head = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(HEAD_BYTES)
        .read_to_end(&mut head)
        .ok()?;
    first_packet_in(&head)
}

/// [`first_packet_time`] of the bytes `head`.
fn first_packet_in(head: &[u8]) -> Option<DateTime<Utc>> {
    let magic = head.get(..4)?;
    match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => classic(head, false, 1_000),
        [0xa1, 0xb2, 0xc3, 0xd4] => classic(head, true, 1_000),
        [0x4d, 0x3c, 0xb2, 0xa1] => classic(head, false, 1),
        [0xa1, 0xb2, 0x3c, 0x4d] => classic(head, true, 1),
        [0x0a, 0x0d, 0x0d, 0x0a] => pcapng(head),
        _ => None,
    }
}

/// A `u32` of `bytes` at `at`, in the byte order `big`.
fn word(bytes: &[u8], at: usize, big: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(if big {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    })
}

/// The first record's time of a classic pcap head: seconds, and a fraction
/// that is `nanos_per_unit` nanoseconds a unit.
fn classic(head: &[u8], big: bool, nanos_per_unit: u32) -> Option<DateTime<Utc>> {
    let secs = word(head, 24, big)?;
    let frac = word(head, 28, big)?;
    let nanos = frac
        .checked_mul(nanos_per_unit)
        .filter(|n| *n < 1_000_000_000)?;
    DateTime::from_timestamp(i64::from(secs), nanos)
}

/// The first enhanced packet's time of a pcapng head, at its interface's
/// resolution (`if_tsresol`, microseconds when the interface names none).
fn pcapng(head: &[u8]) -> Option<DateTime<Utc>> {
    let big = match head.get(8..12)? {
        [0x1a, 0x2b, 0x3c, 0x4d] => true,
        [0x4d, 0x3c, 0x2b, 0x1a] => false,
        _ => return None,
    };
    let mut resolutions: Vec<u8> = Vec::new();
    let mut at = 0usize;
    loop {
        let kind = word(head, at, big)?;
        let len = usize::try_from(word(head, at + 4, big)?).ok()?;
        if len < 12 || at.checked_add(len)? > head.len() {
            return None;
        }
        let block = &head[at..at + len];
        match kind {
            1 => resolutions.push(tsresol(block, big).unwrap_or(6)),
            6 => {
                let interface = usize::try_from(word(block, 8, big)?).ok()?;
                let high = u64::from(word(block, 12, big)?);
                let low = u64::from(word(block, 16, big)?);
                let units = (high << 32) | low;
                return at_resolution(units, *resolutions.get(interface)?);
            }
            _ => {}
        }
        at += len;
    }
}

/// The `if_tsresol` option of an interface description block, if it has
/// one.
fn tsresol(block: &[u8], big: bool) -> Option<u8> {
    let mut at = 16usize;
    let end = block.len().checked_sub(4)?;
    while at + 4 <= end {
        let code = u16::from_ne_bytes(block.get(at..at + 2)?.try_into().ok()?);
        let len = u16::from_ne_bytes(block.get(at + 2..at + 4)?.try_into().ok()?);
        let (code, len) = if big == cfg!(target_endian = "big") {
            (code, len)
        } else {
            (code.swap_bytes(), len.swap_bytes())
        };
        if code == 0 {
            return None;
        }
        if code == 9 && len == 1 {
            return block.get(at + 4).copied();
        }
        at += 4 + usize::from(len).div_ceil(4) * 4;
    }
    None
}

/// `units` since the epoch at `if_tsresol` `resolution` as a time: a power
/// of ten below the second, or of two when the high bit is set.
fn at_resolution(units: u64, resolution: u8) -> Option<DateTime<Utc>> {
    let per_sec: u64 = if resolution & 0x80 == 0 {
        10u64.checked_pow(u32::from(resolution))?
    } else {
        1u64.checked_shl(u32::from(resolution & 0x7f))?
    };
    let secs = i64::try_from(units / per_sec).ok()?;
    let frac = u128::from(units % per_sec) * 1_000_000_000 / u128::from(per_sec);
    DateTime::from_timestamp(secs, u32::try_from(frac).ok()?)
}

/// What one pruning of the fleet history did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// The files deleted.
    pub deleted: Vec<PathBuf>,
    /// The files that were due and could not be deleted, each with why.
    pub failed: Vec<(PathBuf, String)>,
}

/// Delete the files of `plan`'s base last written before `now` less
/// `history_hours`, whichever run wrote them, except the newest file.
///
/// # Errors
///
/// The directory cannot be read.
pub fn prune(plan: &HistoryPlan, now: DateTime<Utc>) -> std::io::Result<Pruned> {
    let files = history_files(&plan.base)?;
    let cutoff = now - chrono::Duration::hours(i64::from(plan.hours));
    let mut pruned = Pruned::default();
    // The newest is never deleted: the writer may hold it open, and a
    // capture that went quiet leaves its open file looking old.
    let older = files.len().saturating_sub(1);
    for file in files.into_iter().take(older) {
        if file.last >= cutoff {
            continue;
        }
        match std::fs::remove_file(&file.path) {
            Ok(()) => pruned.deleted.push(file.path),
            Err(e) => pruned.failed.push((file.path, e.to_string())),
        }
    }
    Ok(pruned)
}

/// [`prune`] at the member's upkeep, each deletion and failure logged.
pub fn prune_and_log(plan: &HistoryPlan, now: DateTime<Utc>) {
    match prune(plan, now) {
        Ok(pruned) => {
            for path in &pruned.deleted {
                tracing::info!(
                    "fleet history: deleted '{}', last written more than [fleet] history_hours \
                     {} ago",
                    path.display(),
                    plan.hours
                );
            }
            for (path, why) in &pruned.failed {
                tracing::warn!(
                    "fleet history: '{}' is past [fleet] history_hours {} and could not be \
                     deleted: {why}",
                    path.display(),
                    plan.hours
                );
            }
        }
        Err(e) => tracing::warn!(
            "fleet history: the directory of '{}' cannot be read to prune it: {e}",
            plan.base.display()
        ),
    }
}

/// What the member holds, and since when: the heartbeat says it, and every
/// answer repeats it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holds {
    /// Since when the dialogs in memory are whole: the run's start, or the
    /// oldest dialog held once the store evicted one.
    pub memory_since: DateTime<Utc>,
    /// The first packet of the oldest capture file, when the fleet history
    /// is on and a file says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_since: Option<DateTime<Utc>>,
    /// `[fleet] history_hours`, when the fleet history is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_hours: Option<u32>,
}

impl Holds {
    /// The earliest time the member can answer for.
    #[must_use]
    pub fn since(&self) -> DateTime<Utc> {
        self.history_since
            .map_or(self.memory_since, |h| h.min(self.memory_since))
    }
}

/// Since when the dialogs of `dialogs` are whole, for a run started at
/// `started`: the start, or the oldest dialog's start when that is earlier
/// (a capture file read from its beginning), or the oldest dialog held once
/// the store evicted one.
#[must_use]
pub fn memory_since(dialogs: &DialogStore, started: DateTime<Utc>) -> DateTime<Utc> {
    let oldest = dialogs.iter().map(|d| d.created_at).min();
    if dialogs.total_capacity_dialogs_evicted() == 0 {
        oldest.map_or(started, |o| o.min(started))
    } else {
        oldest.unwrap_or(started)
    }
}

/// What a member holds now, for its heartbeat: memory, and the fleet
/// history when `history` is on.
#[must_use]
pub fn holds(
    dialogs: &RwLock<DialogStore>,
    started: DateTime<Utc>,
    history: Option<&HistoryPlan>,
) -> Holds {
    let memory = memory_since(&dialogs.read(), started);
    let history_since = history
        .and_then(|plan| history_files(&plan.base).ok())
        .and_then(|files| files.iter().filter_map(|f| f.first).min());
    Holds {
        memory_since: memory,
        history_since,
        history_hours: history.map(|plan| plan.hours),
    }
}

/// Whether a drill-down found what the window holds, or found the window
/// gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The member looked; `dialogs` is what it found.
    Answered,
    /// The window ends before anything the member holds, in memory or in
    /// capture files, and nothing was found.
    AgedOut,
}

/// Where a dialog of an answer was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The run's dialog store.
    Memory,
    /// The run's capture files.
    CaptureFiles,
}

/// One dialog of an answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Found {
    /// Where it was found.
    pub source: Source,
    /// Its Call-ID.
    pub call_id: String,
    /// The member's REST dialog answer for it.
    pub dialog: serde_json::Value,
    /// The field groups a capture file could not fill: `media` when the
    /// files hold no RTP of the call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unfilled: Vec<String>,
}

/// A capture file a drill-down could not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unread {
    /// The file's name, never its path.
    pub file: String,
    /// Why.
    pub reason: String,
}

/// What a drill-down read of the capture files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRead {
    /// Files of the `-O` base kept.
    pub files_total: usize,
    /// Files whose packets overlap the window.
    pub files_in_window: usize,
    /// Files read to the end.
    pub files_read: usize,
    /// Bytes of the files read.
    pub bytes_read: u64,
    /// `[fleet] drill_max_mib`, in bytes.
    pub max_bytes: u64,
    /// Whether the byte cap left a file of the window unread.
    pub cut_by_byte_cap: bool,
    /// Whether the read stopped at [`READ_DEADLINE`].
    pub cut_by_deadline: bool,
    /// Files that could not be read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<Unread>,
}

/// A member's answer to a drill-down.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DrillAnswer {
    /// [`DRILL_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Answered, or the window is gone.
    pub status: Status,
    /// What the member holds.
    pub holds: Holds,
    /// The dialogs found, oldest first, at most the question's limit.
    pub dialogs: Vec<Found>,
    /// Dialogs that matched, listed or not.
    pub matched: usize,
    /// What was read of the capture files, when the fleet history is on and
    /// the window reached them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<HistoryRead>,
    /// True only when nothing the window could hold was left out.
    pub complete: bool,
    /// Why the answer is not complete, one reason a line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
}

/// The run's stores and start, which an answer reads.
pub struct Memory<'a> {
    /// The dialogs the run holds.
    pub dialogs: &'a RwLock<DialogStore>,
    /// The streams the run holds.
    pub streams: &'a RwLock<StreamStore>,
    /// When the run started.
    pub started: DateTime<Utc>,
}

/// The dialogs of `dialogs` that `query` and `filter` select, oldest first,
/// each as its REST dialog answer, and how many the dialog store refused at
/// its cap.
fn from_memory(
    query: &DrillQuery,
    filter: Option<&crate::sip::dsl::FilterExpr>,
    memory: &Memory<'_>,
) -> (Vec<Found>, DateTime<Utc>, u64) {
    let dialogs = memory.dialogs.read();
    let streams = memory.streams.read();
    let since = memory_since(&dialogs, memory.started);
    let found = select(query, filter, &dialogs, &streams, Source::Memory);
    (found, since, dialogs.total_capacity_dialogs_dropped())
}

/// The dialogs of a store pair that `query` and `filter` select, oldest
/// first, each as its REST dialog answer, found in `source`.
fn select(
    query: &DrillQuery,
    filter: Option<&crate::sip::dsl::FilterExpr>,
    dialogs: &DialogStore,
    streams: &StreamStore,
    source: Source,
) -> Vec<Found> {
    let selection = crate::sip::dsl::select_dialogs(filter, dialogs, streams);
    let mut found: Vec<(DateTime<Utc>, Found)> = selection
        .dialogs
        .iter()
        .filter(|(d, _)| query.admits(&d.call_id, d.created_at))
        .filter_map(|(d, linked)| {
            let text = crate::output::api::dialog_answer(d, &d.call_id, streams);
            let dialog = serde_json::from_str(&text).ok()?;
            let unfilled = if source == Source::CaptureFiles && linked.is_empty() {
                vec!["media".to_string()]
            } else {
                Vec::new()
            };
            Some((
                d.created_at,
                Found {
                    source,
                    call_id: d.call_id.clone(),
                    dialog,
                    unfilled,
                },
            ))
        })
        .collect();
    crate::sort::sort_by_dyn(&mut found, &mut |a, b| {
        a.0.cmp(&b.0).then_with(|| a.1.call_id.cmp(&b.1.call_id))
    });
    found.into_iter().map(|(_, f)| f).collect()
}

/// Releases [`READING`] when dropped.
struct ReadingGuard;

impl Drop for ReadingGuard {
    fn drop(&mut self) {
        READING.store(false, Ordering::Release);
    }
}

/// The capture files of `plan` that overlap `query`'s window, read oldest
/// first into one scratch store pair until the byte cap or `deadline`,
/// and the dialogs they select.
fn from_history(
    query: &DrillQuery,
    filter: Option<&crate::sip::dsl::FilterExpr>,
    plan: &HistoryPlan,
    files: &[HistoryFile],
    deadline: Instant,
) -> (Vec<Found>, HistoryRead) {
    let in_window: Vec<&HistoryFile> = files
        .iter()
        .filter(|f| f.last >= query.after && f.first.is_none_or(|first| first < query.before))
        .collect();
    let mut read = HistoryRead {
        files_total: files.len(),
        files_in_window: in_window.len(),
        files_read: 0,
        bytes_read: 0,
        max_bytes: plan.max_bytes,
        cut_by_byte_cap: false,
        cut_by_deadline: false,
        unread: Vec::new(),
    };
    let scratch_dialogs = Arc::new(RwLock::new(DialogStore::new(SCRATCH_DIALOGS, true)));
    let scratch_streams = Arc::new(RwLock::new(StreamStore::new(SCRATCH_DIALOGS)));
    let newest = files.last().map(|f| f.path.clone());
    let options = crate::pipeline::PipelineOptions::default();
    let stop = || (Instant::now() >= deadline).then(|| "the deadline passed".to_string());
    for file in in_window {
        if read.bytes_read.saturating_add(file.bytes) > plan.max_bytes {
            read.cut_by_byte_cap = true;
            break;
        }
        if Instant::now() >= deadline {
            read.cut_by_deadline = true;
            break;
        }
        let name = file
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        let outcome = crate::capture::replay::read_into_stores_until(
            &file.path,
            &options,
            &scratch_dialogs,
            &scratch_streams,
            &std::sync::atomic::AtomicU64::new(0),
            &stop,
        );
        read.bytes_read = read.bytes_read.saturating_add(file.bytes);
        // The file the writer holds open ends in a record it has not finished,
        // which is no reason to call the answer partial.
        let partial = (newest.as_ref() != Some(&file.path))
            .then(|| outcome.why_partial())
            .flatten();
        if outcome.error.is_none()
            && let Some(why) = partial
        {
            read.unread.push(Unread {
                file: crate::capture::sweep::bound(&name),
                reason: crate::capture::sweep::bound(&format!(
                    "{}{why}",
                    crate::capture::sweep::READ_IN_PART
                )),
            });
        }
        match outcome.error {
            None => read.files_read += 1,
            Some(_) if Instant::now() >= deadline => {
                read.cut_by_deadline = true;
                break;
            }
            // The file the writer holds open ends in a record it has not
            // finished; what came before it was read.
            Some(_) if newest.as_ref() == Some(&file.path) && outcome.packets > 0 => {
                read.files_read += 1;
            }
            Some(e) => read.unread.push(Unread {
                file: crate::capture::sweep::bound(&name),
                reason: crate::capture::sweep::bound(&e),
            }),
        }
    }
    let dialogs = scratch_dialogs.read();
    let streams = scratch_streams.read();
    let found = select(query, filter, &dialogs, &streams, Source::CaptureFiles);
    (found, read)
}

/// The answer to `query` from `memory` and, when `history` is on and the
/// window starts before what memory holds, from the capture files, read
/// until `deadline`.
///
/// # Errors
///
/// The question's filter does not compile: a question that arrived whole
/// and was not checked.
pub fn answer(
    query: &DrillQuery,
    memory: &Memory<'_>,
    history: Option<&HistoryPlan>,
    deadline: Instant,
) -> Result<DrillAnswer, String> {
    let filter = query
        .filter
        .as_deref()
        .map(crate::sip::dsl::FilterExpr::parse)
        .transpose()
        .map_err(|e| format!("filter: {e:#}"))?;
    let (mut found, memory_since, dropped) = from_memory(query, filter.as_ref(), memory);
    let files = history.map(|plan| history_files(&plan.base));
    let mut incomplete = Vec::new();
    let mut history_read = None;
    let mut history_since = None;
    if let (Some(plan), Some(files)) = (history, files) {
        match files {
            Ok(files) => {
                history_since = files.iter().filter_map(|f| f.first).min();
                if query.after < memory_since {
                    let busy = READING.swap(true, Ordering::AcqRel);
                    if busy {
                        incomplete.push(
                            "another drill-down is reading the capture files; ask again"
                                .to_string(),
                        );
                    } else {
                        let _guard = ReadingGuard;
                        let (more, read) =
                            from_history(query, filter.as_ref(), plan, &files, deadline);
                        let held: std::collections::BTreeSet<String> =
                            found.iter().map(|f| f.call_id.clone()).collect();
                        found.extend(more.into_iter().filter(|f| !held.contains(&f.call_id)));
                        history_read = Some(read);
                    }
                }
            }
            Err(e) => incomplete.push(format!(
                "the directory of the capture files cannot be read: {e}"
            )),
        }
    }
    let holds = Holds {
        memory_since,
        history_since,
        history_hours: history.map(|plan| plan.hours),
    };
    Ok(finish(
        query,
        holds,
        found,
        dropped,
        history_read,
        incomplete,
    ))
}

/// The answer of what was found: the limit, the reasons it is not
/// complete, its status, and the cut to [`MAX_ANSWER_BYTES`].
fn finish(
    query: &DrillQuery,
    holds: Holds,
    mut found: Vec<Found>,
    dropped: u64,
    history: Option<HistoryRead>,
    mut incomplete: Vec<String>,
) -> DrillAnswer {
    let since = holds.since();
    if query.after < since {
        incomplete.push(format!(
            "this member holds calls from {} on; the window starts before it",
            since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ));
    }
    if dropped > 0 {
        incomplete.push(format!(
            "the dialog store refused {dropped} new dialog(s) at its --limit"
        ));
    }
    if let Some(read) = &history {
        if read.cut_by_byte_cap {
            incomplete.push(format!(
                "[fleet] drill_max_mib ({} bytes) left capture files of the window unread",
                read.max_bytes
            ));
        }
        if read.cut_by_deadline {
            incomplete.push(format!(
                "the read of the capture files stopped at its {} s deadline",
                READ_DEADLINE.as_secs()
            ));
        }
        if !read.unread.is_empty() {
            incomplete.push(format!(
                "{} capture file(s) could not be read",
                read.unread.len()
            ));
        }
    }
    let matched = found.len();
    if matched > query.limit {
        found.truncate(query.limit);
        incomplete.push(format!(
            "{matched} dialogs matched and the answer lists the first {}",
            query.limit
        ));
    }
    let status = if found.is_empty() && query.before <= since {
        Status::AgedOut
    } else {
        Status::Answered
    };
    let mut answer = DrillAnswer {
        schema_version: DRILL_SCHEMA_VERSION,
        status,
        holds,
        dialogs: found,
        matched,
        history,
        complete: false,
        incomplete,
    };
    let mut cut = false;
    while !answer.dialogs.is_empty()
        && serde_json::to_vec(&answer).map_or(usize::MAX, |b| b.len()) > MAX_ANSWER_BYTES
    {
        answer.dialogs.pop();
        cut = true;
    }
    if cut {
        answer.incomplete.push(format!(
            "the answer was cut to {} dialog(s) to fit {MAX_ANSWER_BYTES} bytes",
            answer.dialogs.len()
        ));
    }
    answer.complete = answer.incomplete.is_empty();
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn at(text: &str) -> Result<DateTime<Utc>, Box<dyn std::error::Error>> {
        Ok(DateTime::parse_from_rfc3339(text)?.with_timezone(&Utc))
    }

    fn query(call_id: &str, after: &str, before: &str) -> Result<DrillQuery, String> {
        DrillQuery::new(Some(call_id), None, Some(after), Some(before), None)
    }

    /// The Call-ID of the one call in `sip-rtp-g711.pcap`.
    const CALL: &str = "1-1966@10.0.2.20";

    fn sample(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/pcap-samples")
            .join(name)
    }

    /// The stores of `pcap`, read whole.
    fn stores(pcap: &Path) -> (Arc<RwLock<DialogStore>>, Arc<RwLock<StreamStore>>) {
        let dialogs = Arc::new(RwLock::new(DialogStore::new(1000, true)));
        let streams = Arc::new(RwLock::new(StreamStore::new(1000)));
        let _ = crate::capture::replay::read_into_stores(
            pcap,
            &crate::pipeline::PipelineOptions::default(),
            &dialogs,
            &streams,
            &std::sync::atomic::AtomicU64::new(0),
        );
        (dialogs, streams)
    }

    fn call_start(dialogs: &RwLock<DialogStore>) -> Result<DateTime<Utc>, String> {
        dialogs
            .read()
            .get(CALL)
            .map(|d| d.created_at)
            .ok_or_else(|| "the sample holds its call".to_string())
    }

    fn deadline() -> Instant {
        Instant::now() + READ_DEADLINE
    }

    #[test]
    fn success_a_question_reads_back_from_its_target() -> TestResult {
        let q = DrillQuery::new(
            Some("a b@x"),
            Some("state == \"FAILED\""),
            Some("2026-12-19T10:00:00+01:00"),
            Some("2026-12-19T10:30:00+01:00"),
            Some(5),
        )?;
        let target = q.target();
        assert!(
            target.starts_with("/v1/fleet/drill?from=2026-12-19T09%3A00%3A00Z&to=")
                && target.contains("&call_id=a%20b%40x")
                && target.contains("&limit=5"),
            "every parameter is encoded: {target}"
        );
        Ok(())
    }

    /// A question's call_id, filter, after, before and limit, and the
    /// refusal it gets.
    type Case<'a> = (
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        Option<usize>,
        &'a str,
    );

    #[test]
    fn failure_a_question_needs_a_window_and_a_subject() {
        let after = Some("2026-12-19T10:00:00Z");
        let before = Some("2026-12-19T11:00:00Z");
        let cases: [Case<'_>; 9] = [
            (Some("c"), None, None, before, None, "from is required"),
            (Some("c"), None, after, None, None, "to is required"),
            (
                None,
                None,
                after,
                before,
                None,
                "name a call_id or a filter",
            ),
            (Some("c"), None, before, after, None, "later than from"),
            (Some("c"), None, after, after, None, "later than from"),
            (
                Some("c"),
                None,
                Some("2026-12-18T10:00:00Z"),
                before,
                None,
                "at most 86400",
            ),
            (Some("c"), None, Some("yesterday"), before, None, "from:"),
            (Some("c"), None, after, before, Some(0), "outside 1 to 100"),
            (None, Some("state =="), after, before, None, "filter:"),
        ];
        for (call_id, filter, a, b, limit, why) in cases {
            let got = DrillQuery::new(call_id, filter, a, b, limit);
            assert!(
                got.as_ref().is_err_and(|e| e.contains(why)),
                "refused with {why:?}: {got:?}"
            );
        }
    }

    #[test]
    fn failure_a_call_id_with_a_control_character_or_too_long_is_refused() {
        let w = (Some("2026-12-19T10:00:00Z"), Some("2026-12-19T11:00:00Z"));
        let long = "x".repeat(MAX_CALL_ID_CHARS + 1);
        for bad in ["a\nb", "", long.as_str()] {
            assert!(
                DrillQuery::new(Some(bad), None, w.0, w.1, None).is_err(),
                "{bad:?} is refused"
            );
        }
    }

    #[test]
    fn edge_a_window_of_exactly_a_day_is_accepted() {
        assert!(
            query("c", "2026-12-18T10:00:00Z", "2026-12-19T10:00:00Z").is_ok(),
            "86400 s is the largest window, and it is allowed"
        );
    }

    #[test]
    fn success_memory_answers_a_call_it_holds() -> TestResult {
        let (dialogs, streams) = stores(&sample("sip-rtp-g711.pcap"));
        let start = call_start(&dialogs)?;
        let q = DrillQuery {
            call_id: Some(CALL.to_string()),
            filter: None,
            after: start,
            before: start + chrono::Duration::seconds(60),
            limit: DEFAULT_LIMIT,
        };
        let memory = Memory {
            dialogs: &dialogs,
            streams: &streams,
            started: Utc::now(),
        };
        let got = answer(&q, &memory, None, deadline())?;
        assert_eq!(got.status, Status::Answered, "{got:?}");
        assert_eq!(got.dialogs.len(), 1, "the call: {got:?}");
        assert_eq!(got.dialogs[0].source, Source::Memory, "from memory");
        let rest = crate::output::api::dialog_answer(
            dialogs.read().get(CALL).ok_or("held")?,
            CALL,
            &streams.read(),
        );
        assert_eq!(
            got.dialogs[0].dialog,
            serde_json::from_str::<serde_json::Value>(&rest)?,
            "the member's own REST dialog answer, field for field"
        );
        assert!(got.complete, "nothing left out: {:?}", got.incomplete);
        Ok(())
    }

    #[test]
    fn success_a_filter_selects_and_a_window_bounds() -> TestResult {
        let (dialogs, streams) = stores(&sample("sip-rtp-g711.pcap"));
        let start = call_start(&dialogs)?;
        let memory = Memory {
            dialogs: &dialogs,
            streams: &streams,
            started: Utc::now(),
        };
        let mut q = DrillQuery {
            call_id: None,
            filter: Some(format!("call_id == \"{CALL}\"")),
            after: start,
            before: start + chrono::Duration::seconds(1),
            limit: DEFAULT_LIMIT,
        };
        assert_eq!(
            answer(&q, &memory, None, deadline())?.dialogs.len(),
            1,
            "in"
        );
        q.after = start + chrono::Duration::seconds(1);
        q.before = start + chrono::Duration::seconds(60);
        let after = answer(&q, &memory, None, deadline())?;
        assert!(
            after.dialogs.is_empty() && after.status == Status::Answered && after.complete,
            "a window after the call's start holds it not, and is held: {after:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_a_window_before_everything_held_is_aged_out() -> TestResult {
        let (dialogs, streams) = stores(&sample("sip-rtp-g711.pcap"));
        let start = call_start(&dialogs)?;
        let memory = Memory {
            dialogs: &dialogs,
            streams: &streams,
            started: Utc::now(),
        };
        let q = DrillQuery {
            call_id: Some(CALL.to_string()),
            filter: None,
            after: start - chrono::Duration::hours(2),
            before: start - chrono::Duration::hours(1),
            limit: DEFAULT_LIMIT,
        };
        let got = answer(&q, &memory, None, deadline())?;
        assert_eq!(got.status, Status::AgedOut, "{got:?}");
        assert!(!got.complete, "and it says why: {:?}", got.incomplete);
        Ok(())
    }

    #[test]
    fn edge_a_window_that_starts_before_memory_is_incomplete() -> TestResult {
        let (dialogs, streams) = stores(&sample("sip-rtp-g711.pcap"));
        let start = call_start(&dialogs)?;
        let memory = Memory {
            dialogs: &dialogs,
            streams: &streams,
            started: Utc::now(),
        };
        let q = DrillQuery {
            call_id: Some(CALL.to_string()),
            filter: None,
            after: start - chrono::Duration::seconds(1),
            before: start + chrono::Duration::seconds(1),
            limit: DEFAULT_LIMIT,
        };
        let got = answer(&q, &memory, None, deadline())?;
        assert!(
            got.status == Status::Answered
                && got.dialogs.len() == 1
                && !got.complete
                && got
                    .incomplete
                    .iter()
                    .any(|r| r.contains("starts before it")),
            "found, and the second before the member's first call is not held: {got:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_the_limit_cuts_and_says_so() -> TestResult {
        let holds = Holds {
            memory_since: at("2026-12-19T00:00:00Z")?,
            history_since: None,
            history_hours: None,
        };
        let q = DrillQuery {
            call_id: None,
            filter: Some("call_id ~ \"x\"".to_string()),
            after: at("2026-12-19T10:00:00Z")?,
            before: at("2026-12-19T11:00:00Z")?,
            limit: 2,
        };
        let found: Vec<Found> = (0..3)
            .map(|n| Found {
                source: Source::Memory,
                call_id: format!("c{n}"),
                dialog: serde_json::json!({}),
                unfilled: Vec::new(),
            })
            .collect();
        let got = finish(&q, holds, found, 0, None, Vec::new());
        assert!(
            got.dialogs.len() == 2 && got.matched == 3 && !got.complete,
            "two listed of three, and incomplete: {got:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_an_answer_over_the_body_limit_is_cut_to_fit() -> TestResult {
        let holds = Holds {
            memory_since: at("2026-12-19T00:00:00Z")?,
            history_since: None,
            history_hours: None,
        };
        let q = DrillQuery {
            call_id: None,
            filter: Some("call_id ~ \"x\"".to_string()),
            after: at("2026-12-19T10:00:00Z")?,
            before: at("2026-12-19T11:00:00Z")?,
            limit: MAX_LIMIT,
        };
        let big = "y".repeat(MAX_ANSWER_BYTES / 4);
        let found: Vec<Found> = (0..8)
            .map(|n| Found {
                source: Source::Memory,
                call_id: format!("c{n}"),
                dialog: serde_json::json!({ "pad": big }),
                unfilled: Vec::new(),
            })
            .collect();
        let got = finish(&q, holds, found, 0, None, Vec::new());
        let bytes = serde_json::to_vec(&got)?.len();
        assert!(
            bytes <= MAX_ANSWER_BYTES && got.dialogs.len() < 8 && !got.complete,
            "{bytes} bytes, {} dialogs, {:?}",
            got.dialogs.len(),
            got.incomplete
        );
        Ok(())
    }

    #[test]
    fn edge_a_refusing_dialog_store_makes_the_answer_incomplete() -> TestResult {
        let holds = Holds {
            memory_since: at("2026-12-19T00:00:00Z")?,
            history_since: None,
            history_hours: None,
        };
        let q = query("c", "2026-12-19T10:00:00Z", "2026-12-19T11:00:00Z")?;
        let got = finish(&q, holds, Vec::new(), 3, None, Vec::new());
        assert!(
            !got.complete && got.incomplete.iter().any(|r| r.contains("refused 3")),
            "{got:?}"
        );
        Ok(())
    }

    /// A history of `names` in `dir`, each a copy of `pcap`, last written
    /// `ages` hours ago.
    fn history(
        dir: &Path,
        pcap: &Path,
        names: &[(&str, i64)],
    ) -> Result<HistoryPlan, Box<dyn std::error::Error>> {
        for (name, hours_ago) in names {
            let path = dir.join(name);
            std::fs::copy(pcap, &path)?;
            let when = std::time::SystemTime::now()
                - Duration::from_secs(u64::try_from(*hours_ago)? * 3600);
            std::fs::File::options()
                .write(true)
                .open(&path)?
                .set_modified(when)?;
        }
        Ok(HistoryPlan {
            base: dir.join("out.pcap"),
            hours: 24,
            max_bytes: 64 * 1024 * 1024,
        })
    }

    #[test]
    fn success_the_first_packet_time_is_read_from_the_head() -> TestResult {
        let (dialogs, _) = stores(&sample("sip-rtp-g711.pcap"));
        let start = call_start(&dialogs)?;
        let first = first_packet_time(&sample("sip-rtp-g711.pcap")).ok_or("a time")?;
        assert!(
            first <= start && start - first < chrono::Duration::seconds(5),
            "the capture's first packet ({first}) begins its call ({start})"
        );
        Ok(())
    }

    #[test]
    fn success_a_pcapng_head_gives_its_first_packet_at_its_resolution() -> TestResult {
        // SHB, an IDB with if_tsresol 9 (nanoseconds), one EPB at
        // 1_700_000_000.5 s.
        let mut bytes = Vec::new();
        let shb: [u32; 7] = [
            0x0A0D_0D0A,
            28,
            0x1A2B_3C4D,
            1,
            0xFFFF_FFFF,
            0xFFFF_FFFF,
            28,
        ];
        bytes.extend(shb.iter().flat_map(|w| w.to_le_bytes()));
        let mut idb = Vec::new();
        idb.extend(1u32.to_le_bytes());
        idb.extend(28u32.to_le_bytes());
        idb.extend(1u16.to_le_bytes());
        idb.extend(0u16.to_le_bytes());
        idb.extend(0u32.to_le_bytes());
        idb.extend(9u16.to_le_bytes());
        idb.extend(1u16.to_le_bytes());
        idb.extend([9u8, 0, 0, 0]);
        idb.extend(28u32.to_le_bytes());
        bytes.extend(idb);
        let units: u64 = 1_700_000_000_500_000_000;
        let epb: [u32; 8] = [
            6,
            32,
            0,
            u32::try_from(units >> 32)?,
            u32::try_from(units & 0xFFFF_FFFF)?,
            0,
            0,
            32,
        ];
        bytes.extend(epb.iter().flat_map(|w| w.to_le_bytes()));
        assert_eq!(
            first_packet_in(&bytes),
            DateTime::from_timestamp(1_700_000_000, 500_000_000),
            "nanosecond units"
        );
        Ok(())
    }

    #[test]
    fn failure_a_head_that_is_no_capture_gives_no_time() {
        for head in [&b""[..], b"GIF89a", &[0xd4, 0xc3, 0xb2, 0xa1, 0, 0][..]] {
            assert_eq!(first_packet_in(head), None, "{head:?}");
        }
    }

    #[test]
    fn success_the_history_lists_the_bases_files_only() -> TestResult {
        let dir = tempfile::tempdir()?;
        let plan = history(
            dir.path(),
            &sample("sip-rtp-g711.pcap"),
            &[("out.pcap", 3), ("out_00001.pcap", 2), ("other.pcap", 1)],
        )?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            dir.path().join("other.pcap"),
            dir.path().join("out_00002.pcap"),
        )?;
        let names: Vec<String> = history_files(&plan.base)?
            .iter()
            .filter_map(|f| f.path.file_name()?.to_str().map(str::to_string))
            .collect();
        assert_eq!(
            names,
            ["out.pcap", "out_00001.pcap"],
            "oldest first; another file and a link are not the history's"
        );
        Ok(())
    }

    #[test]
    fn success_pruning_deletes_old_files_of_any_run_and_keeps_the_newest() -> TestResult {
        let dir = tempfile::tempdir()?;
        let plan = history(
            dir.path(),
            &sample("sip-rtp-g711.pcap"),
            &[
                ("out.pcap", 50),
                ("out_00001.pcap", 30),
                ("out_00002.pcap", 2),
                ("keep.pcap", 90),
            ],
        )?;
        let pruned = prune(&plan, Utc::now())?;
        assert_eq!(pruned.deleted.len(), 2, "the two past 24 h: {pruned:?}");
        assert!(
            dir.path().join("out_00002.pcap").exists() && dir.path().join("keep.pcap").exists(),
            "the recent file and the file of another name stay"
        );
        Ok(())
    }

    #[test]
    fn edge_pruning_never_deletes_the_newest_however_old() -> TestResult {
        let dir = tempfile::tempdir()?;
        let plan = history(
            dir.path(),
            &sample("sip-rtp-g711.pcap"),
            &[("out.pcap", 100), ("out_00001.pcap", 99)],
        )?;
        let pruned = prune(&plan, Utc::now())?;
        assert_eq!(
            pruned.deleted,
            [dir.path().join("out.pcap")],
            "the open file of a quiet capture stays"
        );
        Ok(())
    }

    #[test]
    fn success_a_call_gone_from_memory_is_found_in_the_capture_files() -> TestResult {
        let dir = tempfile::tempdir()?;
        let pcap = sample("sip-rtp-g711.pcap");
        let plan = history(dir.path(), &pcap, &[("out.pcap", 1), ("out_00001.pcap", 0)])?;
        let (held, _) = stores(&pcap);
        let start = call_start(&held)?;
        let empty_dialogs = RwLock::new(DialogStore::new(10, true));
        let empty_streams = RwLock::new(StreamStore::new(10));
        let memory = Memory {
            dialogs: &empty_dialogs,
            streams: &empty_streams,
            started: Utc::now(),
        };
        let q = DrillQuery {
            call_id: Some(CALL.to_string()),
            filter: None,
            after: start - chrono::Duration::seconds(1),
            before: start + chrono::Duration::seconds(1),
            limit: DEFAULT_LIMIT,
        };
        let got = answer(&q, &memory, Some(&plan), deadline())?;
        assert!(
            got.dialogs.len() == 1 && got.dialogs[0].source == Source::CaptureFiles,
            "found once, in the files: {got:?}"
        );
        let read = got.history.ok_or("the files were read")?;
        assert_eq!((read.files_in_window, read.files_read), (2, 2), "{read:?}");
        Ok(())
    }

    #[test]
    fn edge_the_byte_cap_leaves_files_unread_and_says_so() -> TestResult {
        let dir = tempfile::tempdir()?;
        let pcap = sample("sip-rtp-g711.pcap");
        let mut plan = history(dir.path(), &pcap, &[("out.pcap", 0)])?;
        plan.max_bytes = 1;
        let (held, _) = stores(&pcap);
        let start = call_start(&held)?;
        let empty_dialogs = RwLock::new(DialogStore::new(10, true));
        let empty_streams = RwLock::new(StreamStore::new(10));
        let memory = Memory {
            dialogs: &empty_dialogs,
            streams: &empty_streams,
            started: Utc::now(),
        };
        let q = DrillQuery {
            call_id: Some(CALL.to_string()),
            filter: None,
            after: start - chrono::Duration::seconds(1),
            before: start + chrono::Duration::seconds(1),
            limit: DEFAULT_LIMIT,
        };
        let got = answer(&q, &memory, Some(&plan), deadline())?;
        assert!(
            got.dialogs.is_empty()
                && !got.complete
                && got
                    .history
                    .as_ref()
                    .is_some_and(|h| h.cut_by_byte_cap && h.files_read == 0),
            "nothing read past the cap, and the answer says so: {got:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_a_passed_deadline_reads_no_file() -> TestResult {
        let dir = tempfile::tempdir()?;
        let pcap = sample("sip-rtp-g711.pcap");
        let plan = history(dir.path(), &pcap, &[("out.pcap", 0)])?;
        let (held, _) = stores(&pcap);
        let start = call_start(&held)?;
        let empty_dialogs = RwLock::new(DialogStore::new(10, true));
        let empty_streams = RwLock::new(StreamStore::new(10));
        let memory = Memory {
            dialogs: &empty_dialogs,
            streams: &empty_streams,
            started: Utc::now(),
        };
        let q = DrillQuery {
            call_id: Some(CALL.to_string()),
            filter: None,
            after: start - chrono::Duration::seconds(1),
            before: start + chrono::Duration::seconds(1),
            limit: DEFAULT_LIMIT,
        };
        let got = answer(&q, &memory, Some(&plan), Instant::now())?;
        assert!(
            !got.complete && got.history.as_ref().is_some_and(|h| h.cut_by_deadline),
            "{got:?}"
        );
        Ok(())
    }

    #[test]
    fn failure_history_needs_an_output_file_that_rotates() {
        let on = crate::config::FleetConfig {
            drill_history: Some(true),
            ..crate::config::FleetConfig::default()
        };
        assert!(
            HistoryPlan::resolve(&on, None, true).is_err_and(|e| e.contains("needs -O")),
            "no -O"
        );
        assert!(
            HistoryPlan::resolve(&on, Some("-"), true).is_err_and(|e| e.contains("needs -O")),
            "-O to stdout"
        );
        assert!(
            HistoryPlan::resolve(&on, Some("/var/x.pcap"), false)
                .is_err_and(|e| e.contains("--split")),
            "no --split"
        );
        let bad_hours = crate::config::FleetConfig {
            history_hours: Some(MAX_HISTORY_HOURS + 1),
            ..on.clone()
        };
        assert!(
            HistoryPlan::resolve(&bad_hours, Some("/var/x.pcap"), true)
                .is_err_and(|e| e.contains("history_hours")),
            "past a week"
        );
        let bad_mib = crate::config::FleetConfig {
            drill_max_mib: Some(0),
            ..on
        };
        assert!(
            HistoryPlan::resolve(&bad_mib, Some("/var/x.pcap"), true)
                .is_err_and(|e| e.contains("drill_max_mib")),
            "zero"
        );
    }

    #[test]
    fn success_history_is_off_unless_asked_and_takes_its_defaults() -> TestResult {
        let off = crate::config::FleetConfig::default();
        assert_eq!(HistoryPlan::resolve(&off, None, false)?, None, "off");
        let on = crate::config::FleetConfig {
            drill_history: Some(true),
            ..off
        };
        let plan = HistoryPlan::resolve(&on, Some("/var/x.pcap"), true)?.ok_or("on")?;
        assert_eq!(
            (plan.hours, plan.max_bytes),
            (DEFAULT_HISTORY_HOURS, DEFAULT_MAX_MIB * 1024 * 1024),
            "a day and 64 MiB"
        );
        Ok(())
    }
}
