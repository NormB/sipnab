// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Compaction: the many small files of a closed day become a few large
//! ones.
//!
//! A filing writes one file for each class and day, so a day of filings
//! every 60 seconds is 1,440 files, and a question opens at most
//! [`MAX_FILES_PER_QUESTION`](super::MAX_FILES_PER_QUESTION) of them
//! (FD-06, OPS-20). Once a day is closed ([`is_closed`]), its files are
//! read in groups of about [`COMPACT_TARGET_BYTES`] and each group is
//! written again as one file that holds every row of the group once.
//!
//! # A question never sees a row twice, nor misses one
//!
//! A group is compacted in three steps, each of which leaves the store
//! answering every row once:
//!
//! 1. The new file is written under a hidden name, `.<name>.compacting`,
//!    which no listing reads.
//! 2. A plan, `.compact-<name>.list`, names the files of the group. From
//!    then on, a listing that sees `<name>` leaves the files of the plan
//!    out; before `<name>` is there, the plan hides nothing.
//! 3. The new file is renamed to `<name>`. A listing reads the directory
//!    once, so it sees either the group's files or the new file.
//!
//! The files of the group stay on disk until the plan is
//! [`COMPACT_GRACE`] old ([`History::settle_compaction`]), so a question
//! that listed them before step 3 still reads them. A stop at any point is
//! taken up by [`History::open`].
//!
//! # The bounds of one pass
//!
//! One pass reads at most [`COMPACT_PASS_BYTES`] of the files of a class,
//! newest closed day first, so the filing that waits for it waits a
//! bounded time. The files of a day are compacted over as many passes as
//! that takes.

use std::collections::BTreeSet;
use std::path::Path;

use chrono::NaiveDate;

use super::{
    CHUNK_BYTES, History, IntervalName, Query, Row, encode, is_staged, names, parse_date_dir,
    sealed_lines, sorted,
};

/// The bytes of files one compacted file is made from, about: files are
/// added to a group until it holds this many.
pub const COMPACT_TARGET_BYTES: u64 = 16 * 1024 * 1024;

/// The most bytes of the files of one class one compaction pass reads,
/// about: the last group may take it past this by a group.
pub const COMPACT_PASS_BYTES: u64 = 2 * COMPACT_TARGET_BYTES;

/// How long the files a compacted file replaced stay on disk, so that a
/// question that listed them before still reads them.
pub const COMPACT_GRACE: std::time::Duration = std::time::Duration::from_secs(600);

/// What the name of a compaction plan starts with.
const PLAN_PREFIX: &str = ".compact-";

/// What the name of a compaction plan ends with.
const PLAN_SUFFIX: &str = ".list";

/// What a compacted file's hidden name ends with, before its rename.
const HIDDEN_SUFFIX: &str = ".compacting";

/// The first line of a plan.
const PLAN_HEADER: &str = "sipnab history compaction 1";

/// Whether a file of the day `date` is compacted on `today`: the day ended
/// a whole day ago, so no filing of the day is still expected.
#[must_use]
pub fn is_closed(date: NaiveDate, today: NaiveDate) -> bool {
    date.succ_opt()
        .and_then(|next| next.succ_opt())
        .is_some_and(|after| after <= today)
}

/// The name of the plan of the compacted file `name`.
fn plan_name(name: &str) -> String {
    format!("{PLAN_PREFIX}{name}{PLAN_SUFFIX}")
}

/// The hidden name the compacted file `name` is written under.
fn hidden_name(name: &str) -> String {
    format!(".{name}{HIDDEN_SUFFIX}")
}

/// The compacted file a plan's name `name` is for, if it is a plan's name.
fn planned(name: &str) -> Option<&str> {
    name.strip_prefix(PLAN_PREFIX)?
        .strip_suffix(PLAN_SUFFIX)
        .filter(|out| IntervalName::parse(out).is_some())
}

/// The compacted file the hidden name `name` is for, if it is one.
fn hidden_for(name: &str) -> Option<&str> {
    name.strip_prefix('.')?
        .strip_suffix(HIDDEN_SUFFIX)
        .filter(|out| IntervalName::parse(out).is_some())
}

/// Whether `name` is a file compaction writes in a day: a plan or a
/// compacted file not yet renamed.
#[must_use]
pub fn is_compaction_file(name: &str) -> bool {
    planned(name).is_some() || hidden_for(name).is_some()
}

/// The text of a plan that names the files `inputs`.
fn plan_text(inputs: &[String]) -> String {
    let mut text = format!("{PLAN_HEADER}\n");
    for input in inputs {
        text.push_str(input);
        text.push('\n');
    }
    text
}

/// The files the plan `text` names, if it is a plan this module wrote.
fn plan_inputs(text: &str) -> Option<Vec<String>> {
    let mut lines = text.lines();
    if lines.next()? != PLAN_HEADER {
        return None;
    }
    lines
        .map(|line| IntervalName::parse(line).map(|_| line.to_string()))
        .collect()
}

/// The plans of one day directory.
#[derive(Debug, Default)]
pub(super) struct Plans {
    /// Each plan: the compacted file and the files it replaced.
    plans: Vec<(String, Vec<String>)>,
}

impl Plans {
    /// The plans among `entries`, the names of the day directory `day`. A
    /// plan that cannot be read or does not parse is passed over: it hides
    /// nothing.
    pub(super) fn of(day: &Path, entries: &[(String, bool)]) -> Self {
        let mut plans = Vec::new();
        for (entry, is_dir) in entries {
            let Some(out) = planned(entry).filter(|_| !is_dir) else {
                continue;
            };
            let inputs = std::fs::read_to_string(day.join(entry))
                .ok()
                .and_then(|text| plan_inputs(&text));
            if let Some(inputs) = inputs {
                plans.push((out.to_string(), inputs));
            }
        }
        Self { plans }
    }

    /// Whether the file `name` is hidden: a plan names it, and that plan's
    /// compacted file is among `entries`.
    pub(super) fn hides(&self, name: &str, entries: &[(String, bool)]) -> bool {
        self.plans.iter().any(|(out, inputs)| {
            inputs.iter().any(|input| input == name)
                && entries
                    .iter()
                    .any(|(entry, is_dir)| !is_dir && entry == out)
        })
    }

    /// Whether the day has a plan.
    fn is_empty(&self) -> bool {
        self.plans.is_empty()
    }
}

/// What one compaction pass of one class did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Compacted {
    /// The files read and replaced.
    pub files_in: usize,
    /// The compacted files written.
    pub files_out: usize,
    /// The rows in them.
    pub rows: usize,
    /// The bytes of the files read.
    pub bytes_read: u64,
    /// The replaced files removed once their grace ended.
    pub removed: usize,
    /// What could not be done, with the reason.
    pub left: Vec<String>,
}

/// Write `text` to `path` for the owner alone, whole or not at all, and
/// wait until it and its directory are on disk. It goes through a staged
/// file, which [`History::open`] removes after a stop.
fn write_synced(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let staged = path.with_file_name(format!(".{name}.partial"));
    let _ = std::fs::remove_file(&staged);
    let result = (|| {
        let mut file = crate::app::fleet_center::create_private(&staged)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&staged, path)?;
        crate::capture::atomic::sync_parent_dir(path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result
}

impl History {
    /// Take up what a stopped compaction left in every day of every class:
    /// a compacted file whose plan is on disk is renamed into place, and
    /// one with no plan is removed. Called by [`History::open`].
    ///
    /// # Errors
    ///
    /// A directory cannot be read, or a file renamed or removed.
    pub(super) fn recover_compaction(&self) -> std::io::Result<()> {
        for class in super::CLASSES {
            for (_, day) in self.day_dirs(class)? {
                let entries = names(&day)?;
                for (entry, is_dir) in &entries {
                    let Some(out) = hidden_for(entry).filter(|_| !is_dir) else {
                        continue;
                    };
                    let has_plan = entries.iter().any(|(name, _)| *name == plan_name(out));
                    if has_plan {
                        std::fs::rename(day.join(entry), day.join(out))?;
                    } else {
                        std::fs::remove_file(day.join(entry))?;
                    }
                    crate::capture::atomic::sync_parent_dir(&day.join(out))?;
                }
                // A plan whose compacted file is nowhere would hide nothing;
                // it goes.
                let entries = names(&day)?;
                for (entry, _) in &entries {
                    if let Some(out) = planned(entry)
                        && !entries.iter().any(|(name, _)| name == out)
                    {
                        std::fs::remove_file(day.join(entry))?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Remove the files of the class `class` that compacted files replaced
    /// at least [`COMPACT_GRACE`] before `now`, and then their plans.
    pub fn settle_compaction(&self, class: &str, now: std::time::SystemTime) -> Compacted {
        let mut out = Compacted::default();
        let days = match self.day_dirs(class) {
            Ok(days) => days,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
            Err(e) => {
                out.left.push(format!("{class}: {e}"));
                return out;
            }
        };
        for (date_dir, day) in days {
            let entries = match names(&day) {
                Ok(entries) => entries,
                Err(e) => {
                    out.left.push(format!("{class}/{date_dir}: {e}"));
                    continue;
                }
            };
            for (entry, _) in &entries {
                let Some(compacted) = planned(entry) else {
                    continue;
                };
                let rel = format!("{class}/{date_dir}/{entry}");
                let plan = day.join(entry);
                let due = std::fs::metadata(&plan)
                    .and_then(|meta| meta.modified())
                    .map(|at| now.duration_since(at).is_ok_and(|age| age >= COMPACT_GRACE));
                match due {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        out.left.push(format!("{rel}: {e}"));
                        continue;
                    }
                }
                if !entries.iter().any(|(name, _)| name == compacted) {
                    // The plan hides nothing; it goes.
                    let why = match std::fs::remove_file(&plan) {
                        Ok(()) => "its compacted file is not there; the plan was removed".into(),
                        Err(e) => format!("its compacted file is not there: {e}"),
                    };
                    out.left.push(format!("{rel}: {why}"));
                    continue;
                }
                let inputs = match std::fs::read_to_string(&plan) {
                    Ok(text) => plan_inputs(&text),
                    Err(e) => {
                        out.left.push(format!("{rel}: {e}"));
                        continue;
                    }
                };
                let Some(inputs) = inputs else {
                    out.left.push(format!("{rel}: not a plan this build reads"));
                    continue;
                };
                let mut kept = false;
                for input in &inputs {
                    match std::fs::remove_file(day.join(input)) {
                        Ok(()) => out.removed += 1,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            out.left.push(format!("{class}/{date_dir}/{input}: {e}"));
                            kept = true;
                        }
                    }
                }
                // The plan goes only once every file it hides is gone; the
                // removals are on disk before it goes.
                let gone = !kept
                    && crate::capture::atomic::sync_parent_dir(&plan)
                        .and_then(|()| std::fs::remove_file(&plan))
                        .is_ok();
                if !gone && !kept {
                    out.left
                        .push(format!("{rel}: the plan could not be removed"));
                }
            }
        }
        out
    }

    /// One compaction pass of the class of `R` on the day `today`: the
    /// files of the closed days ([`is_closed`]), newest day first, are
    /// compacted in groups until `budget` bytes of files were read. A day
    /// with a plan that has not settled is passed over.
    ///
    /// The caller holds the filing gate, so no filing writes a file of the
    /// class meanwhile.
    pub fn compact<R: Row>(&self, today: NaiveDate, budget: u64) -> Compacted {
        let mut out = Compacted::default();
        let mut budget = budget;
        let days = match self.day_dirs(R::CLASS) {
            Ok(days) => days,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
            Err(e) => {
                out.left.push(format!("{}: {e}", R::CLASS));
                return out;
            }
        };
        let mut closed: Vec<(NaiveDate, String)> = days
            .into_iter()
            .filter_map(|(name, _)| parse_date_dir(&name).map(|date| (date, name)))
            .filter(|(date, _)| is_closed(*date, today))
            .collect();
        closed.sort();
        for (_, date_dir) in closed.into_iter().rev() {
            if budget == 0 {
                break;
            }
            let rel_dir = format!("{}/{date_dir}", R::CLASS);
            let day = self.dir.join(&rel_dir);
            let entries = match names(&day) {
                Ok(entries) => entries,
                Err(e) => {
                    out.left.push(format!("{rel_dir}: {e}"));
                    continue;
                }
            };
            if !Plans::of(&day, &entries).is_empty() {
                continue;
            }
            for group in groups_of(&day, &entries) {
                if budget == 0 {
                    break;
                }
                let bytes: u64 = group.iter().map(|(_, bytes)| bytes).sum();
                let names: Vec<String> = group.into_iter().map(|(name, _)| name).collect();
                match self.compact_group::<R>(&rel_dir, &names) {
                    Ok(rows) => {
                        out.files_in += names.len();
                        out.files_out += 1;
                        out.rows += rows;
                    }
                    Err(e) => out.left.push(format!("{rel_dir}: {e}")),
                }
                out.bytes_read += bytes;
                budget = budget.saturating_sub(bytes);
            }
        }
        out
    }

    /// Compact the files `inputs` of the day directory `rel_dir` into one
    /// file, and return how many rows it holds.
    fn compact_group<R: Row>(&self, rel_dir: &str, inputs: &[String]) -> Result<usize, String> {
        let day = self.dir.join(rel_dir);
        let mut given = BTreeSet::new();
        let mut rows: Vec<R> = Vec::new();
        for input in inputs {
            let decoded = self.read::<R>(&format!("{rel_dir}/{input}"), &Query::all())?;
            rows.extend(decoded.rows.into_iter().filter(|row| {
                let (stream, seq, at) = row.identity();
                given.insert((row.member().to_string(), stream.to_string(), seq, at))
            }));
        }
        if rows.is_empty() {
            return Err("the files hold no row".to_string());
        }
        let rows = sorted(rows);
        let name = IntervalName::of(&rows)?.text();
        if inputs.contains(&name) {
            // One of the files holds every row of the others: the plan
            // replaces the others with it.
            let others: Vec<String> = inputs.iter().filter(|i| **i != name).cloned().collect();
            write_synced(&day.join(plan_name(&name)), &plan_text(&others))
                .map_err(|e| format!("{}: {e}", plan_name(&name)))?;
            return Ok(rows.len());
        }
        if day.join(&name).exists() {
            return Err(format!(
                "{name} exists and is not one of the files compacted"
            ));
        }
        let hidden = day.join(hidden_name(&name));
        let lines = sealed_lines(&format!("{rel_dir}/{name}"), &encode(&rows)?, CHUNK_BYTES);
        crate::app::fleet_center::write_sealed_reading(
            &hidden,
            &self.keys,
            R::KIND,
            lines.into_iter().map(Ok),
            &|staged| std::fs::read(staged),
        )
        .map_err(|e| format!("{}: {e}", hidden_name(&name)))?;
        let plan = day.join(plan_name(&name));
        let published = write_synced(&plan, &plan_text(inputs))
            .and_then(|()| std::fs::rename(&hidden, day.join(&name)))
            .and_then(|()| crate::capture::atomic::sync_parent_dir(&plan));
        if let Err(e) = published {
            // Before the rename the plan hides nothing; both go.
            if !day.join(&name).exists() {
                let _ = std::fs::remove_file(&plan);
                let _ = std::fs::remove_file(&hidden);
            }
            return Err(format!("{name}: {e}"));
        }
        Ok(rows.len())
    }
}

/// The groups the files among `entries`, the names of the day directory
/// `day`, are compacted in, each file with its bytes: files of this
/// layout under [`COMPACT_TARGET_BYTES`] / 2, in the order of their
/// earliest row, added to a group until it holds
/// [`COMPACT_TARGET_BYTES`]. A group of one file is not compacted.
fn groups_of(day: &Path, entries: &[(String, bool)]) -> Vec<Vec<(String, u64)>> {
    let mut small: Vec<(u64, String, u64)> = entries
        .iter()
        .filter(|(entry, is_dir)| !is_dir && !is_staged(entry))
        .filter_map(|(entry, _)| {
            let name = IntervalName::parse(entry)?;
            let bytes = std::fs::symlink_metadata(day.join(entry))
                .ok()
                .filter(std::fs::Metadata::is_file)?
                .len();
            (bytes < COMPACT_TARGET_BYTES / 2).then(|| (name.first_ms, entry.clone(), bytes))
        })
        .collect();
    small.sort();
    let mut out = Vec::new();
    let mut group: Vec<(String, u64)> = Vec::new();
    let mut held = 0u64;
    for (_, entry, bytes) in small {
        group.push((entry, bytes));
        held += bytes;
        if held >= COMPACT_TARGET_BYTES {
            out.push(std::mem::take(&mut group));
            held = 0;
        }
    }
    out.push(group);
    out.retain(|group| group.len() > 1);
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::{DateTime, Utc};

    use super::super::{CLASS_CALLS, CLASS_MEMBERS, History, Query};
    use super::*;
    use crate::app::fleet_calls::CallCounts;
    use crate::app::fleet_center::{Cursor, MemberRecord};
    use crate::app::fleet_intake::{IntakeKind, IntakeRecord};
    use crate::app::fleet_seal::{Keys, MasterKey};

    /// What a test returns.
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// One day in milliseconds.
    const DAY: i64 = 86_400_000;

    /// The day the rows of the tests are received on.
    const DATE_DIR: &str = "date=2026-11-11";

    /// A key whose every byte is `b`, alone.
    fn keys(b: u8) -> Arc<Keys> {
        Arc::new(Keys::new(MasterKey::from_bytes([b; 32]), Vec::new()))
    }

    /// 2026-11-11T00:00:00Z plus `ms` milliseconds.
    fn at_ms(ms: i64) -> DateTime<Utc> {
        DateTime::<Utc>::UNIX_EPOCH + chrono::TimeDelta::milliseconds(1_794_355_200_000 + ms)
    }

    /// 2026-11-11 plus `days` days.
    fn day(days: i64) -> NaiveDate {
        at_ms(days * DAY).date_naive()
    }

    /// The call record at `seq` of `member`, received `ms` milliseconds
    /// into 2026-11-11.
    fn call(member: &str, ms: i64, seq: u64) -> IntakeRecord {
        IntakeRecord {
            kind: IntakeKind::Call,
            member: member.to_string(),
            received_at: at_ms(ms),
            stream: "s".to_string(),
            seq,
            sent_at: at_ms(ms - 250),
            selected_by: "failed".to_string(),
            call: serde_json::json!({"call_id": format!("call-{seq}@example.com")}),
            keys: None,
        }
    }

    /// Heartbeat `count` of `member`, received `ms` milliseconds into
    /// 2026-11-11.
    fn beat(member: &str, ms: i64, count: u64) -> MemberRecord {
        MemberRecord {
            member: member.to_string(),
            received_at: at_ms(ms),
            peer: "192.0.2.10".to_string(),
            heartbeats: count,
            cursor: Cursor {
                stream: "s".to_string(),
                seq: count * 2,
                sent_at: at_ms(ms - 250),
            },
            heartbeat_secs: 30,
            inventory: serde_json::json!({"host": "edge.example.com"}),
            call_records: count,
            positions: crate::app::fleet_positions::Positions::default(),
            calls: Some(CallCounts::default()),
        }
    }

    /// A history store in a new directory, under key 1.
    fn store() -> Result<(tempfile::TempDir, History), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let history = History::open(&dir.path().join("center.store"), keys(1))?;
        Ok((dir, history))
    }

    /// `filings` filings of call records on 2026-11-11, each of two
    /// members, one filing a minute.
    fn file_calls(history: &History, filings: u64) -> Result<Vec<IntakeRecord>, String> {
        let mut all = Vec::new();
        for n in 1..=filings {
            let ms = i64::try_from(n).unwrap_or(0) * 60_000;
            let rows = vec![call("edge-a", ms, n), call("edge-b", ms + 1, n)];
            history.file(&rows)?;
            all.extend(rows);
        }
        Ok(all)
    }

    /// Every call record the store answers, by member, stream and position.
    fn answered(history: &History) -> Result<Vec<(String, u64)>, String> {
        let files = history.list(CLASS_CALLS, &Query::all())?;
        let answer = history.answer(&Query::all(), &files, Vec::<IntakeRecord>::new());
        if let Some((file, why)) = answer.refused.first() {
            return Err(format!("{file}: {why}"));
        }
        let mut out: Vec<(String, u64)> = answer
            .rows
            .into_iter()
            .map(|row| (row.member, row.seq))
            .collect();
        out.sort();
        Ok(out)
    }

    /// The identities of `rows`, sorted.
    fn identities(rows: &[IntakeRecord]) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = rows
            .iter()
            .map(|row| (row.member.clone(), row.seq))
            .collect();
        out.sort();
        out
    }

    /// The names in the day directory of 2026-11-11 of `class`.
    fn entries(history: &History, class: &str) -> std::io::Result<Vec<String>> {
        Ok(names(&history.dir().join(class).join(DATE_DIR))?
            .into_iter()
            .map(|(name, _)| name)
            .collect())
    }

    /// A time [`COMPACT_GRACE`] after now, when every plan is due.
    fn after_grace() -> std::time::SystemTime {
        std::time::SystemTime::now() + COMPACT_GRACE + std::time::Duration::from_secs(1)
    }

    // ----- success -----

    #[test]
    fn success_a_closed_day_of_many_filings_is_answered_from_one_file() -> TestResult {
        let (_dir, history) = store()?;
        let rows = file_calls(&history, 40)?;
        assert_eq!(
            history.list(CLASS_CALLS, &Query::all())?.len(),
            40,
            "success forty filings are forty files before compaction"
        );
        let done = history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        assert_eq!(
            (done.files_in, done.files_out, done.rows, done.left.len()),
            (40, 1, 80, 0),
            "success the forty files become one of eighty rows: {:?}",
            done.left
        );
        assert_eq!(
            history.list(CLASS_CALLS, &Query::all())?.len(),
            1,
            "success the day is listed as one file once it is compacted"
        );
        assert_eq!(
            answered(&history)?,
            identities(&rows),
            "success the compacted day answers every row once"
        );
        Ok(())
    }

    #[test]
    fn success_the_replaced_files_go_once_the_grace_ended() -> TestResult {
        let (_dir, history) = store()?;
        let rows = file_calls(&history, 5)?;
        history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        let settled = history.settle_compaction(CLASS_CALLS, after_grace());
        assert_eq!(
            (settled.removed, settled.left.len()),
            (5, 0),
            "success the five replaced files are removed after the grace: {:?}",
            settled.left
        );
        let left = entries(&history, CLASS_CALLS)?;
        assert_eq!(
            (
                left.len(),
                left.iter().all(|name| IntervalName::parse(name).is_some())
            ),
            (1, true),
            "success one file of the store is left, and no plan: {left:?}"
        );
        assert_eq!(
            answered(&history)?,
            identities(&rows),
            "success the settled day still answers every row once"
        );
        Ok(())
    }

    #[test]
    fn success_heartbeats_are_compacted_with_every_beat_kept() -> TestResult {
        let (_dir, history) = store()?;
        for n in 1..=12u64 {
            let ms = i64::try_from(n).unwrap_or(0) * 30_000;
            history.file(&[beat("edge-a", ms, n), beat("edge-b", ms, n)])?;
        }
        let done = history.compact::<MemberRecord>(day(3), COMPACT_PASS_BYTES);
        assert_eq!(
            (done.files_in, done.files_out, done.rows),
            (12, 1, 24),
            "success twelve heartbeat files become one of 24 beats: {:?}",
            done.left
        );
        let files = history.list(CLASS_MEMBERS, &Query::all())?;
        let answer = history.answer(&Query::all(), &files, Vec::<MemberRecord>::new());
        assert_eq!(
            (files.len(), answer.rows.len()),
            (1, 24),
            "success the heartbeats are answered from one file, each once"
        );
        Ok(())
    }

    // ----- failure and recovery -----

    #[test]
    fn failure_a_stop_before_the_rename_is_finished_by_the_next_start() -> TestResult {
        let (dir, history) = store()?;
        let rows = file_calls(&history, 6)?;
        history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        // Put the compacted file back under its hidden name, as a stop
        // between the plan and the rename leaves it.
        let day_dir = history.dir().join(CLASS_CALLS).join(DATE_DIR);
        let out = history.list(CLASS_CALLS, &Query::all())?[0]
            .rel
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_string();
        std::fs::rename(day_dir.join(&out), day_dir.join(hidden_name(&out)))?;
        assert_eq!(
            answered(&history)?,
            identities(&rows),
            "failure before the rename the plan hides nothing"
        );
        let reopened = History::open(&dir.path().join("center.store"), keys(1))?;
        assert_eq!(
            reopened.list(CLASS_CALLS, &Query::all())?.len(),
            1,
            "failure the next start renames the compacted file into place"
        );
        assert_eq!(
            answered(&reopened)?,
            identities(&rows),
            "failure after the start every row is answered once"
        );
        Ok(())
    }

    #[test]
    fn failure_a_compacted_file_with_no_plan_is_removed_at_start() -> TestResult {
        let (dir, history) = store()?;
        let rows = file_calls(&history, 4)?;
        history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        let day_dir = history.dir().join(CLASS_CALLS).join(DATE_DIR);
        let plan = entries(&history, CLASS_CALLS)?
            .into_iter()
            .find(|name| planned(name).is_some())
            .ok_or("no plan")?;
        let out = planned(&plan).unwrap_or_default().to_string();
        // A stop after the compacted file was written and before its plan.
        std::fs::remove_file(day_dir.join(&plan))?;
        std::fs::rename(day_dir.join(&out), day_dir.join(hidden_name(&out)))?;
        let reopened = History::open(&dir.path().join("center.store"), keys(1))?;
        assert!(
            !entries(&reopened, CLASS_CALLS)?.contains(&hidden_name(&out)),
            "failure the compacted file no plan names is removed at start"
        );
        assert_eq!(
            (
                reopened.list(CLASS_CALLS, &Query::all())?.len(),
                answered(&reopened)?
            ),
            (4, identities(&rows)),
            "failure the four files answer every row once"
        );
        Ok(())
    }

    #[test]
    fn failure_a_plan_that_does_not_parse_hides_nothing() -> TestResult {
        let (_dir, history) = store()?;
        file_calls(&history, 3)?;
        history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        let day_dir = history.dir().join(CLASS_CALLS).join(DATE_DIR);
        let plan = entries(&history, CLASS_CALLS)?
            .into_iter()
            .find(|name| planned(name).is_some())
            .ok_or("no plan")?;
        std::fs::write(day_dir.join(&plan), "not a plan\n")?;
        assert_eq!(
            history.list(CLASS_CALLS, &Query::all())?.len(),
            4,
            "failure a plan that does not parse hides none of the three files"
        );
        let settled = history.settle_compaction(CLASS_CALLS, after_grace());
        assert_eq!(
            (settled.removed, settled.left.len()),
            (0, 1),
            "failure settling removes no file a plan it cannot read names"
        );
        Ok(())
    }

    // ----- edge -----

    #[test]
    fn failure_a_plan_whose_compacted_file_is_gone_is_removed() -> TestResult {
        let (_dir, history) = store()?;
        let rows = file_calls(&history, 3)?;
        history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        let day_dir = history.dir().join(CLASS_CALLS).join(DATE_DIR);
        let plan = entries(&history, CLASS_CALLS)?
            .into_iter()
            .find(|name| planned(name).is_some())
            .ok_or("no plan")?;
        std::fs::remove_file(day_dir.join(planned(&plan).unwrap_or_default()))?;
        let settled = history.settle_compaction(CLASS_CALLS, after_grace());
        assert_eq!(
            (settled.removed, settled.left.len()),
            (0, 1),
            "failure no file goes when the compacted file is gone, and the log says so"
        );
        assert!(
            !entries(&history, CLASS_CALLS)?.contains(&plan),
            "failure the plan that hides nothing is removed"
        );
        assert_eq!(
            answered(&history)?,
            identities(&rows),
            "failure the three files answer every row again"
        );
        Ok(())
    }

    #[test]
    fn edge_the_day_before_today_is_not_compacted() -> TestResult {
        let (_dir, history) = store()?;
        file_calls(&history, 3)?;
        let done = history.compact::<IntakeRecord>(day(1), COMPACT_PASS_BYTES);
        assert_eq!(
            (
                done.files_out,
                history.list(CLASS_CALLS, &Query::all())?.len()
            ),
            (0, 3),
            "edge a day that ended less than a day ago keeps its files"
        );
        assert!(
            is_closed(day(0), day(2)) && !is_closed(day(0), day(1)),
            "edge a day is closed from the second day after it"
        );
        Ok(())
    }

    #[test]
    fn edge_the_replaced_files_stay_readable_until_the_grace_ends() -> TestResult {
        let (_dir, history) = store()?;
        file_calls(&history, 3)?;
        let before = history.list(CLASS_CALLS, &Query::all())?;
        history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        let settled = history.settle_compaction(CLASS_CALLS, std::time::SystemTime::now());
        assert_eq!(settled.removed, 0, "edge no file goes before the grace");
        // A question that listed the files before the compaction reads them.
        let answer = history.answer(&Query::all(), &before, Vec::<IntakeRecord>::new());
        assert_eq!(
            (answer.files_read, answer.rows.len()),
            (3, 6),
            "edge a question listed before still reads its three files"
        );
        Ok(())
    }

    #[test]
    fn edge_a_late_filing_of_a_compacted_day_is_not_filed_twice() -> TestResult {
        let (_dir, history) = store()?;
        let rows = file_calls(&history, 4)?;
        history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        let again = history.file(&rows)?;
        assert_eq!(
            (again.files, again.already),
            (0, 8),
            "edge rows a compacted file holds are not filed again"
        );
        history.file(&[call("edge-c", 5 * 60_000, 1)])?;
        history.settle_compaction(CLASS_CALLS, after_grace());
        let done = history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        assert_eq!(
            (done.files_in, done.rows),
            (2, 9),
            "edge the late file and the compacted one are compacted together"
        );
        let mut expected = identities(&rows);
        expected.push(("edge-c".to_string(), 1));
        expected.sort();
        assert_eq!(
            answered(&history)?,
            expected,
            "edge the day answers the late row and the others once"
        );
        Ok(())
    }

    #[test]
    fn edge_retention_removes_plans_and_hidden_files_with_their_day() -> TestResult {
        let (_dir, history) = store()?;
        file_calls(&history, 3)?;
        history.compact::<IntakeRecord>(day(2), COMPACT_PASS_BYTES);
        let day_dir = history.dir().join(CLASS_CALLS).join(DATE_DIR);
        let stray = IntervalName {
            first_ms: 0,
            last_ms: 1,
            mark: 0,
        }
        .text();
        std::fs::write(day_dir.join(hidden_name(&stray)), b"x")?;
        let expired = history.expire_before(CLASS_CALLS, day(1))?;
        assert_eq!(
            (expired.days, expired.files, expired.left.len()),
            (1, 4, 0),
            "edge the day goes whole: four files of the store and the compaction's own: {:?}",
            expired.left
        );
        Ok(())
    }

    #[test]
    fn edge_a_budget_spent_leaves_the_older_days_for_the_next_pass() -> TestResult {
        let (_dir, history) = store()?;
        file_calls(&history, 3)?;
        let next_day: Vec<IntakeRecord> = (1..=3)
            .map(|n| {
                call(
                    "edge-a",
                    DAY + i64::try_from(n).unwrap_or(0) * 1000,
                    100 + n,
                )
            })
            .collect();
        for row in &next_day {
            history.file(std::slice::from_ref(row))?;
        }
        let done = history.compact::<IntakeRecord>(day(3), 1);
        assert_eq!(
            (
                done.files_out,
                history.list(CLASS_CALLS, &Query::all())?.len()
            ),
            (1, 4),
            "edge one group of the newest closed day fills a budget of one byte"
        );
        let newest = history.list(CLASS_CALLS, &Query::all())?;
        assert!(
            newest
                .first()
                .is_some_and(|file| file.rel.contains("date=2026-11-12")),
            "edge the newest closed day goes first: {newest:?}"
        );
        Ok(())
    }
}
