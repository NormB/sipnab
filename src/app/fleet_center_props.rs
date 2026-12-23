// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The center's idempotency as a property (FD-19): whatever interleaving
//! of deliveries, lost acknowledgments, failed appends, filings, filings
//! cut short and restarts a member and its center go through, once the
//! member has delivered everything, the center holds each of its records
//! exactly once: each call record and rollup once across the intake and
//! the history store, and each heartbeat once among the heartbeat rows.
//!
//! The member is modeled as `sipnab` runs one: it sends its spool in
//! order from the oldest file it holds, one stream, and deletes a file
//! only when the center answered 2xx.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use proptest::prelude::{
    Just, ProptestConfig, Strategy, TestCaseError, prop, prop_assert, prop_assert_eq, prop_oneof,
    proptest,
};

use super::{CallRecord, Center, Heartbeat, MemberRecord, Record, RollupRecord, test_keys};
use crate::app::fleet_history::{CLASS_CALLS, CLASS_MEMBERS, CLASS_ROLLUPS, Query, RollupRow};
use crate::app::fleet_intake::IntakeRecord;
use crate::app::fleet_log::OpenFile;
use crate::app::fleet_log::faults::{real, refuse, stop_at, sync_fails};
use crate::app::fleet_rollups::{Bucket, BucketKey, Counts, Rollup};

/// 2026-11-11 12:00:00 UTC plus `secs` seconds.
fn at(secs: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_794_398_400 + secs, 0).unwrap_or_default()
}

/// The kinds of record a member sends.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Heartbeat,
    Call,
    Rollup,
}

/// The member's record at `seq` of stream `s`, of `kind`, written at `seq`
/// seconds.
fn record(kind: Kind, seq: u64) -> Record {
    let sent_at = at(i64::try_from(seq).unwrap_or(0));
    match kind {
        Kind::Heartbeat => Record::Heartbeat(Heartbeat {
            stream: "s".to_string(),
            seq,
            sent_at,
            heartbeat_secs: 30,
            inventory: serde_json::json!({"host": "edge.example.com"}),
            calls: None,
            drill: None,
        }),
        Kind::Call => Record::Call(Box::new(CallRecord {
            stream: "s".to_string(),
            seq,
            sent_at,
            selected_by: "failed".to_string(),
            call: serde_json::json!({"call_id": format!("call-{seq}@example.com")}),
            keys: None,
        })),
        Kind::Rollup => Record::Rollup(RollupRecord {
            stream: "s".to_string(),
            seq,
            sent_at,
            rollup: Rollup {
                start: sent_at,
                secs: 60,
                capture_drops: seq,
                buckets: vec![Bucket {
                    key: BucketKey::other(),
                    counts: Counts {
                        calls: 1,
                        ..Counts::default()
                    },
                }],
            },
        }),
    }
}

/// A failure of one append.
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// The write stops after this many bytes.
    StopAt(usize),
    /// The sync after this many good ones fails.
    SyncFails(usize),
    /// The file does not open.
    Refuse,
}

impl Fault {
    fn open(self) -> OpenFile {
        match self {
            Self::StopAt(bytes) => stop_at(bytes, libc::ENOSPC),
            Self::SyncFails(syncs) => sync_fails(syncs),
            Self::Refuse => refuse(libc::EIO),
        }
    }
}

/// One step of the run.
#[derive(Debug, Clone)]
enum Step {
    /// The member sends the oldest `files` files it holds, in one request.
    /// The intake's or the store's append fails when one is given; the
    /// member does not hear the answer when `lost`.
    Send {
        files: usize,
        intake: Option<Fault>,
        store: Option<Fault>,
        lost: bool,
    },
    /// The center files its intake and its heartbeat rows.
    File,
    /// The center files its intake and stops before it takes the filed
    /// records out of the intake.
    FileAndStop,
    /// The center stops and starts again.
    Restart,
}

fn fault() -> impl Strategy<Value = Option<Fault>> {
    prop_oneof![
        6 => Just(None),
        1 => (0usize..400).prop_map(|b| Some(Fault::StopAt(b))),
        1 => (0usize..3).prop_map(|s| Some(Fault::SyncFails(s))),
        1 => Just(Some(Fault::Refuse)),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        8 => (1usize..4, fault(), fault(), prop::bool::weighted(0.15)).prop_map(
            |(files, intake, store, lost)| Step::Send { files, intake, store, lost }
        ),
        2 => Just(Step::File),
        1 => Just(Step::FileAndStop),
        2 => Just(Step::Restart),
    ]
}

fn kind() -> impl Strategy<Value = Kind> {
    prop_oneof![Just(Kind::Heartbeat), Just(Kind::Call), Just(Kind::Rollup)]
}

/// The run: the center in `dir`, its clock, and the member's spool.
struct Run<'a> {
    dir: &'a Path,
    center: Option<Center>,
    now: i64,
    records: Vec<Record>,
    /// The first record the member has not had acknowledged.
    next: usize,
}

impl Run<'_> {
    fn open(&mut self) -> Result<(), TestCaseError> {
        self.now += 1;
        let center = Center::open(
            &self.dir.join("center.store"),
            test_keys(1),
            at(self.now),
            (chrono::Duration::hours(72), chrono::Duration::hours(72)),
            crate::app::fleet_intake::DEFAULT_INTAKE_BYTES,
            &|| false,
        )
        .map_err(TestCaseError::fail)?
        .ok_or_else(|| TestCaseError::fail("a center"))?
        .0;
        self.center = Some(center);
        Ok(())
    }

    fn center(&mut self) -> Result<&mut Center, TestCaseError> {
        self.center
            .as_mut()
            .ok_or_else(|| TestCaseError::fail("the center is running"))
    }

    fn send(&mut self, files: usize, lost: bool) -> Result<bool, TestCaseError> {
        self.now += 1;
        let now = at(self.now);
        let to = (self.next + files).min(self.records.len());
        let batch = self.records[self.next..to].to_vec();
        if batch.is_empty() {
            return Ok(true);
        }
        let taken = self.center()?.take("edge-a", "192.0.2.10", now, &batch);
        if taken.is_ok() && !lost {
            self.next = to;
        }
        Ok(taken.is_ok())
    }

    fn step(&mut self, step: &Step) -> Result<(), TestCaseError> {
        match *step {
            Step::Send {
                files,
                intake,
                store,
                lost,
            } => {
                let center = self.center()?;
                if let Some(fault) = intake {
                    center.intake.log_mut().open_with(fault.open());
                }
                if let Some(fault) = store {
                    center.store.log_mut().open_with(fault.open());
                }
                self.send(files, lost)?;
                let center = self.center()?;
                center.intake.log_mut().open_with(real());
                center.store.log_mut().open_with(real());
            }
            Step::File => self.file()?,
            Step::FileAndStop => {
                let center = self.center()?;
                if let Some(taken) = center.take_calls() {
                    // Written, and the center stops before it takes the
                    // records out of the intake.
                    let _ = taken.write();
                }
                self.center = None;
                self.open()?;
            }
            Step::Restart => {
                self.center = None;
                self.open()?;
            }
        }
        Ok(())
    }

    fn file(&mut self) -> Result<(), TestCaseError> {
        let center = self
            .center
            .take()
            .ok_or_else(|| TestCaseError::fail("the center is running"))?;
        let shared = parking_lot::Mutex::new(center);
        Center::file_heartbeats(&shared, &parking_lot::Mutex::new(()))
            .map_err(TestCaseError::fail)?;
        let mut center = shared.into_inner();
        center.file_calls_here().map_err(TestCaseError::fail)?;
        self.center = Some(center);
        Ok(())
    }
}

/// Every row of `class` the history store of `center` holds.
fn filed<R: crate::app::fleet_history::Row>(
    center: &Center,
    class: &str,
) -> Result<Vec<R>, TestCaseError> {
    let query = Query::all();
    let files = center
        .history
        .list(class, &query)
        .map_err(TestCaseError::fail)?;
    let answer = center.history.answer(&query, &files, Vec::<R>::new());
    if let Some((file, why)) = answer.refused.first() {
        return Err(TestCaseError::fail(format!("{file}: {why}")));
    }
    Ok(answer.rows)
}

/// Run `steps` with a member whose spool holds records of `kinds`, then
/// deliver the rest and file everything: each call record and rollup must
/// be held once, and each heartbeat be one heartbeat row.
fn stored_once(kinds: &[Kind], steps: &[Step]) -> Result<(), TestCaseError> {
    let dir = tempfile::tempdir().map_err(|e| TestCaseError::fail(e.to_string()))?;
    let records: Vec<Record> = kinds
        .iter()
        .zip(1u64..)
        .map(|(kind, seq)| record(*kind, seq))
        .collect();
    let mut run = Run {
        dir: dir.path(),
        center: None,
        now: 0,
        records,
        next: 0,
    };
    run.open()?;
    for step in steps {
        run.step(step)?;
    }
    // The member delivers the rest, and the center files everything.
    while run.next < run.records.len() {
        prop_assert!(run.send(3, false)?, "a delivery with no fault is taken");
    }
    run.file()?;
    let center = run.center()?;

    let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
    let intake = center.intake.rows().map_err(TestCaseError::fail)?;
    let calls: Vec<IntakeRecord> = filed(center, CLASS_CALLS)?;
    let rollups: Vec<RollupRow> = filed(center, CLASS_ROLLUPS)?;
    for row in intake
        .iter()
        .chain(&calls)
        .chain(rollups.iter().map(|r| &r.0))
    {
        *seen.entry(row.seq).or_default() += 1;
    }
    let beats: Vec<MemberRecord> = filed(center, CLASS_MEMBERS)?;
    let mut counts: Vec<u64> = beats.iter().map(|r| r.heartbeats).collect();
    counts.sort_unstable();

    let mut expected = BTreeMap::new();
    let mut heartbeats = 0u64;
    for (kind, seq) in kinds.iter().zip(1u64..) {
        match kind {
            Kind::Heartbeat => heartbeats += 1,
            Kind::Call | Kind::Rollup => {
                expected.insert(seq, 1usize);
            }
        }
    }
    prop_assert_eq!(seen, expected, "each call record and rollup is stored once");
    prop_assert_eq!(
        counts,
        (1..=heartbeats).collect::<Vec<_>>(),
        "each heartbeat is one heartbeat row"
    );
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        ..ProptestConfig::default()
    })]

    /// Each record the member sent is stored exactly once, whatever the
    /// run went through.
    #[test]
    fn a_record_is_stored_exactly_once_across_resends_failures_and_restarts(
        kinds in prop::collection::vec(kind(), 1..16),
        steps in prop::collection::vec(step(), 0..24),
    ) {
        stored_once(&kinds, &steps)?;
    }
}

/// The case the property first shrank to: the store fails after the
/// intake took the call record behind a heartbeat of the same request,
/// and the member sends the request again. The heartbeat must still be
/// stored.
#[test]
fn failure_a_heartbeat_before_a_call_is_stored_after_a_store_failure() -> Result<(), TestCaseError>
{
    let send = |store| Step::Send {
        files: 2,
        intake: None,
        store,
        lost: false,
    };
    stored_once(
        &[Kind::Heartbeat, Kind::Call],
        &[send(Some(Fault::Refuse)), send(None)],
    )
}

/// The store fails after the intake took two rollups, the intake is filed
/// and the center restarts. The positions of the two rollups were only in
/// the intake; the store must hold them before the intake lets them go, or
/// the member's resend files them a second time.
#[test]
fn failure_a_record_filed_after_a_store_failure_is_not_taken_again_after_a_restart()
-> Result<(), TestCaseError> {
    let send = |files, store| Step::Send {
        files,
        intake: None,
        store,
        lost: false,
    };
    stored_once(
        &[Kind::Heartbeat, Kind::Rollup, Kind::Rollup],
        &[send(3, Some(Fault::Refuse)), Step::File, Step::FileAndStop],
    )
}
