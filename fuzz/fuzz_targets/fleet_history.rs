// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fuzz the center's history store readers: the sealed layer around a file
//! ([`unseal`]), the Parquet decoder of each class (call records,
//! heartbeats, rollups) behind it, and the names of its days, members and
//! files. Any bytes must be read or refused cleanly, never panic.
//!
//! The decoder is fed only what the sealed layer opens, as the center
//! feeds it: the center reads no Parquet it did not seal. The `parquet`
//! crate itself still panics on some malformed pages (apache/arrow-rs
//! issue 9742), so raw bytes straight to the decoder would report its
//! crashes, not this crate's.
//!
//! One mode builds its files here: the input is an ingest body, and what
//! the center accepts of it is filed as the center files it and read
//! back. A filed row must read back as it was filed.
#![no_main]
use libfuzzer_sys::fuzz_target;

use chrono::{DateTime, Utc};
use sipnab::app::fleet_center::{MemberRecord, Record, Registry, parse_batch};
use sipnab::app::fleet_history::{
    FileName, IntervalName, Partition, Query, RollupRow, Row, decode, encode, sorted, unseal,
};
use sipnab::app::fleet_intake::IntakeRecord;
use sipnab::app::fleet_positions::Positions;
use sipnab::app::fleet_seal::{Keys, Kind, MasterKey};

/// The kinds of the history store's sealed files.
const KINDS: [Kind; 3] = [Kind::Calls, Kind::Members, Kind::Rollups];

/// `rows`, filed and read back: they must read back as they were filed.
fn round_trip<R: Row + PartialEq + std::fmt::Debug>(rows: Vec<R>) {
    if rows.is_empty() {
        return;
    }
    let rows = sorted(rows);
    let Ok(file) = encode(&rows) else {
        return;
    };
    assert_eq!(
        decode::<R>(file, &Query::all()).map(|read| read.rows),
        Ok(rows),
        "a filed row reads back as it was filed"
    );
}

/// Decode `bytes` as a file of each class, for every question and for one
/// that asks for a Call-ID.
fn decode_all(bytes: &[u8]) {
    let point = Query {
        call_id: Some("call-1@example.com".to_string()),
        member: Some("edge-a".to_string()),
        ..Query::all()
    };
    for query in [Query::all(), point] {
        let _ = decode::<IntakeRecord>(bytes.to_vec(), &query);
        let _ = decode::<MemberRecord>(bytes.to_vec(), &query);
        if let Ok(read) = decode::<RollupRow>(bytes.to_vec(), &query) {
            for row in read.rows {
                let _ = row.rollup();
            }
        }
    }
}

fn filed(body: &[u8]) {
    let Ok(batch) = parse_batch(body) else {
        return;
    };
    let now = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap_or_default();
    let plan = Registry::default().plan_records("edge-a", "192.0.2.10", now, &batch);
    // A heartbeat row does not hold the center's record of the member's
    // stream positions: that is the store's, not the history's.
    round_trip(
        plan.heartbeats
            .into_iter()
            .map(|row| MemberRecord {
                positions: Positions::default(),
                ..row
            })
            .collect(),
    );
    let mut calls = Vec::new();
    let mut rollups = Vec::new();
    for record in batch {
        match record {
            Record::Call(call) => calls.push(IntakeRecord::new("edge-a", now, *call)),
            Record::Rollup(rollup) => {
                rollups.push(RollupRow(IntakeRecord::rollup("edge-a", now, &rollup)));
            }
            Record::Heartbeat(_) => {}
        }
    }
    round_trip(calls);
    round_trip(rollups);
}

fn names(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    let mut parts = text.splitn(2, '/');
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    if let Some(name) = FileName::parse(first) {
        assert_eq!(
            FileName::parse(&name.text()),
            Some(name),
            "a file name reads back"
        );
    }
    if let Some(name) = IntervalName::parse(first) {
        assert_eq!(
            IntervalName::parse(&name.text()),
            Some(name),
            "an interval name reads back"
        );
    }
    let _ = Partition::parse(first, second);
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => filed(rest),
        1 => {
            let keys = Keys::new(MasterKey::from_bytes([1; 32]), Vec::new());
            let kind = KINDS[usize::from(mode / 3) % KINDS.len()];
            if let Ok(parquet) = unseal("calls/2026-11-11/edge-a/f.parquet", rest, &keys, kind) {
                decode_all(&parquet);
            }
        }
        _ => names(rest),
    }
});
