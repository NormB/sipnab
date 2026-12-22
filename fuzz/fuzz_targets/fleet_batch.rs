// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fuzz the fleet center's ingest parser (`POST /v1/fleet/ingest`, a body a
//! member sends, up to 4 MiB): any bytes must parse to records or a clean
//! refusal, never panic. A body the center accepts is then taken the way
//! `fleet serve` takes it: planned against the member registry, put in the
//! intake form and read back as the intake reads it, its rollups added up
//! for `GET /v1/fleet/traffic` and `GET /v1/fleet/alerts`, and its call
//! keys joined for `GET /v1/fleet/correlated`. What the center acknowledged
//! must read back from its own intake whole.
#![no_main]
use libfuzzer_sys::fuzz_target;

use chrono::{DateTime, Utc};
use sipnab::app::fleet_center::{Record, Registry, parse_batch};
use sipnab::app::fleet_correlate::{Held, legs};
use sipnab::app::fleet_intake::IntakeRecord;
use sipnab::app::fleet_rollups::{
    AlertInput, Dim, MemberFacts, Traffic, TrafficQuery, Window, alerts,
};

fuzz_target!(|data: &[u8]| {
    let Ok(batch) = parse_batch(data) else {
        return;
    };
    let now = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap_or_default();

    // The registry plans the batch twice: the second time, as a resend,
    // nothing is new.
    let mut registry = Registry::default();
    let plan = registry.plan_records("edge-a", "192.0.2.10", now, &batch);
    let accepted = plan.accepted;
    registry.commit(plan);
    let again = registry.plan_records("edge-a", "192.0.2.10", now, &batch);
    assert_eq!(again.accepted, 0, "a resent batch is not accepted twice");
    assert!(
        accepted <= batch.len(),
        "no more records accepted than sent"
    );

    let mut held = Vec::new();
    let mut window = Window::default();
    let query = TrafficQuery {
        from: DateTime::<Utc>::MIN_UTC,
        to: DateTime::<Utc>::MAX_UTC,
        member: None,
        group_by: Dim::ALL.to_vec(),
        step_secs: 60,
        limit: 10,
    };
    let mut traffic = Traffic::default();
    for record in batch {
        let intake = match record {
            Record::Heartbeat(hb) => {
                let _ = serde_json::to_vec(&hb.inventory);
                continue;
            }
            Record::Rollup(rollup) => {
                window.add(&rollup.rollup);
                traffic.add(&query, "edge-a", &rollup.rollup);
                let row = IntakeRecord::rollup("edge-a", now, &rollup);
                assert_eq!(
                    row.as_rollup().as_ref(),
                    Some(&rollup.rollup),
                    "an accepted rollup reads back from the intake form"
                );
                row
            }
            Record::Call(call) => {
                let row = IntakeRecord::new("edge-a", now, *call);
                held.push(Held {
                    member: row.member.clone(),
                    call_id: format!("call-{}", row.seq),
                    received_at: now,
                    selected_by: row.selected_by.clone(),
                    keys: row.keys.clone(),
                });
                row
            }
        };
        let back = serde_json::to_vec(&intake)
            .and_then(|line| serde_json::from_slice::<IntakeRecord>(&line))
            .map_err(|e| e.to_string());
        assert_eq!(
            back,
            Ok(intake),
            "the intake holds what the center accepted"
        );
    }
    let _ = traffic.json(&query);
    let _ = window.counts.view();
    let input = AlertInput {
        members: vec![MemberFacts {
            member: "edge-a".to_string(),
            silent: false,
            version: None,
            ..MemberFacts::default()
        }],
        recent: [("edge-a".to_string(), window.clone())].into(),
        baseline: [("edge-a".to_string(), window)].into(),
        recent_secs: 900,
        baseline_secs: 86_400,
        now,
        ..AlertInput::default()
    };
    let _ = alerts(&input);
    for source in held.iter().take(8) {
        if let Some(keys) = &source.keys {
            let _ = legs(&source.call_id, &source.member, keys, &held);
        }
    }
});
