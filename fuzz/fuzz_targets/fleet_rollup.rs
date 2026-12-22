// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fuzz a member's rollup (the `rollup` of an ingest record, and a rollup
//! row the center reads back from its history store): any JSON must
//! deserialize and pass [`Rollup::check`] or be refused cleanly, never
//! panic. A rollup the check accepts is then added up the way
//! `GET /v1/fleet/traffic` and `GET /v1/fleet/alerts` add it, grouped by
//! every dimension, and the answers are rendered.
#![no_main]
use libfuzzer_sys::fuzz_target;

use chrono::{DateTime, Utc};
use sipnab::app::fleet_rollups::{
    AlertInput, Dim, MemberFacts, Rollup, Traffic, TrafficQuery, Window, alerts, interval_start,
};

fuzz_target!(|data: &[u8]| {
    let Ok(rollup) = serde_json::from_slice::<Rollup>(data) else {
        return;
    };
    if rollup.check().is_err() {
        return;
    }
    let total = rollup.total();
    let _ = total.view();
    let _ = total.asr();
    let _ = interval_start(rollup.start, rollup.secs);
    let mut window = Window::default();
    window.add(&rollup);
    window.add(&rollup);
    for group_by in [Vec::new(), Dim::ALL.to_vec()] {
        let query = TrafficQuery {
            from: DateTime::<Utc>::MIN_UTC,
            to: DateTime::<Utc>::MAX_UTC,
            member: None,
            group_by,
            step_secs: 86_400,
            limit: 3,
        };
        let mut traffic = Traffic::default();
        traffic.add(&query, "edge-a", &rollup);
        traffic.add(&query, "edge-b", &rollup);
        let _ = traffic.json(&query);
    }
    let input = AlertInput {
        members: vec![
            MemberFacts {
                member: "edge-a".to_string(),
                silent: false,
                version: Some("1".to_string()),
                conflict: false,
                token_expires_at: None,
                clock_offset_secs: Some(0),
            },
            MemberFacts {
                member: "edge-b".to_string(),
                silent: true,
                version: Some("2".to_string()),
                conflict: true,
                token_expires_at: Some(rollup.start),
                clock_offset_secs: Some(-3600),
            },
        ],
        recent: [("edge-a".to_string(), window.clone())].into(),
        baseline: [("edge-a".to_string(), window)].into(),
        recent_secs: rollup.secs,
        baseline_secs: rollup.secs.saturating_mul(4),
        now: rollup.start,
        ..AlertInput::default()
    };
    let _ = alerts(&input);
});
