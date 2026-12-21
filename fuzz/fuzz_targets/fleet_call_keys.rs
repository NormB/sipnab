// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fuzz the call keys a member sends with each call record (`keys`, read by
//! `GET /v1/fleet/correlated`): a JSON array of keys must deserialize and
//! pass [`CallKeys::check`] or be refused cleanly, never panic. The keys
//! the check accepts are then joined, each as the source against all, and
//! the join must be symmetric: when A finds B, B finds A, by the same
//! strategy.
#![no_main]
use libfuzzer_sys::fuzz_target;

use chrono::{DateTime, Utc};
use sipnab::app::fleet_correlate::{CallKeys, Found, Held, legs};

/// The most records one input joins: every pair is joined both ways.
const MAX_RECORDS: usize = 8;

fuzz_target!(|data: &[u8]| {
    let Ok(all) = serde_json::from_slice::<Vec<CallKeys>>(data) else {
        return;
    };
    let received_at = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap_or_default();
    let held: Vec<Held> = all
        .into_iter()
        .filter(|keys| keys.check().is_ok())
        .take(MAX_RECORDS)
        .enumerate()
        .map(|(n, keys)| Held {
            member: format!("edge-{}", n % 3),
            call_id: format!("call-{n}"),
            received_at,
            selected_by: "failed".to_string(),
            keys: Some(keys),
        })
        .collect();
    let found: Vec<_> = held
        .iter()
        .map(|source| match &source.keys {
            Some(keys) => legs(&source.call_id, &source.member, keys, &held),
            None => Found::default(),
        })
        .collect();
    for (a, source) in held.iter().zip(&found) {
        for leg in &source.legs {
            let b = held
                .iter()
                .position(|h| h.member == leg.member && h.call_id == leg.call_id);
            assert!(
                b.is_some(),
                "a leg is a held record: {} {}",
                leg.member,
                leg.call_id
            );
            let back = b.and_then(|b| {
                found[b]
                    .legs
                    .iter()
                    .find(|l| l.member == a.member && l.call_id == a.call_id)
            });
            assert_eq!(
                back.map(|l| (l.strategy, l.score)),
                Some((leg.strategy, leg.score)),
                "{} {} finds {} {}, so the join back finds it by the same strategy",
                a.member,
                a.call_id,
                leg.member,
                leg.call_id
            );
        }
    }
});
