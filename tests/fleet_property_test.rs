// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Property tests of the fleet's claims (FD-19). The fuzz targets
//! (`fuzz/fuzz_targets/fleet_*.rs`) prove that hostile bytes are refused
//! without a panic. These tests prove claims that examples do not cover:
//!
//! - **Rollups merge exactly.** Adding counts is commutative and
//!   associative, so a traffic answer does not depend on the order its
//!   rollups were read in, and its total is the sum of its rollups and of
//!   its groups.
//! - **Legs are symmetric.** When the center joins A to B, it joins B to A,
//!   by the same strategy.
//! - **Bounds hold end to end.** What a member's roller closes passes the
//!   center's check and parses as an ingest record, whatever calls it
//!   counted; deliveries keep to their record and byte bounds; and the
//!   center's checks refuse exactly the keys and rollups over their bounds.
//!
//! The center's idempotency (a record is stored once across resends,
//! restarts and failures) needs the center's private state, so it is a
//! property test beside it: `src/app/fleet_center_props.rs`.

#![cfg(feature = "api")]

use std::collections::BTreeMap;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use proptest::prelude::{
    Just, ProptestConfig, Strategy, TestCaseError, any, prop, prop_assert, prop_assert_eq,
    prop_oneof, proptest,
};

use sipnab::app::fleet_calls::batches;
use sipnab::app::fleet_center::{MAX_BATCH_RECORDS, Record, parse_batch};
use sipnab::app::fleet_correlate::{CallKeys, Held, Hop, MAX_KEY_BYTES, MAX_KEY_VALUES, legs};
use sipnab::app::fleet_rollups::{
    Bucket, BucketKey, CallSample, Counts, Dim, MAX_BUCKETS, MAX_FINDINGS, MAX_ROLLUP_SECS,
    MAX_VALUE_BYTES, MOS_BINS, Roller, Rollup, SETUP_BINS, Traffic, TrafficQuery, Window,
    rollup_line,
};

/// 2026-11-11 12:00:00 UTC plus `secs` seconds.
fn at(secs: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_794_398_400 + secs, 0).unwrap_or_default()
}

// ── ROLLUPS ─────────────────────────────────────────────────────────────

/// A count: mostly small, sometimes near `u64::MAX`, so the saturation of
/// a sum is exercised too.
fn count() -> impl Strategy<Value = u64> {
    prop_oneof![4 => 0u64..1_000, 1 => (u64::MAX - 1_000)..=u64::MAX]
}

/// Bins of a histogram of `bins` bins.
fn bins(bins: usize) -> impl Strategy<Value = BTreeMap<u8, u64>> {
    let last = u8::try_from(bins - 1).unwrap_or(u8::MAX);
    prop::collection::btree_map(0..=last, count(), 0..4)
}

/// Any counts, with no claim that they are consistent: addition is exact
/// whatever it adds.
fn counts() -> impl Strategy<Value = Counts> {
    (
        (count(), count(), count(), count()),
        (bins(SETUP_BINS), bins(MOS_BINS)),
        (count(), count(), count()),
        prop::collection::btree_map("[a-c]\\.[x-z]", count(), 0..3),
    )
        .prop_map(
            |(
                (calls, answered, ner_ok, answered_ms),
                (setup_ms, mos),
                (retransmits, packets, lost),
                findings,
            )| {
                Counts {
                    calls,
                    answered,
                    ner_ok,
                    answered_ms,
                    setup_ms,
                    mos,
                    retransmits,
                    packets,
                    lost,
                    findings,
                }
            },
        )
}

/// `a` plus `b`.
fn sum(a: &Counts, b: &Counts) -> Counts {
    let mut out = a.clone();
    out.add(b);
    out
}

/// A bucket key from a small alphabet, so rollups share buckets.
fn key() -> impl Strategy<Value = BucketKey> {
    ("10\\.0\\.0\\.[1-3]", "[ab]\\.example", "[2-4]xx", "PCM[AU]").prop_map(
        |(next_hop, to_domain, response_class, codec)| BucketKey {
            next_hop,
            to_domain,
            response_class,
            codec,
        },
    )
}

/// A rollup of one member: an interval of a minute in the first hour of
/// the day, its buckets each once.
fn rollup() -> impl Strategy<Value = Rollup> {
    (
        0i64..60,
        0u64..1_000,
        prop::collection::btree_map(key(), counts(), 0..5),
    )
        .prop_map(|(minute, capture_drops, buckets)| Rollup {
            start: at(minute * 60),
            secs: 60,
            capture_drops,
            buckets: buckets
                .into_iter()
                .map(|(key, counts)| Bucket { key, counts })
                .collect(),
        })
}

/// A traffic question over the whole hour, grouped by `group_by`.
fn query(group_by: Vec<Dim>) -> TrafficQuery {
    TrafficQuery {
        from: at(0),
        to: at(3600),
        member: None,
        group_by,
        step_secs: 300,
        limit: 1000,
    }
}

/// The dimensions a traffic question groups by: any subset, in any order.
fn group_by() -> impl Strategy<Value = Vec<Dim>> {
    Just(Dim::ALL.to_vec())
        .prop_shuffle()
        .prop_flat_map(|dims| {
            let n = dims.len();
            (Just(dims), 0..=n).prop_map(|(dims, take)| dims[..take].to_vec())
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Counts add commutatively: a + b = b + a.
    #[test]
    fn rollup_counts_add_commutatively(a in counts(), b in counts()) {
        prop_assert_eq!(sum(&a, &b), sum(&b, &a), "a + b is b + a");
    }

    /// Counts add associatively: (a + b) + c = a + (b + c), saturated sums
    /// included.
    #[test]
    fn rollup_counts_add_associatively(a in counts(), b in counts(), c in counts()) {
        prop_assert_eq!(
            sum(&sum(&a, &b), &c),
            sum(&a, &sum(&b, &c)),
            "(a + b) + c is a + (b + c)"
        );
    }

    /// No counts are the identity: a + 0 = a.
    #[test]
    fn rollup_counts_add_no_counts_as_nothing(a in counts()) {
        prop_assert_eq!(sum(&a, &Counts::default()), a.clone(), "a + 0 is a");
    }

    /// A traffic answer is the same whatever order its rollups were read
    /// in, its total is the sum of the rollups' totals, and the sum of its
    /// groups.
    #[test]
    fn traffic_totals_are_the_sum_of_the_rollups_in_any_order(
        rollups in prop::collection::vec((0usize..3, rollup()), 0..8)
            .prop_shuffle()
            .prop_flat_map(|r| (Just(r.clone()), Just(r).prop_shuffle())),
        group_by in group_by(),
    ) {
        let (read, reordered) = rollups;
        let query = query(group_by);
        let mut traffic = Traffic::default();
        let mut expected = Counts::default();
        let mut per_member: BTreeMap<String, Window> = BTreeMap::new();
        for (member, rollup) in &read {
            let member = format!("edge-{member}");
            traffic.add(&query, &member, rollup);
            expected.add(&rollup.total());
            per_member.entry(member).or_default().add(rollup);
        }
        let mut again = Traffic::default();
        for (member, rollup) in &reordered {
            again.add(&query, &format!("edge-{member}"), rollup);
        }
        prop_assert_eq!(&again, &traffic, "the answer does not depend on the order of the rollups");
        prop_assert_eq!(&traffic.total, &expected, "the total is the sum of the rollups' totals");
        let mut groups = Counts::default();
        for counts in traffic.groups.values() {
            groups.add(counts);
        }
        prop_assert_eq!(&groups, &traffic.total, "the total is the sum of the groups");
        let mut windows = Counts::default();
        for window in per_member.values() {
            windows.add(&window.counts);
        }
        prop_assert_eq!(&windows, &traffic.total, "the members' windows add up to the total");
        prop_assert_eq!(
            traffic.rollups,
            u64::try_from(read.len()).unwrap_or(u64::MAX),
            "every rollup in the window is counted once"
        );
    }
}

// ── LEGS ────────────────────────────────────────────────────────────────

/// A list of key values from a small alphabet, so records share some.
fn values(prefix: &'static str) -> impl Strategy<Value = Vec<String>> {
    prop::collection::btree_set((0u8..6).prop_map(move |n| format!("{prefix}-{n}")), 0..3)
        .prop_map(|set| set.into_iter().collect())
}

/// Keys of a call within the hour, on one of two hops, with values that
/// overlap other calls' at random.
fn call_keys() -> impl Strategy<Value = CallKeys> {
    (
        (0i64..3600, 0i64..900, 0u8..2),
        (values("sid"), values("x"), values("icid"), values("ricid")),
        (values("o"), values("z9hG4bKbranch")),
    )
        .prop_map(
            |(
                (first, lasted, hop),
                (session_ids, x_call_ids, icids, related_icids),
                (sdp_origins, via_branches),
            )| {
                CallKeys {
                    first_at: at(first),
                    last_at: at(first + lasted),
                    hop: Hop {
                        src: IpAddr::from([192, 0, 2, 10 + hop]),
                        dst: IpAddr::from([192, 0, 2, 20]),
                        dst_port: 5060,
                    },
                    session_ids,
                    x_call_ids,
                    icids,
                    related_icids,
                    sdp_origins,
                    via_branches,
                    reused_sdp_origins: Vec::new(),
                    reused_via_branches: Vec::new(),
                    left_out: 0,
                }
            },
        )
}

/// Records of three members, each call's id one another call may name in
/// its `x_call_ids`, and some without keys.
fn held() -> impl Strategy<Value = Vec<Held>> {
    prop::collection::vec((0u8..3, prop::option::weighted(0.9, call_keys())), 2..10).prop_map(
        |records| {
            records
                .into_iter()
                .enumerate()
                .map(|(n, (member, keys))| Held {
                    member: format!("edge-{member}"),
                    call_id: format!("x-{}", n % 6),
                    received_at: at(i64::try_from(n).unwrap_or(0)),
                    selected_by: "failed".to_string(),
                    keys,
                })
                .collect()
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// When the join of A finds B, the join of B finds A, by the same
    /// strategy and score, over the same records.
    #[test]
    fn legs_are_symmetric(held in held()) {
        for a in &held {
            let Some(a_keys) = &a.keys else { continue };
            for leg in legs(&a.call_id, &a.member, a_keys, &held).legs {
                // The record the join read: `held` receives one a second.
                let b = held
                    .iter()
                    .find(|h| h.received_at == leg.received_at)
                    .ok_or_else(|| TestCaseError::fail("a leg is a held record"))?;
                let b_keys = b.keys.as_ref().ok_or_else(|| TestCaseError::fail("a leg has keys"))?;
                let back = legs(&b.call_id, &b.member, b_keys, &held);
                let found = back
                    .legs
                    .iter()
                    .find(|l| l.received_at == a.received_at)
                    .map(|l| (l.strategy, l.score));
                // A's own call may be held twice: the join back reads its
                // newest record, which must be the one this join started
                // from for the claim to be about the same pair. A record with
                // another start is another call with the Call-ID.
                let a_is_newest = held
                    .iter()
                    .filter(|h| h.member == a.member && h.call_id == a.call_id)
                    .filter(|h| h.keys.as_ref().is_some_and(|k| k.first_at == a_keys.first_at))
                    .all(|h| h.received_at <= a.received_at);
                if a_is_newest {
                    prop_assert_eq!(
                        found,
                        Some((leg.strategy, leg.score)),
                        "{} {} finds {} {} by {}, so the join back finds it by the same",
                        &a.member, &a.call_id, &leg.member, &leg.call_id, leg.strategy
                    );
                }
            }
        }
    }
}

// ── BOUNDS ──────────────────────────────────────────────────────────────

/// The finding ids a member raises: a fixed set, as `CallFacts::findings`
/// gives them.
const FINDINGS: [&str; 4] = ["call.failed", "rtp.loss", "rtp.jitter", "rtp.one_way"];

/// One ended call as a member's roller sees it: consistent, as
/// `CallSample::of` builds it, in any of `keys` buckets.
fn sample(keys: u16) -> impl Strategy<Value = CallSample> {
    (
        (0..keys, "[a-z]{1,8}", "(2|4|5)xx", "PCM[AU]|G729"),
        (any::<bool>(), any::<bool>(), 0u64..600_000),
        (
            prop::option::of(0u64..60_000),
            prop::option::of(1.0f64..5.0),
        ),
        (0u64..10, 0u64..100_000, 0u64..1_000),
        prop::sample::subsequence(FINDINGS.to_vec(), 0..=FINDINGS.len()),
    )
        .prop_map(
            |(
                (hop, domain, class, codec),
                (answered, ner_ok, answered_ms),
                (setup_ms, mos),
                (retransmits, packets, lost),
                findings,
            )| {
                CallSample {
                    key: BucketKey {
                        next_hop: format!("10.0.{}.{}", hop / 256, hop % 256),
                        to_domain: format!("{domain}.example"),
                        response_class: class,
                        codec,
                    },
                    answered,
                    ner_ok: answered || ner_ok,
                    answered_ms: if answered { answered_ms } else { 0 },
                    setup_ms: setup_ms.filter(|_| answered),
                    mos,
                    retransmits,
                    packets,
                    lost,
                    findings,
                }
            },
        )
}

/// A list of `n` values of exactly `len` bytes each.
fn list(n: usize, len: usize) -> Vec<String> {
    vec!["v".repeat(len); n]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Whatever calls a member counts, the rollup it closes holds at most
    /// [`MAX_BUCKETS`] named buckets, passes the center's check, and is
    /// read by the center as one ingest record that adds up to the calls
    /// counted.
    #[test]
    fn a_closed_rollup_is_within_the_bounds_the_center_checks(
        calls in prop::collection::vec(sample(300), 1..400),
        secs in 1u64..=MAX_ROLLUP_SECS,
    ) {
        let mut roller = Roller::new(secs, at(0), 0);
        for (n, call) in calls.iter().enumerate() {
            prop_assert!(roller.count(&format!("call-{n}"), at(0), call), "a new call is counted");
        }
        let rollup = roller.close(at(0)).ok_or_else(|| TestCaseError::fail("a rollup"))?;
        let other = BucketKey::other();
        let named = rollup.buckets.iter().filter(|b| b.key != other).count();
        prop_assert!(named <= MAX_BUCKETS, "{named} named buckets; at most {MAX_BUCKETS}");
        prop_assert_eq!(rollup.check(), Ok(()), "the center's check accepts what a member closed");
        let line = rollup_line("s", 1, at(1), &rollup);
        let batch = parse_batch(line.as_bytes()).map_err(TestCaseError::fail)?;
        let Some(Record::Rollup(read)) = batch.first() else {
            return Err(TestCaseError::fail("the line is read as a rollup"));
        };
        prop_assert_eq!(&read.rollup, &rollup, "the center reads the rollup the member sent");
        prop_assert_eq!(
            rollup.total().calls,
            u64::try_from(calls.len()).unwrap_or(u64::MAX),
            "the rollup counts every call once"
        );
    }

    /// Deliveries keep to their bounds: each holds at most `max_records`
    /// lines and `max_bytes` bytes, in order, and only a line over
    /// `max_bytes` alone is left out.
    #[test]
    fn deliveries_keep_to_their_record_and_byte_bounds(
        lines in prop::collection::vec("[a-z]{0,40}", 0..200),
        max_records in 1usize..20,
        max_bytes in 1usize..120,
    ) {
        let (out, left_out) = batches(lines.clone(), max_records, max_bytes);
        for batch in &out {
            prop_assert!(!batch.is_empty(), "no delivery is empty");
            prop_assert!(batch.len() <= max_records, "{} lines; at most {max_records}", batch.len());
            let bytes: usize = batch.iter().map(String::len).sum();
            prop_assert!(bytes <= max_bytes, "{bytes} bytes; at most {max_bytes}");
        }
        let kept: Vec<String> = lines.iter().filter(|l| l.len() <= max_bytes).cloned().collect();
        prop_assert_eq!(out.concat(), kept, "every line that fits is delivered once, in order");
        prop_assert_eq!(left_out, lines.len() - out.iter().map(Vec::len).sum::<usize>(), "the rest is counted");
    }

    /// The center refuses call keys exactly when a list is over
    /// [`MAX_KEY_VALUES`] values, holds an empty value or one over
    /// [`MAX_KEY_BYTES`] bytes, or the call ends before it starts.
    #[test]
    fn call_keys_are_refused_exactly_past_their_bounds(
        n in 0usize..=MAX_KEY_VALUES + 2,
        len in 0usize..=MAX_KEY_BYTES + 2,
        list_at in 0usize..6,
        backwards in any::<bool>(),
    ) {
        let mut keys = CallKeys {
            first_at: at(10),
            last_at: if backwards { at(9) } else { at(10) },
            hop: Hop {
                src: IpAddr::from([192, 0, 2, 10]),
                dst: IpAddr::from([192, 0, 2, 20]),
                dst_port: 5060,
            },
            session_ids: Vec::new(),
            x_call_ids: Vec::new(),
            icids: Vec::new(),
            related_icids: Vec::new(),
            sdp_origins: Vec::new(),
            via_branches: Vec::new(),
            reused_sdp_origins: Vec::new(),
            reused_via_branches: Vec::new(),
            left_out: 0,
        };
        let values = list(n, len);
        match list_at {
            0 => keys.session_ids = values,
            1 => keys.x_call_ids = values,
            2 => keys.icids = values,
            3 => keys.related_icids = values,
            4 => keys.sdp_origins = values,
            _ => keys.via_branches = values,
        }
        let within = !backwards && n <= MAX_KEY_VALUES && (n == 0 || (1..=MAX_KEY_BYTES).contains(&len));
        prop_assert_eq!(keys.check().is_ok(), within, "{} values of {} bytes, backwards {}", n, len, backwards);
    }

    /// The center refuses a rollup exactly when it has more than
    /// [`MAX_BUCKETS`] named buckets, a value empty or over
    /// [`MAX_VALUE_BYTES`], or `secs` outside 1 to [`MAX_ROLLUP_SECS`].
    #[test]
    fn rollups_are_refused_exactly_past_their_bounds(
        named in 0usize..=MAX_BUCKETS + 2,
        with_other in any::<bool>(),
        len in 0usize..=MAX_VALUE_BYTES + 2,
        secs in 0u64..=MAX_ROLLUP_SECS + 1,
        findings in 0usize..=MAX_FINDINGS + 1,
    ) {
        let counts = Counts {
            calls: 1,
            findings: (0..findings).map(|i| (format!("f{i}"), 1)).collect(),
            ..Counts::default()
        };
        let mut buckets: Vec<Bucket> = (0..named)
            .map(|i| Bucket {
                key: BucketKey {
                    next_hop: "h".repeat(len),
                    to_domain: format!("{i}.example"),
                    response_class: "2xx".to_string(),
                    codec: "PCMU".to_string(),
                },
                counts: counts.clone(),
            })
            .collect();
        if with_other {
            buckets.push(Bucket { key: BucketKey::other(), counts: counts.clone() });
        }
        let rollup = Rollup { start: at(0), secs, capture_drops: 0, buckets };
        let within = (1..=MAX_ROLLUP_SECS).contains(&secs)
            && named <= MAX_BUCKETS
            && (named == 0 || (1..=MAX_VALUE_BYTES).contains(&len))
            && ((named == 0 && !with_other) || findings <= MAX_FINDINGS);
        prop_assert_eq!(
            rollup.check().is_ok(),
            within,
            "{} named buckets of {}-byte values, other {}, secs {}, {} findings",
            named, len, with_other, secs, findings
        );
    }

    /// The center refuses a batch of more than [`MAX_BATCH_RECORDS`]
    /// records, and takes one of exactly that many.
    #[test]
    fn a_batch_is_refused_exactly_past_its_record_bound(extra in 0usize..3) {
        let n = MAX_BATCH_RECORDS - 1 + extra;
        let body: String = (1..=n)
            .map(|seq| {
                format!(
                    "{{\"schema_version\":1,\"kind\":\"heartbeat\",\"stream\":\"s\",\"seq\":{seq},\
                     \"sent_at\":\"2026-11-11T12:00:00Z\",\"heartbeat_secs\":30,\"inventory\":{{}}}}\n"
                )
            })
            .collect();
        prop_assert_eq!(
            parse_batch(body.as_bytes()).map(|b| b.len()).ok(),
            (n <= MAX_BATCH_RECORDS).then_some(n),
            "{} records", n
        );
    }
}
