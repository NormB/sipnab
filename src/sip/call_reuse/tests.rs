// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The rules of [`super::starts_new_call`] and [`super::owner`], each as a
//! table of short call histories.
//!
//! A history is one line for each message: when it was sent in seconds, what
//! it is, its CSeq, its two tags and its Via branches. All of them carry one
//! Call-ID, and documentation addresses and numbers.

use super::{occurrence_of, owner, sip_call_id_of, starts_new_call};
use crate::net::TransportProto;
use crate::sip::SipMessage;
use crate::sip::dialog::SipDialog;
use crate::sip::dialog_store::DialogStore;
use crate::sip::parser::parse_sip;
use chrono::{DateTime, TimeDelta};
use std::net::{IpAddr, Ipv4Addr};

type TestError = Box<dyn std::error::Error>;

/// One message: seconds, start line, CSeq, `From` tag, `To` tag (`-` for
/// none), and `branch` or `branch@client`, topmost first, by commas.
type Row<'a> = (f64, &'a str, &'a str, &'a str, &'a str, &'a str);

/// The opening INVITE of the caller `a`.
const INVITE: &str = "INVITE";

/// Build and parse one row.
fn message(row: Row<'_>) -> Result<SipMessage, TestError> {
    let (at, what, cseq, from, to, branches) = row;
    let start = if what.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("SIP/2.0 {what} Reason")
    } else {
        format!("{what} sip:+12025550101@example.com SIP/2.0")
    };
    let vias: String = branches
        .split(',')
        .map(|b| {
            let (branch, client) = b.split_once('@').unwrap_or((b, "192.0.2.10"));
            format!("Via: SIP/2.0/UDP {client}:5060;branch=z9hG4bK-{branch}\r\n")
        })
        .collect();
    let to = if to == "-" {
        String::new()
    } else {
        format!(";tag={to}")
    };
    let raw = format!(
        "{start}\r\n{vias}From: <sip:+12025550100@example.com>;tag={from}\r\n\
         To: <sip:+12025550101@example.com>{to}\r\nCall-ID: table@192.0.2.10\r\n\
         CSeq: {cseq}\r\nContent-Length: 0\r\n\r\n"
    );
    let sent = DateTime::from_timestamp(1_760_000_000, 0).ok_or("a valid time")?
        + TimeDelta::milliseconds((at * 1000.0) as i64);
    let host = |n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
    Ok(parse_sip(
        raw.as_bytes(),
        sent,
        host(10),
        host(20),
        5060,
        5060,
        TransportProto::Udp,
    )?)
}

/// How many calls a store tells `rows` apart as.
fn calls(rows: &[Row<'_>]) -> Result<usize, TestError> {
    let mut store = DialogStore::new(100, true);
    for row in rows {
        store.process_message(message(*row)?);
    }
    Ok(store.len())
}

/// One dialog of `rows`.
fn dialog(rows: &[Row<'_>]) -> Result<SipDialog, TestError> {
    let mut store = DialogStore::new(100, true);
    for row in rows {
        store.process_message(message(*row)?);
    }
    let first = message(rows[0])?;
    assert_eq!(store.len(), 1, "the fixture is one call");
    let mut dialog = SipDialog::new(&first).ok_or("a dialog")?;
    let held = store.dialog_of(&first).ok_or("the call")?;
    dialog.to_tag.clone_from(&held.to_tag);
    Ok(dialog)
}

/// What one real call can send stays one call, however long its gaps.
#[test]
fn one_call_stays_one_call() -> Result<(), TestError> {
    let answered = |to: &'static str| {
        [
            (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
            (1.0, "200", "1 INVITE", "a", to, "i1"),
        ]
    };
    let mut cases: Vec<(&str, Vec<Row<'_>>)> = vec![
        (
            "a retransmission",
            vec![
                (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
                (0.5, INVITE, "1 INVITE", "a", "-", "i1"),
                (31.5, INVITE, "1 INVITE", "a", "-", "i1"),
            ],
        ),
        (
            "retransmissions on a slow link, T1 = 2 s",
            [0.0, 2.0, 6.0, 14.0, 30.0, 62.0, 126.0]
                .map(|at| (at, INVITE, "1 INVITE", "a", "-", "i1"))
                .to_vec(),
        ),
        (
            "a challenge answered",
            vec![
                (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
                (0.1, "407", "1 INVITE", "a", "p", "i1"),
                (0.2, "ACK", "1 ACK", "a", "p", "i1"),
                (40.0, INVITE, "2 INVITE", "a", "-", "i2"),
                (41.0, "200", "2 INVITE", "a", "b", "i2"),
            ],
        ),
        (
            "a parallel fork",
            vec![
                (0.0, INVITE, "1 INVITE", "a", "-", "f1,i1"),
                (0.0, INVITE, "1 INVITE", "a", "-", "f2,i1"),
                (3.0, "180", "1 INVITE", "a", "b1", "f1,i1"),
                (3.1, "180", "1 INVITE", "a", "b2", "f2,i1"),
                (9.0, "200", "1 INVITE", "a", "b2", "f2,i1"),
            ],
        ),
        (
            "a hunt whose targets ring 35 s each",
            vec![
                (0.0, INVITE, "1 INVITE", "a", "-", "f1,i1"),
                (0.1, "486", "1 INVITE", "a", "b1", "f1,i1"),
                (0.2, INVITE, "1 INVITE", "a", "-", "f2,i1"),
                (0.5, "180", "1 INVITE", "a", "b2", "f2,i1"),
                (35.2, "CANCEL", "1 CANCEL", "a", "-", "f2,i1"),
                (35.3, "487", "1 INVITE", "a", "b2", "f2,i1"),
                (35.4, INVITE, "1 INVITE", "a", "-", "f3,i1"),
                (36.0, "200", "1 INVITE", "a", "b3", "f3,i1"),
            ],
        ),
        (
            "a hunt with 40 s between its targets",
            vec![
                (0.0, INVITE, "1 INVITE", "a", "-", "f1,i1"),
                (0.1, "486", "1 INVITE", "a", "b1", "f1,i1"),
                (40.1, INVITE, "1 INVITE", "a", "-", "f2,i1"),
                (40.2, "480", "1 INVITE", "a", "b2", "f2,i1"),
                (80.2, INVITE, "1 INVITE", "a", "-", "f3,i1"),
                (81.0, "200", "1 INVITE", "a", "b3", "f3,i1"),
            ],
        ),
        (
            "a new caller tag at once after a failure",
            vec![
                (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
                (0.1, "503", "1 INVITE", "a", "b1", "i1"),
                (0.2, INVITE, "1 INVITE", "a2", "-", "i2"),
            ],
        ),
        (
            "a copy behind an ALG that rewrites the sent-by",
            vec![
                (0.0, INVITE, "1 INVITE", "a", "-", "i1@192.0.2.10"),
                (0.002, INVITE, "1 INVITE", "a", "-", "i1@198.51.100.7"),
            ],
        ),
        (
            "a call joined in the middle, then its earlier file",
            vec![
                (900.0, "BYE", "2 BYE", "a", "b", "i9"),
                (900.1, "200", "2 BYE", "a", "b", "i9"),
                (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
                (1.0, "200", "1 INVITE", "a", "b", "i1"),
            ],
        ),
        (
            "a call joined in the middle that gets an INVITE",
            vec![
                (0.0, "BYE", "2 BYE", "a", "b", "i9"),
                (900.0, INVITE, "1 INVITE", "a", "-", "i1"),
            ],
        ),
        (
            "two files read newest first",
            vec![
                (900.0, INVITE, "1 INVITE", "a", "-", "i1"),
                (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
            ],
        ),
    ];
    for (name, later) in [
        (
            "a session timer's re-INVITE",
            (1800.0, INVITE, "2 INVITE", "a", "b", "i2"),
        ),
        (
            "a re-INVITE from the callee",
            (1800.0, INVITE, "7 INVITE", "b", "a", "j1"),
        ),
        ("a REFER", (1800.0, "REFER", "2 REFER", "a", "b", "i2")),
        (
            "another opening INVITE while the call is up",
            (1800.0, INVITE, "2 INVITE", "a", "-", "i2"),
        ),
    ] {
        let mut rows = answered("b").to_vec();
        rows.push(later);
        cases.push((name, rows));
    }
    for (name, rows) in cases {
        assert_eq!(calls(&rows)?, 1, "{name}");
    }
    Ok(())
}

/// A Call-ID used again after its call is over is another call.
#[test]
fn a_call_id_used_again_is_another_call() -> Result<(), TestError> {
    let ended = [
        (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
        (0.1, "200", "1 INVITE", "a", "b", "i1"),
        (10.0, "BYE", "2 BYE", "a", "b", "i2"),
    ];
    let failed = [
        (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
        (0.1, "404", "1 INVITE", "a", "b", "i1"),
    ];
    let lost_bye = [ended[0], ended[1]];
    for (name, first, again, expected) in [
        (
            "the same INVITE after a BYE",
            &ended[..],
            (42.0, INVITE, "1 INVITE", "a", "-", "i1"),
            2,
        ),
        (
            "sooner than 32 s after it",
            &ended[..],
            (41.9, INVITE, "1 INVITE", "a", "-", "i1"),
            1,
        ),
        (
            "other tags after a BYE",
            &ended[..],
            (42.0, INVITE, "1 INVITE", "c", "-", "k1"),
            2,
        ),
        (
            "the same INVITE after a failure",
            &failed[..],
            (64.2, INVITE, "1 INVITE", "a", "-", "i1"),
            2,
        ),
        (
            "other tags after a failure",
            &failed[..],
            (32.1, INVITE, "1 INVITE", "c", "-", "k1"),
            2,
        ),
        (
            "the same INVITE after a BYE not captured",
            &lost_bye[..],
            (10_800.0, INVITE, "1 INVITE", "a", "-", "i1"),
            2,
        ),
    ] {
        let mut rows = first.to_vec();
        rows.push(again);
        assert_eq!(calls(&rows)?, expected, "{name}");
        let held = first
            .iter()
            .try_fold(DialogStore::new(9, true), |mut store, row| {
                store.process_message(message(*row)?);
                Ok::<_, TestError>(store)
            })?;
        let dialog = held.iter().next().ok_or("the first call")?;
        assert_eq!(
            starts_new_call(dialog, &message(again)?),
            expected == 2,
            "{name}"
        );
    }
    Ok(())
}

/// Which of three calls each message goes to. The first two have the same
/// two tags; the last has no answer yet.
#[test]
fn a_message_goes_to_the_newest_call_that_claims_it() -> Result<(), TestError> {
    let one = dialog(&[
        (0.0, INVITE, "1 INVITE", "a", "-", "i1"),
        (0.1, "200", "1 INVITE", "a", "b", "i1"),
    ])?;
    let two = dialog(&[
        (100.0, INVITE, "1 INVITE", "a", "-", "i1"),
        (100.1, "200", "1 INVITE", "a", "b", "i1"),
    ])?;
    let three = dialog(&[(200.0, INVITE, "1 INVITE", "a", "-", "i1")])?;
    let calls = [&one, &two, &three];
    for (name, row, index, named) in [
        (
            "an answer, with the earlier calls' tag",
            (200.1, "200", "1 INVITE", "a", "b", "i1"),
            2,
            true,
        ),
        (
            "an answer, with another tag",
            (200.1, "404", "1 INVITE", "a", "c", "i1"),
            2,
            true,
        ),
        (
            "a provisional answer without a tag",
            (200.1, "100", "1 INVITE", "a", "-", "i1"),
            2,
            false,
        ),
        (
            "a late BYE of the tags both have",
            (200.1, "BYE", "2 BYE", "a", "b", "i2"),
            1,
            true,
        ),
        (
            "the same from the callee",
            (200.1, "BYE", "2 BYE", "b", "a", "j2"),
            1,
            true,
        ),
        (
            "a message sent before the last call began",
            (150.0, "OPTIONS", "3 OPTIONS", "a", "-", "i3"),
            1,
            false,
        ),
        (
            "one sent before all of them",
            (-5.0, "OPTIONS", "3 OPTIONS", "a", "-", "i3"),
            0,
            false,
        ),
    ] {
        let found = owner(&calls, &message(row)?).ok_or("an owner")?;
        assert_eq!((found.index, found.named), (index, named), "{name}");
    }
    assert_eq!(
        owner(&[], &message((0.0, INVITE, "1 INVITE", "a", "-", "i1"))?),
        None,
        "no call, no owner"
    );
    Ok(())
}

/// A key gives back its Call-ID and its place.
#[test]
fn a_key_is_read_back() {
    for (key, wire, place) in [
        ("x@h", "x@h", 1),
        ("x@h;call=2", "x@h", 2),
        ("x@h;call=y", "x@h;call=y", 1),
    ] {
        assert_eq!(
            (sip_call_id_of(key), occurrence_of(key)),
            (wire, place),
            "{key}"
        );
    }
}
