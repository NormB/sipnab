// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Two calls with one Call-ID ([`crate::sip::call_reuse`]): which INVITE
//! starts another call, where each message goes, and that a `--cores` merge
//! tells the calls apart as one store does.
//!
//! The load generator of these fixtures does what SIPp does with a Call-ID it
//! counts from its process number: Call-ID, `From` tag, CSeq and Via branch
//! are the same in every run, and only the answer's `To` tag differs. Every
//! address and number is a documentation one.

use super::DialogStore;
use crate::net::TransportProto;
use crate::sip::SipMessage;
use crate::sip::dialog::DialogState;
use crate::sip::parser::parse_sip;
use chrono::{DateTime, TimeDelta, Utc};
use std::net::{IpAddr, Ipv4Addr};

type TestError = Box<dyn std::error::Error>;

/// The Call-ID every fixture call uses.
const CALL: &str = "1-4242@192.0.2.10";

/// `ms` milliseconds after the fixtures' start.
fn at(ms: i64) -> Result<DateTime<Utc>, TestError> {
    let start = DateTime::from_timestamp(1_760_000_000, 0).ok_or("a valid time")?;
    Ok(start + TimeDelta::milliseconds(ms))
}

/// One message of a fixture call.
struct Line<'a> {
    /// The start line.
    start: &'a str,
    /// The CSeq value.
    cseq: &'a str,
    /// The `From` tag.
    from: &'a str,
    /// The `To` tag; empty for none.
    to: &'a str,
    /// The Via values, topmost first.
    vias: &'a [&'a str],
}

/// The client's Via in every run.
const VIA: &str = "SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-4242-1-1";

/// Build and parse `line` at `ms`.
fn message(line: &Line<'_>, ms: i64) -> Result<SipMessage, TestError> {
    let mut raw = format!("{}\r\n", line.start);
    for via in line.vias {
        raw.push_str(&format!("Via: {via}\r\n"));
    }
    let tag = |t: &str| {
        if t.is_empty() {
            String::new()
        } else {
            format!(";tag={t}")
        }
    };
    raw.push_str(&format!(
        "From: <sip:+12025550100@example.com>{}\r\nTo: <sip:+12025550101@example.com>{}\r\n\
         Call-ID: {CALL}\r\nCSeq: {}\r\nContent-Length: 0\r\n\r\n",
        tag(line.from),
        tag(line.to),
        line.cseq
    ));
    Ok(parse_sip(
        raw.as_bytes(),
        at(ms)?,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
        5060,
        5060,
        TransportProto::Udp,
    )?)
}

/// The INVITE every run sends.
fn invite(ms: i64) -> Result<SipMessage, TestError> {
    invite_of("caller-1", &[VIA], ms)
}

/// An INVITE from the caller `from` through `vias`.
fn invite_of(from: &str, vias: &[&str], ms: i64) -> Result<SipMessage, TestError> {
    message(
        &Line {
            start: "INVITE sip:+12025550101@example.com SIP/2.0",
            cseq: "1 INVITE",
            from,
            to: "",
            vias,
        },
        ms,
    )
}

/// A final answer to the INVITE, under the `To` tag `to`.
fn answer(status: &str, to: &str, ms: i64) -> Result<SipMessage, TestError> {
    message(
        &Line {
            start: &format!("SIP/2.0 {status}"),
            cseq: "1 INVITE",
            from: "caller-1",
            to,
            vias: &[VIA],
        },
        ms,
    )
}

/// The BYE of the call answered as `to`.
fn bye(to: &str, ms: i64) -> Result<SipMessage, TestError> {
    message(
        &Line {
            start: "BYE sip:+12025550101@example.com SIP/2.0",
            cseq: "2 BYE",
            from: "caller-1",
            to,
            vias: &["SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-4242-1-7"],
        },
        ms,
    )
}

/// A call from `start` that is answered as `to` and ends after `secs`.
fn call(start: i64, secs: i64, to: &str) -> Result<Vec<SipMessage>, TestError> {
    Ok(vec![
        invite(start)?,
        answer("200 OK", to, start + 20)?,
        bye(to, start + secs * 1000)?,
    ])
}

/// A store fed `messages`.
fn store_of(messages: impl IntoIterator<Item = SipMessage>) -> DialogStore {
    let mut store = DialogStore::new(100, true);
    for m in messages {
        store.process_message(m);
    }
    store
}

/// Each dialog's key, Call-ID, state and message count, in store order.
fn seen(store: &DialogStore) -> Vec<(String, String, DialogState, usize)> {
    store
        .iter()
        .map(|d| {
            (
                d.call_id.clone(),
                d.sip_call_id().to_owned(),
                d.state().clone(),
                d.messages.len(),
            )
        })
        .collect()
}

/// The key of the second call.
fn second() -> String {
    format!("{CALL};call=2")
}

/// The same INVITE three hours after the call ended is another call: its own
/// dialog, times, messages and vCon uuid, and the first one is not touched.
#[test]
fn a_call_id_used_again_after_the_bye_is_another_call() -> Result<(), TestError> {
    let hours = 3 * 3_600_000;
    let mut store = store_of(call(0, 10, "callee-1")?);
    let first_updated = store.get(CALL).ok_or("the first call")?.updated_at;
    for m in call(hours, 4, "callee-2")? {
        store.process_message(m);
    }
    assert_eq!(
        seen(&store),
        [
            (CALL.to_owned(), CALL.to_owned(), DialogState::Completed, 3),
            (second(), CALL.to_owned(), DialogState::Completed, 3),
        ],
        "two whole calls"
    );
    let (one, two) = (
        store.get(CALL).ok_or("the first call")?,
        store.get(&second()).ok_or("the second call")?,
    );
    assert_eq!(one.updated_at, first_updated, "the first is as it was");
    assert_eq!(
        two.created_at,
        at(hours)?,
        "the second begins at its own INVITE"
    );
    assert_eq!(
        two.to_tag.as_deref(),
        Some("callee-2"),
        "and has its own answer"
    );
    assert_eq!(
        store.newest_reuse(CALL),
        Some(second().as_str()),
        "a relay's traffic goes to the newest call"
    );
    Ok(())
}

/// A capture that begins with the second call gives it the uuid it has in a
/// capture of both: the uuid does not depend on what was seen before.
#[cfg(feature = "vcon")]
#[test]
fn a_reused_call_id_keeps_each_calls_uuid() -> Result<(), TestError> {
    let uuid = |store: &DialogStore, key: &str| -> Result<String, TestError> {
        let dialog = store.get(key).ok_or("the call")?;
        Ok(crate::output::vcon::dialog_uuid(dialog, "capture.pcap"))
    };
    let later = 10_800_000;
    let both = store_of(
        call(0, 10, "callee-1")?
            .into_iter()
            .chain(call(later, 4, "callee-2")?),
    );
    let alone = store_of(call(later, 4, "callee-2")?);
    assert_eq!(
        uuid(&both, &second())?,
        uuid(&alone, CALL)?,
        "the uuid does not depend on what was seen before"
    );
    assert_ne!(
        uuid(&both, &second())?,
        uuid(&both, CALL)?,
        "each call has its own"
    );
    Ok(())
}

/// One request seen before and after a proxy is one call, also when the
/// second capture point's clock puts it after the end.
#[test]
fn another_hop_of_the_invite_is_the_same_call() -> Result<(), TestError> {
    let proxy = "SIP/2.0/UDP 192.0.2.20:5060;branch=z9hG4bK-proxy-77";
    let mut store = store_of(call(0, 10, "callee-1")?);
    store.process_message(invite_of("caller-1", &[proxy, VIA], 12_000)?);
    assert_eq!(store.len(), 1, "one request at two hops");
    Ok(())
}

/// A late message of the first call goes to the first call, by its tags.
#[test]
fn a_late_message_goes_to_the_call_its_tags_name() -> Result<(), TestError> {
    let mut store = store_of(call(0, 10, "callee-1")?);
    store.process_message(invite(60_000)?);
    store.process_message(answer("200 OK", "callee-2", 60_020)?);
    let late = bye("callee-1", 60_030)?;
    assert_eq!(
        store.dialog_of(&late).map(|d| d.call_id.as_str()),
        Some(CALL),
        "the tags are the first call's"
    );
    store.process_message(late);
    let two = store.get(&second()).ok_or("the second call")?;
    assert_eq!(*two.state(), DialogState::InCall, "still up");
    Ok(())
}

/// A replayed capture: 36 s after its BYE the call is on the wire again with
/// both tags, the CSeqs and the branches as before, and the callee hangs up.
/// Every message of the second run is the second call's.
#[test]
fn a_replayed_call_is_a_call_of_its_own() -> Result<(), TestError> {
    let run = |start: i64| -> Result<Vec<SipMessage>, TestError> {
        let bye = |first: &str, ms| {
            message(
                &Line {
                    start: first,
                    cseq: "99749930 BYE",
                    from: "callee-1",
                    to: "caller-1",
                    vias: &["SIP/2.0/UDP 192.0.2.20:5060;branch=z9hG4bKj14v7jcDQN1Kj"],
                },
                ms,
            )
        };
        Ok(vec![
            invite(start)?,
            answer("100 Trying", "", start + 1)?,
            answer("200 OK", "callee-1", start + 6)?,
            bye("BYE sip:+12025550100@example.com SIP/2.0", start + 8_518)?,
            bye("SIP/2.0 200 OK", start + 8_519)?,
        ])
    };
    let store = store_of(run(0)?.into_iter().chain(run(44_412)?));
    let whole = |key: String| (key, CALL.to_owned(), DialogState::Completed, 5);
    assert_eq!(
        seen(&store),
        [whole(CALL.to_owned()), whole(second())],
        "each run is whole"
    );
    assert!(
        store.iter().all(|d| d.timing.total_retransmits() == 0),
        "no message of the second run was taken for a copy"
    );
    Ok(())
}

/// A proxy that keeps no state refuses the same INVITE twice under one `To`
/// tag, 159 s apart: two failed calls, each with its own refusal.
#[test]
fn a_refusal_under_the_same_tag_is_the_later_calls_own() -> Result<(), TestError> {
    let run = |start: i64| -> Result<Vec<SipMessage>, TestError> {
        Ok(vec![
            invite(start)?,
            answer("404 Not Found", "proxy-1", start + 4)?,
        ])
    };
    let store = store_of(run(0)?.into_iter().chain(run(158_305)?));
    let whole = |key: String| (key, CALL.to_owned(), DialogState::Failed, 2);
    assert_eq!(
        seen(&store),
        [whole(CALL.to_owned()), whole(second())],
        "each refusal is with its INVITE"
    );
    Ok(())
}

/// A message is compared with the newest calls alone, however many used the
/// Call-ID, and still reaches its own.
#[test]
fn many_calls_with_one_call_id_stay_apart() -> Result<(), TestError> {
    let runs = 3 * i64::try_from(crate::sip::call_reuse::NEWEST_CALLS)?;
    let mut store = DialogStore::new(100, true);
    for run in 0..runs {
        for m in call(run * 60_000, 4, "callee-1")? {
            store.process_message(m);
        }
    }
    assert_eq!(store.len(), usize::try_from(runs)?, "each run is a call");
    assert!(
        store.iter().all(|d| d.messages.len() == 3),
        "each call has its own three messages"
    );
    Ok(())
}

/// A REGISTER refreshed for hours keeps one dialog: its Call-ID is meant to
/// be used again.
#[test]
fn a_registration_keeps_one_dialog() -> Result<(), TestError> {
    let register = |ms| {
        message(
            &Line {
                start: "REGISTER sip:example.com SIP/2.0",
                cseq: "1 REGISTER",
                from: "caller-1",
                to: "",
                vias: &[VIA],
            },
            ms,
        )
    };
    let store = store_of([register(0)?, register(3_600_000)?, register(7_200_000)?]);
    assert_eq!(store.len(), 1, "one registration");
    Ok(())
}

/// The first call leaves the store before the second: the second keeps its
/// key, and its messages still reach it.
#[test]
fn the_second_call_outlives_the_first() -> Result<(), TestError> {
    let mut store = store_of(call(0, 10, "callee-1")?);
    store.process_message(invite(60_000)?);
    store.retain(|d| d.occurrence > 1);
    store.process_message(answer("200 OK", "callee-2", 60_020)?);
    assert_eq!(
        seen(&store),
        [(second(), CALL.to_owned(), DialogState::InCall, 2)],
        "the answer reached the second call"
    );
    let named = store.get(CALL).map(|d| d.call_id.clone());
    assert_eq!(named, Some(second()), "the Call-ID names the oldest held");
    assert!(store.get_call(CALL).is_none(), "and not as the first call");
    Ok(())
}

/// At capacity without rotation the second call is refused as a call, and
/// its messages do not change the first.
#[test]
fn a_refused_second_call_does_not_change_the_first() -> Result<(), TestError> {
    let mut store = DialogStore::new(1, false);
    for m in call(0, 10, "callee-1")?
        .into_iter()
        .chain(call(60_000, 4, "callee-2")?)
    {
        store.process_message(m);
    }
    assert_eq!(
        seen(&store),
        [(CALL.to_owned(), CALL.to_owned(), DialogState::Completed, 3)],
        "the first call is as it was"
    );
    assert_eq!(
        store.total_capacity_dialogs_dropped(),
        1,
        "one call was refused"
    );
    Ok(())
}

/// Workers that each read one side of the calls rebuild them as one store
/// fed every message does, whichever worker saw which.
#[test]
fn a_merge_tells_the_calls_apart_as_one_store_does() -> Result<(), TestError> {
    let every = || -> Result<Vec<SipMessage>, TestError> {
        let mut all = call(0, 10, "callee-1")?;
        all.extend(call(60_000, 4, "callee-2")?);
        all.extend(call(120_000, 5, "callee-3")?);
        Ok(all)
    };
    let one = store_of(every()?);
    assert_eq!(one.len(), 3, "the fixture is three calls");
    for workers in 2..=4usize {
        let mut stores: Vec<DialogStore> =
            (0..workers).map(|_| DialogStore::new(100, true)).collect();
        for (i, m) in every()?.into_iter().enumerate() {
            stores[i % workers].process_message(m);
        }
        let mut merged = DialogStore::new(100, true);
        merged.merge(stores, |_, at| at);
        assert_eq!(seen(&merged), seen(&one), "{workers} workers");
        assert_eq!(
            merged.newest_reuse(CALL),
            one.newest_reuse(CALL),
            "{workers} workers: the newest call"
        );
        assert_eq!(
            merged.dialogs_opened_by_method(),
            one.dialogs_opened_by_method(),
            "{workers} workers: each call is opened once"
        );
    }
    Ok(())
}

/// The two calls are not two legs of one, whatever identifiers they share.
#[test]
fn two_calls_with_one_call_id_are_not_correlated() -> Result<(), TestError> {
    let store = store_of(
        call(0, 1, "callee-1")?
            .into_iter()
            .chain(call(40_000, 1, "callee-2")?),
    );
    assert_eq!(store.len(), 2, "the fixture is two calls");
    assert!(
        store.find_correlated(CALL).is_empty(),
        "two calls are not legs of one"
    );
    Ok(())
}
