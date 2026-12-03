// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Conformance of the dialog tracker to the TLA+ model of RFC 3261.
//!
//! `docs/design/formal/SipDialogObserver.tla` models one INVITE dialog as a
//! passive observer on the path sees it: the INVITE and non-INVITE client and
//! server transactions of RFC 3261 section 17, the 2xx and its ACK
//! (13.2.2.4, 13.3.1.4), CANCEL (9), BYE (15) and one re-INVITE (14), over a
//! network that reorders, retransmits and loses messages. TLC enumerated every
//! complete behavior at the model's bounds, and
//! `docs/design/formal/export_traces.py` wrote each one to
//! `tests/fixtures/formal/sip_dialog_traces.txt.gz`: the messages the tap
//! saw, the label the RFC gives after each, and the label at the end.
//!
//! This file replays every trace through the real tracker
//! ([`DialogStore::process_message`], the call the capture pipeline makes)
//! and compares sipnab's `DialogState` after each message with the model's
//! label. A trace the RFC forbids carries the label `Violation`, and sipnab
//! agrees with it only when its linter reports a finding on the dialog.
//!
//! Every disagreement is grouped by what kind it is (`Key`). The groups
//! sipnab has today are listed in [`KNOWN`], each with the finding it was
//! reported as on 2026-11-30. The test fails on a new group, and on a listed
//! group that no longer occurs: fixing the tracker means deleting its line
//! here, and a regression cannot hide inside an old group's count.
//!
//! The messages are built from text and parsed by the real parser
//! ([`parse_sip`]), then fed to the store. A pcap round trip is not used:
//! the capture path hands the store the same parsed message, and per trace
//! it would add a file write and a capture read for each of tens of
//! thousands of traces without reaching any other tracker code.
//!
//! All addresses are RFC 5737 documentation addresses and all names are
//! `example.com`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, TimeZone, Utc};
use sipnab::DialogStore;
use sipnab::net::TransportProto;
use sipnab::sip::lint::{LintConfig, Linter};
use sipnab::sip::message::SipMessage;
use sipnab::sip::parser::parse_sip;

type TestError = Box<dyn std::error::Error>;

/// The traces TLC exported.
const TRACES: &[u8] = include_bytes!("fixtures/formal/sip_dialog_traces.txt.gz");

/// The caller (UAC).
const CALLER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
/// The callee (UAS).
const CALLEE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
/// RFC 3261 timer B and the CANCEL timeout of section 9.1: 64*T1 with the
/// default T1 of 500 ms.
const SIXTY_FOUR_T1: chrono::TimeDelta = chrono::TimeDelta::seconds(32);

/// The one Call-ID every trace uses; each trace gets a store of its own.
const CALL_ID: &str = "formal-dialog@example.com";

/// One complete behavior of the model.
struct Trace {
    /// The label once no user agent has anything left to send.
    end: String,
    /// The messages the tap saw, in order, as model tokens.
    tokens: Vec<String>,
    /// The model's label after each message.
    labels: Vec<String>,
}

/// The fixture: the model's branch table and its traces.
struct Fixture {
    /// Token to top-Via branch, from the model's `Branch` operator.
    branches: BTreeMap<String, String>,
    /// Every complete behavior in which the tap saw at least one message.
    traces: Vec<Trace>,
    /// Behaviors in which the tap saw nothing.
    empty: usize,
}

/// Read the fixture: its `token` and `label` tables, then one line per
/// trace, `<end> <token letters> <label letters>`.
fn fixture() -> Result<Fixture, TestError> {
    let mut text = String::new();
    flate2::read::GzDecoder::new(TRACES).read_to_string(&mut text)?;
    let mut branches = BTreeMap::new();
    let mut token_of: BTreeMap<char, String> = BTreeMap::new();
    let mut label_of: BTreeMap<char, String> = BTreeMap::new();
    let mut traces = Vec::new();
    let mut empty = 0;
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["token", code, token, branch] => {
                let code = code.chars().next().ok_or("empty token code")?;
                token_of.insert(code, (*token).to_string());
                branches.insert((*token).to_string(), (*branch).to_string());
            }
            ["label", code, label] => {
                let code = code.chars().next().ok_or("empty label code")?;
                label_of.insert(code, (*label).to_string());
            }
            [end, tokens, labels] => {
                let decode = |codes: &str, table: &BTreeMap<char, String>| {
                    codes
                        .chars()
                        .map(|c| table.get(&c).cloned().ok_or(format!("unknown code {c}")))
                        .collect::<Result<Vec<String>, String>>()
                };
                let end = decode(end, &label_of)?;
                let tokens = decode(tokens, &token_of)?;
                let labels = decode(labels, &label_of)?;
                let [end] = end.as_slice() else {
                    return Err(format!("malformed end label: {line}").into());
                };
                if tokens.len() != labels.len() {
                    return Err(format!(
                        "trace with {} tokens and {} labels",
                        tokens.len(),
                        labels.len()
                    )
                    .into());
                }
                // A behavior in which the tap saw nothing (the callee was
                // down and the only INVITE was lost before the tap) has no
                // dialog for sipnab to label.
                if tokens.is_empty() {
                    empty += 1;
                    continue;
                }
                traces.push(Trace {
                    end: end.clone(),
                    tokens,
                    labels,
                });
            }
            _ => return Err(format!("unknown fixture line: {line}").into()),
        }
    }
    Ok(Fixture {
        branches,
        traces,
        empty,
    })
}

/// Who sends a token: `true` for the caller.
fn from_caller(token: &str) -> bool {
    matches!(
        token,
        "INV" | "ACKF" | "CAN" | "ACK2" | "BYE" | "RINV" | "RACK2" | "RACKF" | "200Bc"
    )
}

/// The SIP text a model token stands for (the table in
/// `docs/design/formal-sip-dialog.md`). Every header a field rule checks is
/// present, so a legal trace lints clean and a finding means something.
fn sip_text(token: &str, branch: &str) -> Result<String, TestError> {
    let caller_via = format!("Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK-{branch}\r\n");
    let callee_via = format!("Via: SIP/2.0/UDP 198.51.100.20:5060;branch=z9hG4bK-{branch}\r\n");
    let from_caller_hdr = "From: <sip:alice@example.com>;tag=caller-tag\r\n";
    let to_callee_untagged = "To: <sip:bob@example.com>\r\n";
    let to_callee_tagged = "To: <sip:bob@example.com>;tag=callee-tag\r\n";
    let call_id = format!("Call-ID: {CALL_ID}\r\n");
    let caller_contact = "Contact: <sip:alice@192.0.2.10:5060>\r\n";
    let callee_contact = "Contact: <sip:bob@198.51.100.20:5060>\r\n";
    let end = "Content-Length: 0\r\n\r\n";

    // A request from the caller.
    let request = |method: &str, ruri: &str, to: &str, cseq: u32, contact: bool| {
        format!(
            "{method} {ruri} SIP/2.0\r\n{caller_via}Max-Forwards: 70\r\n{from_caller_hdr}{to}\
             {call_id}CSeq: {cseq} {method}\r\n{}{end}",
            if contact { caller_contact } else { "" }
        )
    };
    // A response from the callee to a caller's request.
    let response = |code: u16, reason: &str, to: &str, cseq: u32, method: &str, extra: &str| {
        format!(
            "SIP/2.0 {code} {reason}\r\n{caller_via}{from_caller_hdr}{to}{call_id}\
             CSeq: {cseq} {method}\r\n{extra}{end}"
        )
    };
    let bob = "sip:bob@example.com";
    let bob_target = "sip:bob@198.51.100.20:5060";
    Ok(match token {
        "INV" => request("INVITE", bob, to_callee_untagged, 1, true),
        "CAN" => request("CANCEL", bob, to_callee_untagged, 1, false),
        "ACKF" => request("ACK", bob, to_callee_tagged, 1, false),
        "ACK2" => request("ACK", bob_target, to_callee_tagged, 1, false),
        "BYE" => request("BYE", bob_target, to_callee_tagged, 2, false),
        "RINV" => request("INVITE", bob_target, to_callee_tagged, 3, true),
        "RACK2" | "RACKF" => request("ACK", bob_target, to_callee_tagged, 3, false),
        "100" => response(100, "Trying", to_callee_untagged, 1, "INVITE", ""),
        "180" => response(
            180,
            "Ringing",
            to_callee_tagged,
            1,
            "INVITE",
            callee_contact,
        ),
        "200I" => response(200, "OK", to_callee_tagged, 1, "INVITE", callee_contact),
        "487I" => response(487, "Request Terminated", to_callee_tagged, 1, "INVITE", ""),
        "486I" => response(486, "Busy Here", to_callee_tagged, 1, "INVITE", ""),
        "302I" => response(
            302,
            "Moved Temporarily",
            to_callee_tagged,
            1,
            "INVITE",
            "Contact: <sip:carol@example.com>\r\n",
        ),
        "200C" => response(200, "OK", to_callee_tagged, 1, "CANCEL", ""),
        "481C" => response(
            481,
            "Call/Transaction Does Not Exist",
            to_callee_tagged,
            1,
            "CANCEL",
            "",
        ),
        "200B" => response(200, "OK", to_callee_tagged, 2, "BYE", ""),
        "481B" => response(
            481,
            "Call/Transaction Does Not Exist",
            to_callee_tagged,
            2,
            "BYE",
            "",
        ),
        "200R" => response(200, "OK", to_callee_tagged, 3, "INVITE", callee_contact),
        "488R" => response(
            488,
            "Not Acceptable Here",
            to_callee_tagged,
            3,
            "INVITE",
            "",
        ),
        "481R" => response(
            481,
            "Call/Transaction Does Not Exist",
            to_callee_tagged,
            3,
            "INVITE",
            "",
        ),
        // The callee's BYE: its own request, From and To the other way round.
        "BYEc" => format!(
            "BYE sip:alice@192.0.2.10:5060 SIP/2.0\r\n{callee_via}Max-Forwards: 70\r\n\
             From: <sip:bob@example.com>;tag=callee-tag\r\n\
             To: <sip:alice@example.com>;tag=caller-tag\r\n{call_id}CSeq: 1 BYE\r\n{end}"
        ),
        "200Bc" => format!(
            "SIP/2.0 200 OK\r\n{callee_via}From: <sip:bob@example.com>;tag=callee-tag\r\n\
             To: <sip:alice@example.com>;tag=caller-tag\r\n{call_id}CSeq: 1 BYE\r\n{end}"
        ),
        other => {
            return Err(
                format!("the fixture names a token this test cannot build: {other}").into(),
            );
        }
    })
}

/// Every token's message, parsed once by the real parser.
fn messages(fixture: &Fixture) -> Result<BTreeMap<String, SipMessage>, TestError> {
    let base = base_time()?;
    let mut out = BTreeMap::new();
    for (token, branch) in &fixture.branches {
        let text = sip_text(token, branch)?;
        let (src, dst) = if from_caller(token) {
            (CALLER, CALLEE)
        } else {
            (CALLEE, CALLER)
        };
        let msg = parse_sip(
            text.as_bytes(),
            base,
            src,
            dst,
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("the {token} message must parse: {e:?}"))?;
        out.insert(token.clone(), msg);
    }
    Ok(out)
}

/// The capture clock every trace starts at.
fn base_time() -> Result<DateTime<Utc>, TestError> {
    Ok(Utc
        .with_ymd_and_hms(2026, 1, 1, 12, 0, 0)
        .single()
        .ok_or("a valid base timestamp")?)
}

/// What one replay found after one message.
struct Step {
    /// sipnab's state name.
    tracker: &'static str,
    /// Whether that state is final (`DialogState::is_final`).
    is_final: bool,
    /// On the last message only: the state once every timer has fired, read
    /// through `state_at` 64*T1 after the last message. The model's end label
    /// assumes the same ("no user agent has anything left to send").
    ended: Option<&'static str>,
    /// Whether the linter reported anything on the dialog. Only asked where
    /// the model says `Violation`, and at the end of a legal trace.
    flagged: Option<bool>,
}

/// Replay `trace` through a fresh store.
fn replay(
    trace: &Trace,
    msgs: &BTreeMap<String, SipMessage>,
    linter: &Linter,
) -> Result<Vec<Step>, TestError> {
    let base = base_time()?;
    let mut store = DialogStore::new(16, false);
    let mut steps = Vec::with_capacity(trace.tokens.len());
    for (i, (token, label)) in trace.tokens.iter().zip(&trace.labels).enumerate() {
        let mut msg = msgs
            .get(token)
            .ok_or_else(|| format!("no message for token {token}"))?
            .clone();
        let offset = i64::try_from(i)?;
        let at = base + chrono::Duration::milliseconds(10 * offset);
        msg.timestamp = at;
        store.process_message(msg);
        let dialog = store
            .get(CALL_ID)
            .ok_or("every token carries the Call-ID, so the store holds the dialog")?;
        let last = i + 1 == trace.tokens.len();
        let ask_linter = label == "Violation" || (last && trace.end != "Violation");
        steps.push(Step {
            tracker: dialog.state().as_str(),
            is_final: dialog.state().is_final(),
            ended: last.then(|| dialog.state_at(at + SIXTY_FOUR_T1).as_str()),
            flagged: ask_linter.then(|| !linter.lint_dialog(dialog).is_empty()),
        });
    }
    Ok(steps)
}

/// One kind of disagreement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    /// `prefix` (after a message), `end` (once nothing more is sent),
    /// `unflagged` (a forbidden trace the linter passed), `noisy` (a legal
    /// trace the linter flagged), `retransmission` (a repeated message
    /// changed sipnab's state) or `p1` (a final state sipnab reported was
    /// replaced, which property P1 of the model forbids).
    kind: &'static str,
    /// The model's label.
    model: String,
    /// sipnab's state.
    tracker: String,
    /// The message at which it was seen.
    token: String,
}

/// How often a kind occurred, and its shortest example.
struct Group {
    count: usize,
    example: Vec<String>,
    at: usize,
}

/// What one run replayed.
#[derive(Debug, Default)]
struct Totals {
    /// Traces replayed.
    traces: usize,
    /// Messages fed to the store, over all traces.
    messages: usize,
    /// Traces the RFC forbids.
    forbidden: usize,
    /// Forbidden traces the linter reported a finding on.
    flagged: usize,
}

/// Every disagreement in every trace of at most `max_len` messages, grouped.
fn disagreements(
    fixture: &Fixture,
    max_len: usize,
) -> Result<(BTreeMap<Key, Group>, Totals), TestError> {
    let msgs = messages(fixture)?;
    let linter = Linter::new(LintConfig::new());
    let mut totals = Totals::default();
    let mut groups: BTreeMap<Key, Group> = BTreeMap::new();
    let mut note = |key: Key, trace: &Trace, at: usize| {
        let group = groups.entry(key).or_insert_with(|| Group {
            count: 0,
            example: trace.tokens.clone(),
            at,
        });
        group.count += 1;
        if trace.tokens.len() < group.example.len() {
            group.example = trace.tokens.clone();
            group.at = at;
        }
    };
    for trace in fixture.traces.iter().filter(|t| t.tokens.len() <= max_len) {
        let steps = replay(trace, &msgs, &linter)?;
        totals.traces += 1;
        totals.messages += steps.len();
        let mut flag_checked = false;
        // A disagreement is recorded where it starts: at the message after
        // which the labels first differ. The messages after it only carry it.
        let mut agreed_before = true;
        for (i, step) in steps.iter().enumerate() {
            let model = &trace.labels[i];
            let token = &trace.tokens[i];
            let differs = model != "Violation" && step.tracker != model;
            let starts = differs && agreed_before;
            agreed_before = !differs;
            if model == "Violation" {
                if !flag_checked {
                    flag_checked = true;
                    totals.forbidden += 1;
                    if step.flagged == Some(true) {
                        totals.flagged += 1;
                    }
                    if step.flagged == Some(false) {
                        note(
                            Key {
                                kind: "unflagged",
                                model: model.clone(),
                                // Keyed by the forbidden message alone: the
                                // label sipnab shows on a forbidden trace is
                                // not what the finding is about.
                                tracker: "-".to_string(),
                                token: token.clone(),
                            },
                            trace,
                            i,
                        );
                    }
                }
            } else if starts {
                note(
                    Key {
                        kind: "prefix",
                        model: model.clone(),
                        tracker: step.tracker.to_string(),
                        token: token.clone(),
                    },
                    trace,
                    i,
                );
            }
            if i > 0 && trace.tokens[..i].contains(token) && steps[i - 1].tracker != step.tracker {
                note(
                    Key {
                        kind: "retransmission",
                        model: model.clone(),
                        tracker: format!("{}->{}", steps[i - 1].tracker, step.tracker),
                        token: token.clone(),
                    },
                    trace,
                    i,
                );
            }
            // P1 of the model: a final label, once reported, is never
            // replaced. Checked on sipnab's own labels over the legal part of
            // every trace.
            if i > 0
                && model != "Violation"
                && steps[i - 1].is_final
                && steps[i - 1].tracker != step.tracker
            {
                note(
                    Key {
                        kind: "p1",
                        model: model.clone(),
                        tracker: format!("{}->{}", steps[i - 1].tracker, step.tracker),
                        token: token.clone(),
                    },
                    trace,
                    i,
                );
            }
        }
        let last = steps.len() - 1;
        let final_step = &steps[last];
        let ended = final_step
            .ended
            .ok_or("the last step reads the state after 64*T1")?;
        if trace.end != "Violation" {
            if ended != trace.end {
                note(
                    Key {
                        kind: "end",
                        model: trace.end.clone(),
                        tracker: ended.to_string(),
                        token: "-".to_string(),
                    },
                    trace,
                    last,
                );
            }
            if final_step.flagged == Some(true) {
                note(
                    Key {
                        kind: "noisy",
                        model: trace.end.clone(),
                        tracker: final_step.tracker.to_string(),
                        token: trace.tokens[last].clone(),
                    },
                    trace,
                    last,
                );
            }
        }
    }
    Ok((groups, totals))
}

/// The disagreements sipnab still has, each as `(kind, model, tracker,
/// token, finding)`, and why each remains. The finding names the entry in
/// section 4 of `docs/design/formal-sip-dialog.md`. Fixed findings leave
/// this list; the `fs*` tests below hold them.
const KNOWN: &[(&str, &str, &str, &str, &str)] = &[
    // FS-5: no label for an INVITE that never drew a response (timer B,
    // 17.1.1.2, 8.1.3.1). Remains: a new label is a feature, filed in the
    // backlog as FS-5-INVITE-TIMER-B-LABEL.
    ("end", "TimedOut", "Trying", "-", "FS-5"),
    // FS-6: no lint finding for a message order the RFC forbids, keyed by
    // the forbidden message. Remains: new lint rules are a feature, filed
    // in the backlog as FS-6-LINT-ORDER-RULES.
    ("unflagged", "Violation", "-", "200I", "FS-6"),
    ("unflagged", "Violation", "-", "486I", "FS-6"),
    ("unflagged", "Violation", "-", "487I", "FS-6"),
    ("unflagged", "Violation", "-", "ACK2", "FS-6"),
    ("unflagged", "Violation", "-", "BYE", "FS-6"),
    ("unflagged", "Violation", "-", "BYEc", "FS-6"),
    ("unflagged", "Violation", "-", "CAN", "FS-6"),
    ("unflagged", "Violation", "-", "RINV", "FS-6"),
];

/// Print the groups, the shortest example of each with the message marked.
fn report(groups: &BTreeMap<Key, Group>) -> String {
    let mut out = String::new();
    for (key, group) in groups {
        let example: Vec<String> = group
            .example
            .iter()
            .enumerate()
            .map(|(i, t)| {
                if i == group.at {
                    format!("[{t}]")
                } else {
                    t.clone()
                }
            })
            .collect();
        out.push_str(&format!(
            "  ({:?}, {:?}, {:?}, {:?}) x{}: {}\n",
            key.kind,
            key.model,
            key.tracker,
            key.token,
            group.count,
            example.join(" ")
        ));
    }
    out
}

#[test]
fn the_fixture_is_well_formed() -> Result<(), TestError> {
    let fixture = fixture()?;
    assert!(
        fixture.traces.len() > 100,
        "TLC exports far more than 100 behaviors at the model's bounds; got {}",
        fixture.traces.len()
    );
    // Only the behavior "callee down, the one INVITE lost before the tap"
    // leaves the tap with nothing.
    assert!(
        fixture.empty <= 1,
        "{} behaviors left the tap empty",
        fixture.empty
    );
    let used: BTreeSet<&String> = fixture.traces.iter().flat_map(|t| &t.tokens).collect();
    for token in &used {
        assert!(
            fixture.branches.contains_key(*token),
            "token {token} is used by a trace but has no branch line"
        );
    }
    let ends: BTreeSet<&str> = fixture.traces.iter().map(|t| t.end.as_str()).collect();
    for label in [
        "Completed",
        "Canceled",
        "Failed",
        "Redirected",
        "TimedOut",
        "Violation",
    ] {
        assert!(ends.contains(label), "no trace ends in {label}: {ends:?}");
    }
    // RFC 3261 13.2.2.4 and 17.1.1.3: the ACK for a 2xx has a branch of its
    // own, the ACK for a non-2xx and the CANCEL share the INVITE's.
    let branch = |t: &str| fixture.branches.get(t).map(String::as_str);
    assert_ne!(
        branch("ACK2"),
        branch("INV"),
        "the ACK for a 2xx is its own transaction"
    );
    assert_eq!(
        branch("ACKF"),
        branch("INV"),
        "the ACK for a non-2xx shares the INVITE's branch"
    );
    assert_eq!(
        branch("CAN"),
        branch("INV"),
        "the CANCEL shares the INVITE's branch"
    );
    Ok(())
}

#[test]
fn every_token_parses_to_the_message_it_names() -> Result<(), TestError> {
    let fixture = fixture()?;
    let msgs = messages(&fixture)?;
    for (token, msg) in &msgs {
        assert_eq!(
            msg.call_id(),
            Some(CALL_ID),
            "{token} carries the shared Call-ID"
        );
        let branch = fixture.branches.get(token).ok_or("branch")?;
        assert_eq!(
            msg.top_via_branch(),
            Some(format!("z9hG4bK-{branch}").as_str()),
            "{token} carries the model's branch"
        );
        let request = matches!(
            token.as_str(),
            "INV" | "ACKF" | "CAN" | "ACK2" | "BYE" | "RINV" | "RACK2" | "RACKF" | "BYEc"
        );
        assert_eq!(
            msg.is_request, request,
            "{token} is a request exactly when the model sends one"
        );
    }
    Ok(())
}

/// The groups found, and the groups [`KNOWN`] lists, as comparable tuples.
type GroupSet = BTreeSet<(String, String, String, String)>;

/// `(found, known)` for a run's groups.
fn found_and_known(groups: &BTreeMap<Key, Group>) -> (GroupSet, GroupSet) {
    let found = groups
        .keys()
        .map(|k| {
            (
                k.kind.to_string(),
                k.model.clone(),
                k.tracker.clone(),
                k.token.clone(),
            )
        })
        .collect();
    let known = KNOWN
        .iter()
        .map(|(a, b, c, d, _)| (a.to_string(), b.to_string(), c.to_string(), d.to_string()))
        .collect();
    (found, known)
}

/// Traces this long or shorter are replayed in every suite run: 6,760 of the
/// 342,354.
const SAMPLE_MAX_LEN: usize = 7;

/// The suite's check: every disagreement on the short traces is one
/// [`KNOWN`] lists. It cannot say a listed group is gone, because a group may
/// occur only on longer traces; the full replay below says that.
#[test]
fn the_short_traces_disagree_only_in_known_ways() -> Result<(), TestError> {
    let fixture = fixture()?;
    let (groups, totals) = disagreements(&fixture, SAMPLE_MAX_LEN)?;
    assert!(
        totals.traces > 6_000,
        "the sample replayed only {} traces",
        totals.traces
    );
    let (found, known) = found_and_known(&groups);
    let new: Vec<_> = found.difference(&known).collect();
    assert!(
        new.is_empty(),
        "the tracker disagrees with the model in a way KNOWN does not list.\nnew: {new:?}\n\
         all groups (kind, model, tracker, token) xcount: shortest example, the message \
         marked:\n{}",
        report(&groups)
    );
    Ok(())
}

/// The full replay. CI's `check` job runs it with `--ignored`.
#[test]
#[ignore = "about four minutes in a debug build; the check job in ci.yml runs it"]
fn the_tracker_agrees_with_the_model_except_the_known_findings() -> Result<(), TestError> {
    let fixture = fixture()?;
    let (groups, totals) = disagreements(&fixture, usize::MAX)?;
    // Printed with --nocapture: the numbers docs/design/formal-sip-dialog.md
    // reports.
    eprintln!("{totals:?}\n{}", report(&groups));
    assert_eq!(
        totals.traces,
        fixture.traces.len(),
        "every trace was replayed"
    );
    let (found, known) = found_and_known(&groups);
    let new: Vec<_> = found.difference(&known).collect();
    let gone: Vec<_> = known.difference(&found).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "the tracker's disagreements with the model changed.\nnew: {new:?}\nno longer seen: \
         {gone:?}\nall groups (kind, model, tracker, token) xcount: shortest example, the \
         message marked:\n{}",
        report(&groups)
    );
    Ok(())
}

// ── One test per finding ─────────────────────────────────────────────
//
// Each case is a sequence the model produces (or, where it says so, one it
// forbids), with sipnab's state expected after every message. A failure
// names the finding and the RFC rule; the sequences are the shortest
// examples the conformance run reported, and the cases marked "kept" are
// behaviors the fixes must not change.

/// sipnab's state name after each message of `tokens`, replayed through a
/// fresh store exactly as the conformance run replays a trace.
fn states_after(tokens: &[&str]) -> Result<Vec<&'static str>, TestError> {
    // Read and parsed once per test binary, not once per case.
    static MSGS: std::sync::OnceLock<Result<BTreeMap<String, SipMessage>, String>> =
        std::sync::OnceLock::new();
    let msgs = MSGS
        .get_or_init(|| {
            fixture()
                .and_then(|f| messages(&f))
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| format!("the fixture must load: {e}"))?;
    let base = base_time()?;
    let mut store = DialogStore::new(16, false);
    let mut states = Vec::with_capacity(tokens.len());
    for (i, token) in tokens.iter().enumerate() {
        let mut msg = msgs
            .get(*token)
            .ok_or_else(|| format!("no message for token {token}"))?
            .clone();
        msg.timestamp = base + chrono::Duration::milliseconds(10 * i64::try_from(i)?);
        store.process_message(msg);
        let dialog = store
            .get(CALL_ID)
            .ok_or("every token carries the Call-ID, so the store holds the dialog")?;
        states.push(dialog.state().as_str());
    }
    Ok(states)
}

/// Replay each `(sequence, expected states)` case and report every one
/// that differs, under `rule`.
fn check_cases(rule: &str, cases: &[(&str, &str)]) -> Result<(), TestError> {
    let mut wrong = Vec::new();
    for (sequence, expected) in cases {
        let tokens: Vec<&str> = sequence.split_whitespace().collect();
        let want: Vec<&str> = expected.split_whitespace().collect();
        assert_eq!(
            tokens.len(),
            want.len(),
            "case {sequence:?} lists {} states for {} messages",
            want.len(),
            tokens.len()
        );
        let got = states_after(&tokens)?;
        if got != want {
            wrong.push(format!("  {sequence}\n    want {want:?}\n    got  {got:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{rule}\n{} of {} cases differ:\n{}",
        wrong.len(),
        cases.len(),
        wrong.join("\n")
    );
    Ok(())
}

#[test]
fn fs1_a_cancel_after_the_final_response_changes_nothing() -> Result<(), TestError> {
    check_cases(
        "FS-1: RFC 3261 9.2, a CANCEL that reaches the capture after the INVITE's final \
         response has no effect on the call",
        &[
            // The CANCEL crossed the 2xx: the call is answered.
            (
                "INV 100 200I ACK2 CAN 481C",
                "Trying Trying InCall InCall InCall InCall",
            ),
            (
                "INV 180 200I CAN ACK2 481C BYE 200B",
                "Trying Ringing InCall InCall InCall InCall Completed Completed",
            ),
            // Reordered behind the BYE: the call stays completed.
            (
                "INV 100 200I ACK2 BYE 200B CAN 481C",
                "Trying Trying InCall InCall Completed Completed Completed Completed",
            ),
            (
                "INV 100 200I ACK2 BYEc 200Bc CAN 481C",
                "Trying Trying InCall InCall Completed Completed Completed Completed",
            ),
            // After a failure or a redirect.
            (
                "INV 100 486I ACKF CAN 200C",
                "Trying Trying Failed Failed Failed Failed",
            ),
            (
                "INV 100 302I ACKF CAN 200C",
                "Trying Trying Redirected Redirected Redirected Redirected",
            ),
            // A CANCEL before the final only asks (9.1): the call keeps its
            // label until the 487 decides it (FS-4, option B).
            (
                "INV 180 CAN 200C 487I ACKF",
                "Trying Ringing Ringing Ringing Canceled Canceled",
            ),
            // A capture that opens on a CANCEL has seen no outcome yet; the
            // 64*T1 timeout is held by fs4_a_cancel_with_no_final_times_out.
            ("CAN 200C", "Trying Trying"),
        ],
    )
}

#[test]
fn fs2_a_bye_that_ends_no_session_does_not_complete_the_call() -> Result<(), TestError> {
    check_cases(
        "FS-2: RFC 3261 15 and 15.1.2, a BYE in an early dialog or after a non-2xx final \
         ends no session; only a BYE in an established call completes it",
        &[
            // The caller's BYE in the early dialog: the callee answers 487.
            (
                "INV 180 BYE 200B 487I ACKF",
                "Trying Ringing Ringing Ringing Canceled Canceled",
            ),
            // ... and when the callee's 2xx crossed it, the BYE ended the call.
            (
                "INV 180 BYE 200B 200I ACK2",
                "Trying Ringing Ringing Ringing Completed Completed",
            ),
            // A BYE that crossed a 486 or a 302 draws a 481.
            (
                "INV 180 486I ACKF BYE 481B",
                "Trying Ringing Failed Failed Failed Failed",
            ),
            (
                "INV 180 302I ACKF BYE 481B",
                "Trying Ringing Redirected Redirected Redirected Redirected",
            ),
            (
                "INV 180 BYE 481B 486I ACKF",
                "Trying Ringing Ringing Ringing Failed Failed",
            ),
            // Kept: a BYE in an established call, from either side.
            (
                "INV 180 200I ACK2 BYE 200B",
                "Trying Ringing InCall InCall Completed Completed",
            ),
            (
                "INV 100 200I ACK2 BYEc 200Bc",
                "Trying Trying InCall InCall Completed Completed",
            ),
            // Kept: a capture that opens on the BYE, or on its 2xx.
            ("BYE 200B", "Completed Completed"),
            ("200B", "Completed"),
        ],
    )
}

#[test]
fn fs3_a_reinvite_response_does_not_answer_the_call() -> Result<(), TestError> {
    check_cases(
        "FS-3: RFC 3261 14 and 17.1.3, a response answers its own transaction; the 2xx to a \
         re-INVITE renegotiates an established call and does not answer an ended one",
        &[
            // The conformance run's example: once FS-1 is fixed the CANCEL no
            // longer moves the call, and the re-INVITE's 2xx must not either.
            (
                "INV 100 200I ACK2 RINV BYEc 200Bc CAN 200R 481C RACK2",
                "Trying Trying InCall InCall InCall Completed Completed Completed Completed \
                 Completed Completed",
            ),
            // Forbidden by the RFC (F6), and still no answer: a canceled
            // call is not answered by a re-INVITE's 2xx.
            (
                "INV 180 CAN 200C 487I ACKF RINV 200R",
                "Trying Ringing Ringing Ringing Canceled Canceled Canceled Canceled",
            ),
            // Kept: a re-INVITE's answer in an established call changes
            // nothing, accepted or rejected.
            (
                "INV 100 200I ACK2 RINV 200R RACK2",
                "Trying Trying InCall InCall InCall InCall InCall",
            ),
            (
                "INV 100 200I ACK2 RINV 488R RACKF",
                "Trying Trying InCall InCall InCall InCall InCall",
            ),
            // Kept: a capture that opens on a re-INVITE has seen an
            // established call.
            ("RINV 200R RACK2", "Trying InCall InCall"),
        ],
    )
}

#[test]
fn fs4_a_final_that_crossed_the_cancel_decides_the_call() -> Result<(), TestError> {
    check_cases(
        "FS-4: RFC 3261 9.1 and 9.2, a CANCEL only asks; the call keeps its label until the \
         INVITE's final response decides it, and a final that crossed the CANCEL is the outcome",
        &[
            (
                "INV 180 CAN 486I ACKF 200C",
                "Trying Ringing Ringing Failed Failed Failed",
            ),
            (
                "INV 180 CAN 200C 486I ACKF",
                "Trying Ringing Ringing Ringing Failed Failed",
            ),
            (
                "INV 100 CAN 302I ACKF 200C",
                "Trying Trying Trying Redirected Redirected Redirected",
            ),
            // The 487 is what makes the call Canceled.
            (
                "INV 180 CAN 487I 200C ACKF",
                "Trying Ringing Ringing Canceled Canceled Canceled",
            ),
            // A 2xx that crossed the CANCEL answers the call (9.2, 15).
            (
                "INV 180 CAN 200I ACK2 481C BYE 200B",
                "Trying Ringing Ringing InCall InCall InCall Completed Completed",
            ),
            (
                "INV 100 CAN 200C 200I ACK2 BYE 200B",
                "Trying Trying Trying Trying InCall InCall Completed Completed",
            ),
        ],
    )
}

/// sipnab's state after each `(token, milliseconds after the first)` and
/// `state_at` the given later instants, all on the capture clock: the
/// 64*T1 timeout is driven by message times and the instant asked for, never
/// by wall time.
fn states_timed(
    sequence: &[(&str, i64)],
    asked_at: &[i64],
) -> Result<(Vec<&'static str>, Vec<&'static str>), TestError> {
    let fixture = fixture()?;
    let msgs = messages(&fixture)?;
    let base = base_time()?;
    let mut store = DialogStore::new(16, false);
    let mut states = Vec::new();
    for (token, ms) in sequence {
        let mut msg = msgs
            .get(*token)
            .ok_or_else(|| format!("no message for token {token}"))?
            .clone();
        msg.timestamp = base + chrono::Duration::milliseconds(*ms);
        store.process_message(msg);
        let dialog = store.get(CALL_ID).ok_or("the store holds the call")?;
        states.push(dialog.state().as_str());
    }
    let dialog = store.get(CALL_ID).ok_or("the store holds the call")?;
    let at = asked_at
        .iter()
        .map(|ms| {
            dialog
                .state_at(base + chrono::Duration::milliseconds(*ms))
                .as_str()
        })
        .collect();
    Ok((states, at))
}

/// 64*T1 in milliseconds.
const T64: i64 = 32_000;

#[test]
fn fs4_a_cancel_with_no_final_times_out() -> Result<(), TestError> {
    // RFC 3261 9.1: with no final response for the original request in
    // 64*T1 seconds, the client SHOULD consider the original transaction
    // canceled. The clock runs from the first CANCEL seen.
    let (states, at) = states_timed(
        &[("INV", 0), ("180", 10), ("CAN", 20), ("200C", 30)],
        &[30, 20 + T64 - 1, 20 + T64, 20 + 10 * T64],
    )?;
    assert_eq!(
        states,
        ["Trying", "Ringing", "Ringing", "Ringing"],
        "a CANCEL and its 200 decide nothing"
    );
    assert_eq!(
        at,
        ["Ringing", "Ringing", "Canceled", "Canceled"],
        "the call is canceled exactly 64*T1 after the CANCEL, not a millisecond before"
    );

    // A retransmitted CANCEL does not restart the clock.
    let (_, at) = states_timed(
        &[("INV", 0), ("180", 10), ("CAN", 20), ("CAN", 1_000)],
        &[20 + T64],
    )?;
    assert_eq!(at, ["Canceled"], "64*T1 runs from the first CANCEL");

    // A later message of the call, past 64*T1, carries the timeout into the
    // state every surface reads.
    let (states, _) = states_timed(
        &[("INV", 0), ("180", 10), ("CAN", 20), ("200C", 20 + T64 + 5)],
        &[],
    )?;
    assert_eq!(
        states.last().copied(),
        Some("Canceled"),
        "a message after 64*T1 makes the timeout the call's state"
    );

    // A final response inside 64*T1 decides the call, and the timeout then
    // changes nothing.
    for (final_token, outcome) in [
        ("487I", "Canceled"),
        ("200I", "InCall"),
        ("486I", "Failed"),
        ("302I", "Redirected"),
    ] {
        let (states, at) = states_timed(
            &[("INV", 0), ("180", 10), ("CAN", 20), (final_token, 500)],
            &[20 + 2 * T64],
        )?;
        assert_eq!(
            (states.last().copied(), at.first().copied()),
            (Some(outcome), Some(outcome)),
            "a {final_token} inside 64*T1 decides the call, before and after the timeout"
        );
    }

    // A capture that opens on the CANCEL times out the same way.
    let (states, at) = states_timed(&[("CAN", 0)], &[T64 - 1, T64])?;
    assert_eq!(
        (states, at),
        (vec!["Trying"], vec!["Trying", "Canceled"]),
        "a capture that opens on a CANCEL is canceled 64*T1 later"
    );

    // No CANCEL, no timeout: a ringing call keeps ringing.
    let (_, at) = states_timed(&[("INV", 0), ("180", 10)], &[10 * T64])?;
    assert_eq!(
        at,
        ["Ringing"],
        "without a CANCEL nothing times out to Canceled"
    );
    Ok(())
}

#[test]
fn fs4_a_final_state_is_never_replaced() -> Result<(), TestError> {
    // P1 of the model, on sipnab: once the call reports a final state, a
    // late final response or a timeout leaves it.
    let (states, at) = states_timed(
        &[
            ("INV", 0),
            ("180", 10),
            ("CAN", 20),
            ("487I", 30),
            ("200I", 40),
        ],
        &[20 + T64],
    )?;
    assert_eq!(
        (states.last().copied(), at.first().copied()),
        (Some("Canceled"), Some("Canceled")),
        "a 2xx after the 487 (forbidden, F1) does not replace Canceled"
    );
    let (states, _) = states_timed(
        &[("INV", 0), ("180", 10), ("CAN", 20), ("200I", 20 + T64 + 5)],
        &[],
    )?;
    assert_eq!(
        states.last().copied(),
        Some("Canceled"),
        "a 2xx after the 64*T1 timeout does not replace Canceled"
    );
    Ok(())
}
