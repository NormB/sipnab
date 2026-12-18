// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What changed between two sessions answers: the rule behind
//! `changed_since`.
//!
//! Every answered snapshot a surface takes is kept in a bounded
//! [`SnapshotHistory`] under an opaque id, written into the answer as
//! `snapshot_id`. An ask that names an earlier id as `changed_since` gets,
//! beside its snapshot, what changed since that one ([`SessionChanges`]):
//!
//! - `added`: calls the relay holds now and did not hold then;
//! - `gone`: calls it held then and does not hold now;
//! - `verdicts`: directions of a call answered in both whose verdict
//!   changed, or that appeared or went;
//! - `moved`: calls answered in both by different engines;
//! - `not_compared`: engines that answered `list` in only one of the two,
//!   whose calls are left out of `added` and `gone`, because an engine that
//!   did not answer says nothing about what it holds.
//!
//! An id the history no longer holds answers `cursor_expired`, never a diff
//! against nothing presented as changes. The ids are a keyed hash of a
//! counter, so they do not tell a caller how many asks other callers made,
//! and they expire with the history.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::BuildHasher as _;

use serde::Serialize;

use super::relay_sessions::{MediaVerdict, RelaySessions};

/// How many answered snapshots a history keeps. A cursor older than this
/// many answers has expired.
pub const KEPT_SNAPSHOTS: usize = 16;

/// The outcome of a `changed_since` whose snapshot is kept.
pub const COMPARED: &str = "ok";

/// The outcome of a `changed_since` the history no longer holds, or never
/// held.
pub const CURSOR_EXPIRED: &str = "cursor_expired";

/// One direction's verdict that changed between two answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct VerdictChange {
    /// The call.
    pub call_id: String,
    /// The tag of the party that sends this media.
    pub from_tag: String,
    /// The relay socket it arrives at.
    pub local_address: String,
    /// The relay port it arrives at.
    pub local_port: u16,
    /// The verdict then; absent when the direction was not judged then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub was: Option<MediaVerdict>,
    /// The verdict now; absent when it is not judged now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub now: Option<MediaVerdict>,
}

/// A call answered in both asks by different engines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct EngineMove {
    /// The call.
    pub call_id: String,
    /// The engine that answered then.
    pub from: String,
    /// The engine that answers now.
    pub to: String,
}

/// What changed since the answer `since` names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct SessionChanges {
    /// The `changed_since` asked with.
    pub since: String,
    /// `ok`, or `cursor_expired` when sipnab no longer keeps that answer:
    /// nothing below is then a change.
    pub outcome: String,
    /// When the answer `since` names was taken, RFC 3339.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_obtained_at: Option<String>,
    /// Calls held now and not then.
    pub added: Vec<String>,
    /// Calls held then and not now.
    pub gone: Vec<String>,
    /// Directions whose verdict changed, appeared or went.
    pub verdicts: Vec<VerdictChange>,
    /// Calls answered by another engine than then.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub moved: Vec<EngineMove>,
    /// Engines that answered `list` in only one of the two asks; their
    /// calls are not in `added` or `gone`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_compared: Vec<String>,
}

/// One direction: the sending tag and the relay socket.
type DirectionKey = (String, String, u16);

/// What a kept answer says about one call.
#[derive(Debug, Clone, Default)]
struct KeptCall {
    /// The relay answered a query about it.
    answered: bool,
    /// The engine asked, when engine selection named one.
    asked: Option<String>,
    /// Each judged direction's verdict.
    verdicts: BTreeMap<DirectionKey, MediaVerdict>,
    /// The engines whose `list` named it; empty when none did (a selected
    /// call the relay did not list).
    listed_by: Vec<String>,
}

/// What a kept answer says, as much as a later comparison needs.
#[derive(Debug, Clone)]
struct Kept {
    /// Its id.
    id: String,
    /// When it was taken.
    obtained_at: String,
    /// The engines that answered `list`.
    engines: BTreeSet<String>,
    /// The calls it held: listed, or answered about.
    calls: BTreeMap<String, KeptCall>,
}

impl Kept {
    /// What `s` says, under `id`. `s` must be answered.
    fn of(id: String, s: &RelaySessions) -> Self {
        let engines: BTreeSet<String> = match &s.engines {
            Some(listings) => listings
                .iter()
                .filter(|l| l.reach == "ok")
                .map(|l| l.relay.clone())
                .collect(),
            None => std::iter::once(s.relay.clone()).collect(),
        };
        let lone = s.engines.is_none().then(|| vec![s.relay.clone()]);
        let mut calls = BTreeMap::new();
        for c in &s.calls {
            let answered = c.outcome == "ok";
            let listed_by = match (&c.engine, &lone) {
                (Some(e), _) => e.listed_by.clone(),
                (None, Some(lone)) if c.listed => lone.clone(),
                (None, _) => Vec::new(),
            };
            if !answered && listed_by.is_empty() {
                continue;
            }
            calls.insert(
                c.call_id.clone(),
                KeptCall {
                    answered,
                    asked: c.engine.as_ref().and_then(|e| e.asked.clone()),
                    verdicts: c
                        .directions
                        .iter()
                        .map(|d| {
                            (
                                (d.from_tag.clone(), d.local_address.clone(), d.local_port),
                                d.verdict,
                            )
                        })
                        .collect(),
                    listed_by,
                },
            );
        }
        // A selected call the ask budget left unasked, which no `list` named,
        // says nothing about whether the relay holds it.
        for n in s.not_queried.iter().filter(|n| n.listed) {
            let listed_by = match (&n.engine, &lone) {
                (Some(e), _) => e.listed_by.clone(),
                (None, Some(lone)) => lone.clone(),
                (None, None) => Vec::new(),
            };
            calls.insert(
                n.call_id.clone(),
                KeptCall {
                    listed_by,
                    ..KeptCall::default()
                },
            );
        }
        Self {
            id,
            obtained_at: s.obtained_at.clone(),
            engines,
            calls,
        }
    }
}

/// Whether a call's presence can be compared: some engine that listed it
/// answered in both asks, or no engine listed it (it is kept only when the
/// relay answered about it, [`Kept::of`]).
fn comparable(call: &KeptCall, both: &BTreeSet<String>) -> bool {
    call.listed_by.is_empty() || call.listed_by.iter().any(|e| both.contains(e))
}

/// What changed from `then` to `now`.
fn compare(then: &Kept, now: &Kept) -> SessionChanges {
    let both: BTreeSet<String> = then.engines.intersection(&now.engines).cloned().collect();
    let not_compared = then
        .engines
        .symmetric_difference(&now.engines)
        .cloned()
        .collect();
    let added = now
        .calls
        .iter()
        .filter(|(id, c)| !then.calls.contains_key(*id) && comparable(c, &both))
        .map(|(id, _)| id.clone())
        .collect();
    let gone = then
        .calls
        .iter()
        .filter(|(id, c)| !now.calls.contains_key(*id) && comparable(c, &both))
        .map(|(id, _)| id.clone())
        .collect();
    let mut verdicts = Vec::new();
    let mut moved = Vec::new();
    for (id, was) in &then.calls {
        let Some(is) = now.calls.get(id).filter(|c| c.answered && was.answered) else {
            continue;
        };
        let keys: BTreeSet<&DirectionKey> = was.verdicts.keys().chain(is.verdicts.keys()).collect();
        for key in keys {
            let (before, after) = (was.verdicts.get(key), is.verdicts.get(key));
            if before != after {
                verdicts.push(VerdictChange {
                    call_id: id.clone(),
                    from_tag: key.0.clone(),
                    local_address: key.1.clone(),
                    local_port: key.2,
                    was: before.copied(),
                    now: after.copied(),
                });
            }
        }
        if let (Some(from), Some(to)) = (&was.asked, &is.asked)
            && from != to
        {
            moved.push(EngineMove {
                call_id: id.clone(),
                from: from.clone(),
                to: to.clone(),
            });
        }
    }
    SessionChanges {
        since: then.id.clone(),
        outcome: COMPARED.to_string(),
        since_obtained_at: Some(then.obtained_at.clone()),
        added,
        gone,
        verdicts,
        moved,
        not_compared,
    }
}

/// The answered snapshots a surface took, newest last, at most
/// [`KEPT_SNAPSHOTS`].
#[derive(Debug, Default)]
pub struct SnapshotHistory {
    /// The kept answers, oldest first.
    kept: VecDeque<Kept>,
    /// How many snapshots it has kept, for the next id.
    counter: u64,
    /// The key that makes ids opaque.
    key: std::hash::RandomState,
}

impl SnapshotHistory {
    /// Give `s` what changed since the answer `changed_since` names, then
    /// keep `s` under a new id written into its `snapshot_id`.
    ///
    /// An answer whose `list` was not answered is neither compared nor
    /// kept, so a cursor survives a failed ask.
    pub fn observe(&mut self, s: &mut RelaySessions, changed_since: Option<&str>) {
        if !s.answered() {
            return;
        }
        self.counter += 1;
        let id = format!("{:016x}", self.key.hash_one(self.counter));
        let now = Kept::of(id.clone(), s);
        s.changes = changed_since.map(|since| {
            self.kept.iter().find(|k| k.id == since).map_or_else(
                || SessionChanges {
                    since: since.to_string(),
                    outcome: CURSOR_EXPIRED.to_string(),
                    since_obtained_at: None,
                    added: Vec::new(),
                    gone: Vec::new(),
                    verdicts: Vec::new(),
                    moved: Vec::new(),
                    not_compared: Vec::new(),
                },
                |then| compare(then, &now),
            )
        });
        s.snapshot_id = Some(id);
        if self.kept.len() == KEPT_SNAPSHOTS {
            self.kept.pop_front();
        }
        self.kept.push_back(now);
    }
}

impl SessionChanges {
    /// Whether the cursor named a kept answer.
    #[must_use]
    pub fn compared(&self) -> bool {
        self.outcome == COMPARED
    }

    /// The changes as text: one line each, or why there are none to show.
    #[must_use]
    pub fn render(&self) -> String {
        let clean = super::clean;
        if !self.compared() {
            return format!(
                "Changes: the answer {} is no longer kept (sipnab keeps the last \
                 {KEPT_SNAPSHOTS}), so nothing is compared.\n",
                clean(&self.since)
            );
        }
        let mut out = format!(
            "Changes since the answer of {}:",
            self.since_obtained_at.as_deref().unwrap_or("")
        );
        if self.added.is_empty()
            && self.gone.is_empty()
            && self.verdicts.is_empty()
            && self.moved.is_empty()
        {
            out.push_str(" none.\n");
        } else {
            out.push('\n');
        }
        for id in &self.added {
            out.push_str(&format!("  + {} (new)\n", clean(id)));
        }
        for id in &self.gone {
            out.push_str(&format!("  - {} (no longer held)\n", clean(id)));
        }
        let word = |v: Option<MediaVerdict>| v.map_or("not judged", MediaVerdict::as_wire_str);
        for v in &self.verdicts {
            out.push_str(&format!(
                "  ~ {} from {} at {}:{}: {} -> {}\n",
                clean(&v.call_id),
                clean(&v.from_tag),
                v.local_address,
                v.local_port,
                word(v.was),
                word(v.now)
            ));
        }
        for m in &self.moved {
            out.push_str(&format!(
                "  > {} moved from {} to {}\n",
                clean(&m.call_id),
                clean(&m.from),
                clean(&m.to)
            ));
        }
        for e in &self.not_compared {
            out.push_str(&format!(
                "  Engine {} answered only one of the two asks; its calls are not compared.\n",
                clean(e)
            ));
        }
        out
    }

    /// The mark a row of `call_id` carries: `new` or `changed`, else empty.
    #[must_use]
    pub fn row_mark(&self, call_id: &str) -> &'static str {
        if self.added.iter().any(|c| c == call_id) {
            "  new"
        } else if self.verdicts.iter().any(|v| v.call_id == call_id)
            || self.moved.iter().any(|m| m.call_id == call_id)
        {
            "  changed"
        } else {
            ""
        }
    }
}

/// The comparison, the history's bound and its ids, and the text, against
/// relays that answer in memory. Nothing here opens a socket.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::query::relay_join::fixtures::{
        CALLEE_TAG, CALLER_TAG, Holding, call, one_way, scan, stalled, two_way,
    };
    use crate::output::query::relay_sessions::{CallEngine, EngineListing, ListedBy};

    type TestError = Box<dyn std::error::Error>;

    /// One answered snapshot of `relay`, every held call queried.
    fn snap(relay: &Holding) -> Result<RelaySessions, TestError> {
        Ok(scan(relay, 32)?)
    }

    /// `s` as engine selection answers it: `engines` answered `list` (or
    /// not), each call answered by `asked` and listed by `listed`.
    fn routed(
        mut s: RelaySessions,
        engines: &[(&str, bool)],
        asked: &dyn Fn(&str) -> &'static str,
        listed: &dyn Fn(&str) -> Vec<String>,
    ) -> RelaySessions {
        s.engines = Some(
            engines
                .iter()
                .map(|(e, ok)| EngineListing {
                    relay: (*e).to_string(),
                    reach: if *ok { "ok" } else { "unreachable" }.to_string(),
                    detail: None,
                    held: None,
                    truncated: None,
                })
                .collect(),
        );
        for c in &mut s.calls {
            c.engine = Some(CallEngine {
                asked: Some(asked(&c.call_id).to_string()),
                chosen_by: "listed".to_string(),
                reason: String::new(),
                previous: None,
                listed_by: listed(&c.call_id),
                held_by_several_engines: false,
                leftovers: Vec::new(),
            });
        }
        for n in &mut s.not_queried {
            n.engine = Some(ListedBy {
                listed_by: listed(&n.call_id),
                held_by_several_engines: false,
            });
        }
        s
    }

    /// Keep `first`, then compare `second` with it.
    fn between(first: &mut RelaySessions, second: &mut RelaySessions) -> SessionChanges {
        let mut h = SnapshotHistory::default();
        h.observe(first, None);
        h.observe(second, first.snapshot_id.as_deref());
        second.changes.clone().unwrap_or_else(|| expired("none"))
    }

    fn expired(since: &str) -> SessionChanges {
        SessionChanges {
            since: since.to_string(),
            outcome: CURSOR_EXPIRED.to_string(),
            since_obtained_at: None,
            added: Vec::new(),
            gone: Vec::new(),
            verdicts: Vec::new(),
            moved: Vec::new(),
            not_compared: Vec::new(),
        }
    }

    fn change(
        call_id: &str,
        tag: &str,
        port: u16,
        was: Option<MediaVerdict>,
        now: Option<MediaVerdict>,
    ) -> VerdictChange {
        VerdictChange {
            call_id: call_id.to_string(),
            from_tag: tag.to_string(),
            local_address: "192.0.2.11".to_string(),
            local_port: port,
            was,
            now,
        }
    }

    // ── What changed ────────────────────────────────────────────────────

    #[test]
    fn success_a_first_answer_gets_an_id_and_no_changes() -> Result<(), TestError> {
        let mut s = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        SnapshotHistory::default().observe(&mut s, None);
        assert!(
            s.snapshot_id.is_some(),
            "an answered snapshot is kept under an id"
        );
        assert!(s.changes.is_none(), "no cursor, nothing compared");
        Ok(())
    }

    #[test]
    fn success_a_call_starting_and_a_call_going_silent_are_exactly_the_changes()
    -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let mut second = snap(&Holding::of(vec![
            stalled("a@example.invalid"),
            two_way("b@example.invalid"),
        ]))?;
        let c = between(&mut first, &mut second);
        assert_eq!(c.outcome, COMPARED, "the cursor is kept");
        assert_eq!(c.added, ["b@example.invalid"], "the call that started");
        assert!(c.gone.is_empty(), "no call ended: {c:?}");
        assert_eq!(
            c.verdicts,
            [change(
                "a@example.invalid",
                CALLEE_TAG,
                30002,
                Some(MediaVerdict::Flowing),
                Some(MediaVerdict::Stalled)
            )],
            "the callee of a went silent"
        );
        Ok(())
    }

    #[test]
    fn success_a_call_the_relay_no_longer_holds_is_gone() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![
            two_way("a@example.invalid"),
            two_way("b@example.invalid"),
        ]))?;
        let mut second = snap(&Holding::of(vec![two_way("b@example.invalid")]))?;
        let c = between(&mut first, &mut second);
        assert_eq!(c.gone, ["a@example.invalid"], "a ended");
        assert!(c.added.is_empty() && c.verdicts.is_empty(), "{c:?}");
        Ok(())
    }

    #[test]
    fn success_media_that_started_flowing_is_a_change() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![one_way("a@example.invalid")]))?;
        let mut second = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let c = between(&mut first, &mut second);
        assert_eq!(
            c.verdicts,
            [change(
                "a@example.invalid",
                CALLEE_TAG,
                30002,
                Some(MediaVerdict::NeverReceived),
                Some(MediaVerdict::Flowing)
            )],
            "the callee's media arrived"
        );
        Ok(())
    }

    #[test]
    fn success_nothing_changed_is_an_empty_comparison() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("a@example.invalid")]);
        let (mut first, mut second) = (snap(&relay)?, snap(&relay)?);
        let c = between(&mut first, &mut second);
        assert_eq!(c.outcome, COMPARED, "compared");
        assert!(
            c.added.is_empty() && c.gone.is_empty() && c.verdicts.is_empty(),
            "nothing changed: {c:?}"
        );
        assert!(c.render().ends_with(": none.\n"), "{}", c.render());
        Ok(())
    }

    #[test]
    fn success_a_cursor_older_than_the_last_answer_compares_with_its_own() -> Result<(), TestError>
    {
        let mut h = SnapshotHistory::default();
        let mut oldest = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        h.observe(&mut oldest, None);
        let mut middle = snap(&Holding::of(vec![
            two_way("a@example.invalid"),
            two_way("b@example.invalid"),
        ]))?;
        h.observe(&mut middle, None);
        let mut now = snap(&Holding::of(vec![
            two_way("a@example.invalid"),
            two_way("b@example.invalid"),
            two_way("c@example.invalid"),
        ]))?;
        h.observe(&mut now, oldest.snapshot_id.as_deref());
        let c = now.changes.ok_or("compared")?;
        assert_eq!(
            c.added,
            ["b@example.invalid", "c@example.invalid"],
            "both calls started since the oldest answer"
        );
        assert_eq!(
            c.since_obtained_at.as_deref(),
            Some(oldest.obtained_at.as_str()),
            "the time of the answer compared with"
        );
        Ok(())
    }

    #[test]
    fn success_added_calls_come_in_call_id_order() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(Vec::new()))?;
        let mut second = snap(&Holding::of(vec![
            two_way("z@example.invalid"),
            two_way("m@example.invalid"),
            two_way("a@example.invalid"),
        ]))?;
        let c = between(&mut first, &mut second);
        assert_eq!(
            c.added,
            [
                "a@example.invalid",
                "m@example.invalid",
                "z@example.invalid"
            ],
            "sorted"
        );
        Ok(())
    }

    #[test]
    fn success_each_direction_that_changed_is_named() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        // Both parties silent, the newest packet elsewhere: both stalled.
        let mut view = call("a@example.invalid", (1000, 90), (990, 90));
        view.tags[0].streams[0].local_port = 30000;
        let mut third = view.tags[1].clone();
        third.tag = "recorder".to_string();
        third.in_dialogue_with.clear();
        third.media_subscriptions = vec![CALLER_TAG.to_string()];
        third.streams[0].local_port = 30004;
        third.streams[0].facts.last_packet = Some(100);
        view.tags.push(third);
        let mut second = snap(&Holding::of(vec![view]))?;
        let c = between(&mut first, &mut second);
        let ports: Vec<u16> = c.verdicts.iter().map(|v| v.local_port).collect();
        assert_eq!(
            ports,
            [30002, 30000],
            "both parties' directions changed, in tag order (callee-tag-1 first)"
        );
        Ok(())
    }

    #[test]
    fn success_the_since_time_is_the_compared_answers_time() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("a@example.invalid")]);
        let (mut first, mut second) = (snap(&relay)?, snap(&relay)?);
        first.obtained_at = "2026-12-17T10:00:00+00:00".to_string();
        let c = between(&mut first, &mut second);
        assert_eq!(
            c.since_obtained_at.as_deref(),
            Some("2026-12-17T10:00:00+00:00"),
            "the compared answer's own time"
        );
        Ok(())
    }

    #[test]
    fn success_a_listed_call_not_queried_is_held_both_ways() -> Result<(), TestError> {
        let mut first = snap(&Holding {
            extra_listed: vec!["listed@example.invalid".to_string()],
            ..Holding::of(Vec::new())
        })?;
        let mut second = snap(&Holding::of(Vec::new()))?;
        let c = between(&mut first, &mut second);
        assert_eq!(c.gone, ["listed@example.invalid"], "listed then, not now");
        let mut third = snap(&Holding {
            extra_listed: vec!["listed@example.invalid".to_string()],
            ..Holding::of(Vec::new())
        })?;
        let c = between(&mut second, &mut third);
        assert_eq!(c.added, ["listed@example.invalid"], "listed now, not then");
        Ok(())
    }

    // ── The cursor ──────────────────────────────────────────────────────

    #[test]
    fn failure_an_unknown_cursor_is_expired_and_compares_nothing() -> Result<(), TestError> {
        let mut h = SnapshotHistory::default();
        let mut s = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        h.observe(&mut s, Some("0123456789abcdef"));
        assert_eq!(
            s.changes,
            Some(expired("0123456789abcdef")),
            "never a diff against nothing presented as changes"
        );
        assert!(s.snapshot_id.is_some(), "the answer is still kept");
        Ok(())
    }

    #[test]
    fn failure_a_cursor_older_than_the_kept_answers_has_expired() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("a@example.invalid")]);
        let mut h = SnapshotHistory::default();
        let mut first = snap(&relay)?;
        h.observe(&mut first, None);
        let mut second = snap(&relay)?;
        h.observe(&mut second, None);
        for _ in 1..KEPT_SNAPSHOTS {
            h.observe(&mut snap(&relay)?, None);
        }
        let mut now = snap(&relay)?;
        h.observe(&mut now, first.snapshot_id.as_deref());
        assert_eq!(
            now.changes.as_ref().map(|c| c.outcome.as_str()),
            Some(CURSOR_EXPIRED),
            "the first answer was the {}th back",
            KEPT_SNAPSHOTS + 1
        );
        let mut again = snap(&relay)?;
        h.observe(&mut again, second.snapshot_id.as_deref());
        assert_eq!(
            again.changes.as_ref().map(|c| c.outcome.as_str()),
            Some(CURSOR_EXPIRED),
            "keeping the last one pushed the second out too"
        );
        Ok(())
    }

    #[test]
    fn edge_the_oldest_kept_answer_is_still_compared() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("a@example.invalid")]);
        let mut h = SnapshotHistory::default();
        let mut first = snap(&relay)?;
        h.observe(&mut first, None);
        for _ in 1..KEPT_SNAPSHOTS {
            h.observe(&mut snap(&relay)?, None);
        }
        let mut now = snap(&relay)?;
        h.observe(&mut now, first.snapshot_id.as_deref());
        assert_eq!(
            now.changes.as_ref().map(|c| c.outcome.as_str()),
            Some(COMPARED),
            "{KEPT_SNAPSHOTS} answers are kept"
        );
        Ok(())
    }

    #[test]
    fn failure_an_unanswered_list_is_neither_compared_nor_kept() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("a@example.invalid")]);
        let mut h = SnapshotHistory::default();
        let mut first = snap(&relay)?;
        h.observe(&mut first, None);
        let mut failed = snap(&relay)?;
        failed.reach = "unreachable".to_string();
        h.observe(&mut failed, first.snapshot_id.as_deref());
        assert!(
            failed.snapshot_id.is_none() && failed.changes.is_none(),
            "nothing is said about an answer that is not one"
        );
        let mut later = snap(&relay)?;
        h.observe(&mut later, first.snapshot_id.as_deref());
        assert_eq!(
            later.changes.as_ref().map(|c| c.outcome.as_str()),
            Some(COMPARED),
            "the cursor survives the failed ask"
        );
        Ok(())
    }

    #[test]
    fn failure_a_cursor_from_another_history_has_expired() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("a@example.invalid")]);
        let mut other = SnapshotHistory::default();
        let mut theirs = snap(&relay)?;
        other.observe(&mut theirs, None);
        let mut ours = SnapshotHistory::default();
        let mut s = snap(&relay)?;
        ours.observe(&mut s, theirs.snapshot_id.as_deref());
        assert_eq!(
            s.changes.as_ref().map(|c| c.outcome.as_str()),
            Some(CURSOR_EXPIRED),
            "another server's id names nothing here"
        );
        Ok(())
    }

    #[test]
    fn edge_ids_are_opaque_unique_and_differ_between_histories() -> Result<(), TestError> {
        let relay = Holding::of(Vec::new());
        let mut h = SnapshotHistory::default();
        let mut ids = BTreeSet::new();
        for _ in 0..100 {
            let mut s = snap(&relay)?;
            h.observe(&mut s, None);
            let id = s.snapshot_id.ok_or("an id")?;
            assert!(
                id.len() == 16 && id.chars().all(|c| c.is_ascii_hexdigit()),
                "sixteen hex digits: {id}"
            );
            ids.insert(id);
        }
        assert_eq!(ids.len(), 100, "every answer has its own id");
        let mut a = snap(&relay)?;
        SnapshotHistory::default().observe(&mut a, None);
        let mut b = snap(&relay)?;
        SnapshotHistory::default().observe(&mut b, None);
        assert_ne!(
            a.snapshot_id, b.snapshot_id,
            "the first id of two histories differs: ids do not count asks"
        );
        Ok(())
    }

    #[test]
    fn edge_an_expired_cursor_is_echoed_and_cleaned_in_text() -> Result<(), TestError> {
        let mut s = snap(&Holding::of(Vec::new()))?;
        SnapshotHistory::default().observe(&mut s, Some("bad\u{1b}[31mid"));
        let c = s.changes.ok_or("an answer")?;
        assert_eq!(c.since, "bad\u{1b}[31mid", "the JSON echoes what was asked");
        assert!(!c.render().contains('\u{1b}'), "{:?}", c.render());
        Ok(())
    }

    // ── What is not a change ────────────────────────────────────────────

    #[test]
    fn edge_a_call_queried_once_and_listed_once_has_no_verdict_change() -> Result<(), TestError> {
        let relay = Holding::of(vec![
            two_way("a@example.invalid"),
            one_way("b@example.invalid"),
        ]);
        let mut first = scan(&relay, 2)?;
        let mut second = scan(&relay, 1)?;
        let c = between(&mut first, &mut second);
        assert!(
            c.verdicts.is_empty() && c.gone.is_empty(),
            "b was only listed the second time: {c:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_a_call_the_relay_stopped_answering_about_has_no_verdict_change() -> Result<(), TestError>
    {
        let mut first = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let mut second = snap(&Holding {
            unanswered: vec!["a@example.invalid".to_string()],
            ..Holding::of(Vec::new())
        })?;
        let c = between(&mut first, &mut second);
        assert!(
            c.verdicts.is_empty() && c.gone.is_empty(),
            "still listed, not judged now: {c:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_an_unlisted_selected_call_the_relay_refused_is_not_held() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(Vec::new()))?;
        let relay = Holding::of(Vec::new());
        let cap = crate::relay::scan_cap::ScanCap {
            cap: 32,
            clamped: None,
        };
        let mut second = crate::output::query::relay_sessions::relay_sessions(
            &relay,
            &crate::output::query::relay_join::fixtures::permit()?,
            &crate::output::query::relay_sessions::SessionsAsk::capped(
                Some("nowhere@example.invalid"),
                false,
                cap,
            ),
            &|_| false,
            &chrono::Utc::now,
        );
        assert_eq!(second.calls.len(), 1, "it was asked about");
        let c = between(&mut first, &mut second);
        assert!(c.added.is_empty(), "the relay does not hold it: {c:?}");
        Ok(())
    }

    #[test]
    fn edge_an_unlisted_call_answered_then_and_refused_now_is_gone() -> Result<(), TestError> {
        // Past the list's limit: the relay answered about the selected call
        // without listing it.
        let mut first = snap(&Holding::of(vec![two_way("past@example.invalid")]))?;
        first.calls[0].listed = false;
        let relay = Holding::of(Vec::new());
        let cap = crate::relay::scan_cap::ScanCap {
            cap: 32,
            clamped: None,
        };
        let mut second = crate::output::query::relay_sessions::relay_sessions(
            &relay,
            &crate::output::query::relay_join::fixtures::permit()?,
            &crate::output::query::relay_sessions::SessionsAsk::capped(
                Some("past@example.invalid"),
                false,
                cap,
            ),
            &|_| false,
            &chrono::Utc::now,
        );
        let c = between(&mut first, &mut second);
        assert_eq!(
            c.gone,
            ["past@example.invalid"],
            "answered then, refused now: {c:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_an_early_media_call_both_times_has_no_change() -> Result<(), TestError> {
        let branched = || {
            let mut view = two_way("fork@example.invalid");
            let mut branch = view.tags[1].clone();
            branch.tag = "early-branch".to_string();
            view.tags.push(branch);
            view
        };
        let mut first = snap(&Holding::of(vec![branched()]))?;
        let mut second = snap(&Holding::of(vec![branched()]))?;
        let c = between(&mut first, &mut second);
        assert!(c.verdicts.is_empty(), "never judged, never changed: {c:?}");
        Ok(())
    }

    #[test]
    fn edge_a_branch_appearing_leaves_each_direction_unjudged() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![two_way("fork@example.invalid")]))?;
        let mut view = two_way("fork@example.invalid");
        let mut branch = view.tags[1].clone();
        branch.tag = "early-branch".to_string();
        view.tags.push(branch);
        let mut second = snap(&Holding::of(vec![view]))?;
        let c = between(&mut first, &mut second);
        assert_eq!(c.verdicts.len(), 2, "both directions went unjudged: {c:?}");
        assert!(
            c.verdicts
                .iter()
                .all(|v| v.was.is_some() && v.now.is_none()),
            "{c:?}"
        );
        Ok(())
    }

    // ── Engines ─────────────────────────────────────────────────────────

    #[test]
    fn edge_an_engine_that_answered_only_then_is_not_compared() -> Result<(), TestError> {
        let first = snap(&Holding::of(vec![
            two_way("a@example.invalid"),
            two_way("b@example.invalid"),
        ]))?;
        let on = |c: &str| {
            if c.starts_with('a') {
                vec!["engine-a".to_string()]
            } else {
                vec!["engine-b".to_string()]
            }
        };
        let asked = |c: &str| {
            if c.starts_with('a') {
                "engine-a"
            } else {
                "engine-b"
            }
        };
        let mut first = routed(
            first,
            &[("engine-a", true), ("engine-b", true)],
            &asked,
            &on,
        );
        let second = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let mut second = routed(
            second,
            &[("engine-a", true), ("engine-b", false)],
            &asked,
            &on,
        );
        let c = between(&mut first, &mut second);
        assert!(
            c.gone.is_empty(),
            "an engine that did not answer says nothing: {c:?}"
        );
        assert_eq!(c.not_compared, ["engine-b"], "and is named");
        Ok(())
    }

    #[test]
    fn edge_an_engine_that_answered_only_now_adds_nothing() -> Result<(), TestError> {
        let on = |c: &str| {
            if c.starts_with('a') {
                vec!["engine-a".to_string()]
            } else {
                vec!["engine-b".to_string()]
            }
        };
        let asked = |c: &str| {
            if c.starts_with('a') {
                "engine-a"
            } else {
                "engine-b"
            }
        };
        let first = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let mut first = routed(
            first,
            &[("engine-a", true), ("engine-b", false)],
            &asked,
            &on,
        );
        let second = snap(&Holding::of(vec![
            two_way("a@example.invalid"),
            two_way("b@example.invalid"),
        ]))?;
        let mut second = routed(
            second,
            &[("engine-a", true), ("engine-b", true)],
            &asked,
            &on,
        );
        let c = between(&mut first, &mut second);
        assert!(c.added.is_empty(), "b may have been there all along: {c:?}");
        assert_eq!(c.not_compared, ["engine-b"], "named");
        Ok(())
    }

    #[test]
    fn edge_a_call_two_engines_list_is_compared_through_the_one_that_answered()
    -> Result<(), TestError> {
        let both = |_: &str| vec!["engine-a".to_string(), "engine-b".to_string()];
        let first = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let mut first = routed(
            first,
            &[("engine-a", true), ("engine-b", true)],
            &|_| "engine-a",
            &both,
        );
        let second = snap(&Holding::of(Vec::new()))?;
        let mut second = routed(
            second,
            &[("engine-a", true), ("engine-b", false)],
            &|_| "engine-a",
            &both,
        );
        let c = between(&mut first, &mut second);
        assert_eq!(
            c.gone,
            ["a@example.invalid"],
            "engine-a answered both times"
        );
        Ok(())
    }

    #[test]
    fn success_a_call_answered_by_another_engine_moved() -> Result<(), TestError> {
        let listed = |_: &str| vec!["engine-a".to_string(), "engine-b".to_string()];
        let first = snap(&Holding::of(vec![two_way("m@example.invalid")]))?;
        let mut first = routed(
            first,
            &[("engine-a", true), ("engine-b", true)],
            &|_| "engine-a",
            &listed,
        );
        let second = snap(&Holding::of(vec![two_way("m@example.invalid")]))?;
        let mut second = routed(
            second,
            &[("engine-a", true), ("engine-b", true)],
            &|_| "engine-b",
            &listed,
        );
        let c = between(&mut first, &mut second);
        assert_eq!(
            c.moved,
            [EngineMove {
                call_id: "m@example.invalid".to_string(),
                from: "engine-a".to_string(),
                to: "engine-b".to_string(),
            }],
            "asked of engine-b now"
        );
        assert!(
            c.not_compared.is_empty(),
            "both engines answered both times"
        );
        assert_eq!(
            c.row_mark("m@example.invalid"),
            "  changed",
            "its row is marked"
        );
        Ok(())
    }

    // ── The text and the JSON ───────────────────────────────────────────

    #[test]
    fn success_the_text_says_each_change() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![
            two_way("a@example.invalid"),
            two_way("gone@example.invalid"),
        ]))?;
        let mut second = snap(&Holding::of(vec![
            stalled("a@example.invalid"),
            two_way("b@example.invalid"),
        ]))?;
        let c = between(&mut first, &mut second);
        let text = c.render();
        for line in [
            "  + b@example.invalid (new)\n",
            "  - gone@example.invalid (no longer held)\n",
            "  ~ a@example.invalid from callee-tag-1 at 192.0.2.11:30002: flowing -> stalled\n",
        ] {
            assert!(text.contains(line), "{line:?} in {text}");
        }
        assert!(
            second.render_status().contains(&text),
            "the status lines carry the changes: {}",
            second.render_status()
        );
        Ok(())
    }

    #[test]
    fn success_the_text_of_an_expired_cursor_says_nothing_was_compared() {
        assert_eq!(
            expired("0123").render(),
            "Changes: the answer 0123 is no longer kept (sipnab keeps the last 16), so \
             nothing is compared.\n",
            "the reader learns why there is no list"
        );
    }

    #[test]
    fn success_the_text_names_moves_and_engines_not_compared() {
        let c = SessionChanges {
            moved: vec![EngineMove {
                call_id: "m".to_string(),
                from: "a".to_string(),
                to: "b".to_string(),
            }],
            not_compared: vec!["c".to_string()],
            ..SessionChanges {
                outcome: COMPARED.to_string(),
                since_obtained_at: Some("t".to_string()),
                ..expired("x")
            }
        };
        let text = c.render();
        assert!(text.contains("  > m moved from a to b\n"), "{text}");
        assert!(
            text.contains("  Engine c answered only one of the two asks"),
            "{text}"
        );
    }

    #[test]
    fn success_rows_are_marked_new_or_changed() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let mut second = snap(&Holding::of(vec![
            stalled("a@example.invalid"),
            two_way("b@example.invalid"),
            two_way("c@example.invalid"),
        ]))?;
        let c = between(&mut first, &mut second);
        assert_eq!(c.row_mark("b@example.invalid"), "  new", "started");
        assert_eq!(c.row_mark("a@example.invalid"), "  changed", "went silent");
        let rows = second.render_rows(None);
        assert!(
            rows.contains("b@example.invalid  new  from"),
            "the list carries the mark: {rows}"
        );
        assert!(
            rows.contains("a@example.invalid  changed  from"),
            "the list carries the mark: {rows}"
        );
        assert_eq!(
            second
                .changes
                .as_ref()
                .map(|c| c.row_mark("x@example.invalid")),
            Some(""),
            "an unchanged call has no mark"
        );
        Ok(())
    }

    #[test]
    fn success_the_json_names_each_change_under_its_wire_word() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let mut second = snap(&Holding::of(vec![stalled("a@example.invalid")]))?;
        between(&mut first, &mut second);
        let body = second.body();
        let c = &body["changes"];
        assert_eq!(c["outcome"], "ok", "{body}");
        assert_eq!(c["since"], first.snapshot_id.unwrap_or_default(), "{body}");
        assert_eq!(c["verdicts"][0]["was"], "flowing", "{body}");
        assert_eq!(c["verdicts"][0]["now"], "stalled", "{body}");
        assert!(
            c.get("moved").is_none(),
            "empty lists that rarely fill are left out: {body}"
        );
        assert!(c.get("not_compared").is_none(), "{body}");
        assert!(body["snapshot_id"].is_string(), "{body}");
        Ok(())
    }

    #[test]
    fn edge_a_direction_that_appeared_has_no_was() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        let mut view = two_way("a@example.invalid");
        view.tags[1].streams[0].local_port = 30010;
        let mut second = snap(&Holding::of(vec![view]))?;
        let c = between(&mut first, &mut second);
        assert_eq!(
            c.verdicts,
            [
                change(
                    "a@example.invalid",
                    CALLEE_TAG,
                    30002,
                    Some(MediaVerdict::Flowing),
                    None
                ),
                change(
                    "a@example.invalid",
                    CALLEE_TAG,
                    30010,
                    None,
                    Some(MediaVerdict::Flowing)
                ),
            ],
            "the callee's media moved to another relay socket"
        );
        let json = serde_json::to_value(&c.verdicts[0])?;
        assert!(json.get("now").is_none(), "absent, never null: {json}");
        Ok(())
    }

    #[test]
    fn edge_a_compared_ask_is_kept_for_the_next() -> Result<(), TestError> {
        let mut h = SnapshotHistory::default();
        let mut first = snap(&Holding::of(Vec::new()))?;
        h.observe(&mut first, None);
        let mut second = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        h.observe(&mut second, first.snapshot_id.as_deref());
        let mut third = snap(&Holding::of(vec![two_way("a@example.invalid")]))?;
        h.observe(&mut third, second.snapshot_id.as_deref());
        let c = third.changes.ok_or("compared")?;
        assert!(
            c.added.is_empty(),
            "a was already in the second answer: {c:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_the_same_cursor_twice_gives_the_same_changes() -> Result<(), TestError> {
        let mut h = SnapshotHistory::default();
        let mut first = snap(&Holding::of(Vec::new()))?;
        h.observe(&mut first, None);
        let relay = Holding::of(vec![two_way("a@example.invalid")]);
        let mut a = snap(&relay)?;
        h.observe(&mut a, first.snapshot_id.as_deref());
        let mut b = snap(&relay)?;
        h.observe(&mut b, first.snapshot_id.as_deref());
        assert_eq!(
            a.changes.map(|c| c.added),
            b.changes.map(|c| c.added),
            "a cursor is read, not consumed"
        );
        Ok(())
    }

    #[test]
    fn failure_no_cursor_after_a_failed_first_ask() -> Result<(), TestError> {
        let mut s = snap(&Holding::of(Vec::new()))?;
        s.reach = "refused".to_string();
        let mut h = SnapshotHistory::default();
        h.observe(&mut s, None);
        assert!(
            s.snapshot_id.is_none(),
            "an answer that is not one has no id"
        );
        Ok(())
    }

    #[test]
    fn edge_the_history_never_holds_more_than_its_bound() -> Result<(), TestError> {
        let relay = Holding::of(vec![two_way("a@example.invalid")]);
        let mut h = SnapshotHistory::default();
        for _ in 0..(3 * KEPT_SNAPSHOTS) {
            h.observe(&mut snap(&relay)?, None);
            assert!(
                h.kept.len() <= KEPT_SNAPSHOTS,
                "bounded at {KEPT_SNAPSHOTS}"
            );
        }
        assert_eq!(
            h.kept.len(),
            KEPT_SNAPSHOTS,
            "full once enough answers came"
        );
        Ok(())
    }

    #[test]
    fn success_a_compared_answer_echoes_the_cursor_it_was_asked_with() -> Result<(), TestError> {
        let relay = Holding::of(Vec::new());
        let (mut first, mut second) = (snap(&relay)?, snap(&relay)?);
        let c = between(&mut first, &mut second);
        assert_eq!(
            Some(c.since.as_str()),
            first.snapshot_id.as_deref(),
            "since is the cursor"
        );
        assert!(c.compared(), "and it was compared");
        Ok(())
    }

    #[test]
    fn edge_an_empty_relay_both_times_changed_nothing() -> Result<(), TestError> {
        let relay = Holding::of(Vec::new());
        let (mut first, mut second) = (snap(&relay)?, snap(&relay)?);
        let c = between(&mut first, &mut second);
        assert!(
            c.added.is_empty() && c.gone.is_empty() && c.verdicts.is_empty(),
            "{c:?}"
        );
        Ok(())
    }

    #[test]
    fn edge_verdict_changes_come_in_call_id_order() -> Result<(), TestError> {
        let mut first = snap(&Holding::of(vec![
            two_way("z@example.invalid"),
            two_way("a@example.invalid"),
        ]))?;
        let mut second = snap(&Holding::of(vec![
            stalled("z@example.invalid"),
            stalled("a@example.invalid"),
        ]))?;
        let c = between(&mut first, &mut second);
        let calls: Vec<&str> = c.verdicts.iter().map(|v| v.call_id.as_str()).collect();
        assert_eq!(calls, ["a@example.invalid", "z@example.invalid"], "sorted");
        Ok(())
    }

    #[test]
    fn edge_an_unqueried_call_on_an_engine_is_held_through_its_listing() -> Result<(), TestError> {
        let on_a = |_: &str| vec!["engine-a".to_string()];
        let first = scan(
            &Holding {
                extra_listed: vec!["q@example.invalid".to_string()],
                ..Holding::of(Vec::new())
            },
            32,
        )?;
        let mut first = routed(first, &[("engine-a", true)], &|_| "engine-a", &on_a);
        let second = snap(&Holding::of(Vec::new()))?;
        let mut second = routed(second, &[("engine-a", true)], &|_| "engine-a", &on_a);
        let c = between(&mut first, &mut second);
        assert_eq!(
            c.gone,
            ["q@example.invalid"],
            "engine-a listed it, then did not"
        );
        Ok(())
    }

    #[test]
    fn failure_a_call_on_an_engine_that_never_answered_is_never_compared() -> Result<(), TestError>
    {
        let on_b = |_: &str| vec!["engine-b".to_string()];
        let first = snap(&Holding::of(vec![two_way("b@example.invalid")]))?;
        let mut first = routed(
            first,
            &[("engine-a", true), ("engine-b", false)],
            &|_| "engine-b",
            &on_b,
        );
        let second = snap(&Holding::of(Vec::new()))?;
        let mut second = routed(
            second,
            &[("engine-a", true), ("engine-b", false)],
            &|_| "engine-b",
            &on_b,
        );
        let c = between(&mut first, &mut second);
        assert!(
            c.gone.is_empty() && c.not_compared.is_empty(),
            "engine-b answered neither time, so it is not a difference: {c:?}"
        );
        Ok(())
    }
}
