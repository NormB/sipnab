// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Where each delivery stream of a fleet member stands at the center: which
//! records the center accepted, so it counts each record once.
//!
//! A member numbers its records in a stream from 1 and keeps the stream
//! while its spool lives; a member whose spool was recreated starts a new
//! stream. The center remembers, for each of a member's last
//! [`MAX_STREAMS`] streams, every position it accepted: all positions up to
//! one, and the runs of positions past it that arrived out of order. A
//! record is a duplicate when its stream is remembered and its position is
//! held there; a record of any other stream is new, whatever the member's
//! clock says.
//!
//! The streams in turn tell whether two processes report under one member
//! id: a member that restarts with a new spool changes its stream once, and
//! two processes that share a token change it at every record.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The most streams of one member the center remembers. When a new stream
/// comes past it, the stream the center accepted a record of longest ago is
/// forgotten.
pub const MAX_STREAMS: usize = 8;

/// The most runs of positions past the gap of one stream. Past it, the
/// center stops waiting for the oldest gap and logs its positions.
pub const MAX_RUNS: usize = 64;

/// The changes of stream within [`CONFLICT_INTERVALS`] heartbeat intervals
/// at which the member's records count as coming from more than one
/// process: two processes in turn, each at least twice.
pub const CONFLICT_SWITCHES: usize = 3;

/// The heartbeat intervals over which [`CONFLICT_SWITCHES`] are counted.
pub const CONFLICT_INTERVALS: u64 = 3;

/// What the center accepted of each of a member's recent streams.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Positions {
    /// The streams, in the order the center first accepted a record of
    /// each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<StreamPosition>,
    /// When the center last accepted a record of another stream than the
    /// record before it, newest last; at most [`CONFLICT_SWITCHES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub switches: Vec<DateTime<Utc>>,
}

/// What the center accepted of one stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamPosition {
    /// The stream.
    pub stream: String,
    /// Every position up to this one was accepted, or given up.
    pub upto: u64,
    /// The runs of positions past `upto + 1` accepted out of order, first
    /// and last, ascending and apart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runs: Vec<(u64, u64)>,
    /// When the center last accepted a record of the stream, on its clock.
    pub last_at: DateTime<Utc>,
}

/// Positions of a stream the center stopped waiting for: more than
/// [`MAX_RUNS`] gaps were open. A record at one of them is then counted as
/// a duplicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GivenUp {
    /// The stream.
    pub stream: String,
    /// The first position given up.
    pub from: u64,
    /// The last position given up.
    pub to: u64,
}

impl StreamPosition {
    /// A stream the center has accepted nothing of, at `at`.
    fn new(stream: &str, upto: u64, at: DateTime<Utc>) -> Self {
        Self {
            stream: stream.to_string(),
            upto,
            runs: Vec::new(),
            last_at: at,
        }
    }

    /// Whether the center accepted position `seq`.
    fn holds(&self, seq: u64) -> bool {
        seq <= self.upto || self.runs.iter().any(|&(a, b)| (a..=b).contains(&seq))
    }

    /// Note position `seq`, which [`Self::holds`] does not, as accepted.
    /// Returns the positions given up for it, when more than [`MAX_RUNS`]
    /// gaps were open.
    fn take(&mut self, seq: u64) -> Option<(u64, u64)> {
        let at = self.runs.partition_point(|&(_, last)| last < seq);
        self.runs.insert(at, (seq, seq));
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.runs.len());
        for &(first, last) in &self.runs {
            match merged.last_mut() {
                Some(run) if run.1.saturating_add(1) >= first => run.1 = run.1.max(last),
                _ => merged.push((first, last)),
            }
        }
        self.runs = merged;
        self.absorb();
        if self.runs.len() <= MAX_RUNS {
            return None;
        }
        let (first, last) = self.runs.remove(0);
        let gap = (self.upto.saturating_add(1), first.saturating_sub(1));
        self.upto = last;
        Some(gap)
    }

    /// Move `upto` over the first run when it follows on.
    fn absorb(&mut self) {
        while let Some(&(first, last)) = self.runs.first() {
            if first > self.upto.saturating_add(1) {
                break;
            }
            self.upto = self.upto.max(last);
            self.runs.remove(0);
        }
    }
}

impl Positions {
    /// Whether nothing is remembered: a record of a store an earlier
    /// release wrote, which knows only its newest position.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty() && self.switches.is_empty()
    }

    /// Whether the record at position `seq` of `stream` was accepted.
    ///
    /// `newest` is the stream and position of the newest record the member
    /// record names. While nothing is remembered, it is read as a stream
    /// accepted up to that position, as releases before positions counted.
    #[must_use]
    pub fn holds(&self, newest: Option<(&str, u64)>, stream: &str, seq: u64) -> bool {
        if self.streams.is_empty() {
            return newest.is_some_and(|(held, upto)| held == stream && seq <= upto);
        }
        self.streams
            .iter()
            .find(|s| s.stream == stream)
            .is_some_and(|s| s.holds(seq))
    }

    /// Note the record at position `seq` of `stream`, which [`Self::holds`]
    /// does not, as accepted at `at`. `newest` is as for [`Self::holds`]:
    /// the stream of the record accepted before this one. Returns the
    /// positions given up, when any were.
    pub fn take(
        &mut self,
        newest: Option<(&str, u64)>,
        stream: &str,
        seq: u64,
        at: DateTime<Utc>,
    ) -> Option<GivenUp> {
        if self.streams.is_empty()
            && let Some((held, upto)) = newest
        {
            self.streams.push(StreamPosition::new(held, upto, at));
        }
        if newest.is_some_and(|(held, _)| held != stream) {
            self.switches.push(at);
            let over = self.switches.len().saturating_sub(CONFLICT_SWITCHES);
            self.switches.drain(..over);
        }
        let place = match self.streams.iter().position(|s| s.stream == stream) {
            Some(place) => place,
            None => {
                if self.streams.len() >= MAX_STREAMS
                    && let Some(oldest) = self
                        .streams
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, s)| s.last_at)
                        .map(|(place, _)| place)
                {
                    self.streams.remove(oldest);
                }
                self.streams.push(StreamPosition::new(stream, 0, at));
                self.streams.len() - 1
            }
        };
        let position = &mut self.streams[place];
        position.last_at = position.last_at.max(at);
        position.take(seq).map(|(from, to)| GivenUp {
            stream: stream.to_string(),
            from,
            to,
        })
    }

    /// Whether, at `now`, the member's records changed stream at least
    /// [`CONFLICT_SWITCHES`] times within [`CONFLICT_INTERVALS`] of its
    /// `heartbeat_secs`: more than one process reports as this member.
    #[must_use]
    pub fn in_conflict(&self, now: DateTime<Utc>, heartbeat_secs: u64) -> bool {
        let since = now - window(heartbeat_secs);
        self.switches.iter().filter(|at| **at > since).count() >= CONFLICT_SWITCHES
    }

    /// How many streams the center accepted a record of within
    /// [`CONFLICT_INTERVALS`] of `heartbeat_secs` before `now`.
    #[must_use]
    pub fn active(&self, now: DateTime<Utc>, heartbeat_secs: u64) -> usize {
        let since = now - window(heartbeat_secs);
        self.streams.iter().filter(|s| s.last_at > since).count()
    }
}

/// [`CONFLICT_INTERVALS`] of `heartbeat_secs`, saturating.
fn window(heartbeat_secs: u64) -> chrono::Duration {
    i64::try_from(heartbeat_secs.saturating_mul(CONFLICT_INTERVALS))
        .ok()
        .and_then(chrono::Duration::try_seconds)
        .unwrap_or(chrono::Duration::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    fn at(secs: i64) -> Result<DateTime<Utc>, TestError> {
        Ok(
            DateTime::parse_from_rfc3339("2026-12-19T12:00:00Z")?.with_timezone(&Utc)
                + chrono::Duration::seconds(secs),
        )
    }

    /// `positions` after taking each of `seqs` of stream `s` that it does
    /// not hold, and how many it held.
    fn took(positions: &mut Positions, seqs: &[u64]) -> Result<usize, TestError> {
        let mut held = 0;
        for &seq in seqs {
            if positions.holds(None, "s", seq) {
                held += 1;
            } else {
                positions.take(None, "s", seq, at(0)?);
            }
        }
        Ok(held)
    }

    #[test]
    fn success_positions_out_of_order_are_each_taken_once() -> Result<(), TestError> {
        let mut positions = Positions::default();
        let held = took(&mut positions, &[9, 1, 2, 3, 5, 4, 6, 7, 8, 9, 3])?;
        assert_eq!(held, 2, "only the second 9 and the second 3 are duplicates");
        assert_eq!(
            (positions.streams[0].upto, positions.streams[0].runs.clone()),
            (9, vec![]),
            "the runs close into one position once the gaps fill"
        );
        Ok(())
    }

    #[test]
    fn success_an_old_store_record_reads_as_its_stream_up_to_its_position() {
        let positions = Positions::default();
        assert!(
            positions.holds(Some(("s", 5)), "s", 5),
            "the newest position is held"
        );
        assert!(
            !positions.holds(Some(("s", 5)), "s", 6),
            "the next position is new"
        );
        assert!(
            !positions.holds(Some(("s", 5)), "t", 1),
            "a stream the record does not name is new"
        );
    }

    #[test]
    fn edge_more_gaps_than_the_bound_give_up_the_oldest() -> Result<(), TestError> {
        let mut positions = Positions::default();
        let mut given = Vec::new();
        for n in 0..=MAX_RUNS as u64 {
            given.extend(positions.take(None, "s", 3 + 2 * n, at(0)?));
        }
        assert_eq!(
            given,
            vec![GivenUp {
                stream: "s".to_string(),
                from: 1,
                to: 2
            }],
            "edge the oldest gap is given up and named"
        );
        assert_eq!(
            (positions.streams[0].upto, positions.streams[0].runs.len()),
            (3, MAX_RUNS),
            "edge the stream stands past the gap given up"
        );
        Ok(())
    }

    #[test]
    fn edge_the_largest_position_is_taken_once() -> Result<(), TestError> {
        let mut positions = Positions::default();
        positions.take(None, "s", u64::MAX, at(0)?);
        assert!(
            positions.holds(None, "s", u64::MAX),
            "edge the largest position is held"
        );
        assert!(
            !positions.holds(None, "s", u64::MAX - 1),
            "edge the one before it is still new"
        );
        Ok(())
    }

    #[test]
    fn edge_the_stream_accepted_longest_ago_is_forgotten() -> Result<(), TestError> {
        let mut positions = Positions::default();
        for n in 0..=MAX_STREAMS {
            let stream = format!("s{n}");
            positions.take(None, &stream, 1, at(i64::try_from(n)?)?);
        }
        assert_eq!(
            (positions.streams.len(), positions.holds(None, "s0", 1)),
            (MAX_STREAMS, false),
            "edge the first stream is forgotten for the newest"
        );
        Ok(())
    }

    #[test]
    fn success_two_processes_in_turn_are_a_conflict_and_a_restart_is_not() -> Result<(), TestError>
    {
        let mut restart = Positions::default();
        restart.take(None, "old", 1, at(0)?);
        restart.take(Some(("old", 1)), "new", 1, at(30)?);
        restart.take(Some(("new", 1)), "new", 2, at(60)?);
        assert!(
            !restart.in_conflict(at(60)?, 30),
            "success one change of stream is a restart"
        );
        let mut shared = Positions::default();
        let mut newest: Option<(&str, u64)> = None;
        for (n, stream) in ["a", "b", "a", "b"].into_iter().enumerate() {
            let seq = u64::try_from(n)? + 1;
            shared.take(newest, stream, seq, at(i64::try_from(n)? * 15)?);
            newest = Some((stream, seq));
        }
        assert!(
            shared.in_conflict(at(45)?, 30),
            "success streams in turn within three intervals are a conflict"
        );
        assert_eq!(
            shared.active(at(45)?, 30),
            2,
            "success two streams are active"
        );
        assert!(
            !shared.in_conflict(at(45 + 91)?, 30),
            "success the conflict ends three intervals after the last change"
        );
        Ok(())
    }
}
