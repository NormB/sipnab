// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What the fraud heuristics remember about one source's recent calls.
//!
//! Each call that ends asks one question of every recent call of its source:
//! which number prefix has the most short calls, or do the refused numbers
//! form a run. The answers are kept up to date as calls come and expire, so a
//! busy source does not cost a walk over its whole window per message.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};

/// Calls of one source by Call-ID, each with its destination, until they
/// expire.
///
/// Keyed by Call-ID because a finished dialog keeps receiving messages, and
/// each of those would otherwise count the same call again.
#[derive(Default)]
struct RecentCalls {
    /// Destination by Call-ID.
    destinations: HashMap<Arc<str>, String>,
    /// When each call of `destinations` ended, in capture time, oldest first.
    /// A heap, because capture time can step back.
    expiry: BinaryHeap<Reverse<(DateTime<Utc>, Arc<str>)>>,
}

impl RecentCalls {
    /// Remember a call that is not remembered yet.
    fn insert(&mut self, call_id: &str, at: DateTime<Utc>, destination: String) {
        let call_id: Arc<str> = call_id.into();
        self.expiry.push(Reverse((at, Arc::clone(&call_id))));
        self.destinations.insert(call_id, destination);
    }

    /// Remove one call that is `max_age` or older at `now`, and return its
    /// destination.
    fn pop_expired(&mut self, now: DateTime<Utc>, max_age: TimeDelta) -> Option<String> {
        let Reverse((at, _)) = self.expiry.peek()?;
        if now.signed_duration_since(*at) < max_age {
            return None;
        }
        let Reverse((_, call_id)) = self.expiry.pop()?;
        self.destinations.remove(&call_id)
    }
}

/// The number prefix a short call is counted under: its first 6 characters.
///
/// Cut on a character boundary: a destination is normally digits, but it
/// comes off the wire, and `[..6]` on a multi-byte character panics.
fn prefix_of(destination: &str) -> &str {
    destination
        .char_indices()
        .nth(6)
        .map_or(destination, |(i, _)| &destination[..i])
}

/// The short calls of one source, counted by number prefix.
#[derive(Default)]
pub(super) struct ShortCalls {
    /// The calls themselves.
    calls: RecentCalls,
    /// How many of `calls` go to each prefix. A call without a destination is
    /// in none.
    by_prefix: HashMap<Arc<str>, u32>,
    /// The entries of `by_prefix`, the one to report last: most calls, and of
    /// equals the prefix that sorts first.
    ranked: BTreeSet<(u32, Reverse<Arc<str>>)>,
}

impl ShortCalls {
    /// How many calls are remembered.
    pub(super) fn len(&self) -> usize {
        self.calls.destinations.len()
    }

    /// Whether no call is remembered.
    pub(super) fn is_empty(&self) -> bool {
        self.calls.destinations.is_empty()
    }

    /// Whether the call `call_id` is remembered.
    pub(super) fn contains(&self, call_id: &str) -> bool {
        self.calls.destinations.contains_key(call_id)
    }

    /// Remember a call to `destination` that ended `at`. The caller has
    /// checked that it is not remembered yet.
    pub(super) fn insert(&mut self, call_id: &str, at: DateTime<Utc>, destination: String) {
        let prefix = prefix_of(&destination);
        if !prefix.is_empty() {
            let (prefix, count) = self
                .by_prefix
                .remove_entry(prefix)
                .unwrap_or_else(|| (prefix.into(), 0));
            self.recount(prefix, count, count + 1);
        }
        self.calls.insert(call_id, at, destination);
    }

    /// Forget the calls that are `max_age` or older at `now`.
    pub(super) fn expire(&mut self, now: DateTime<Utc>, max_age: TimeDelta) {
        while let Some(destination) = self.calls.pop_expired(now, max_age) {
            if let Some((prefix, count)) = self.by_prefix.remove_entry(prefix_of(&destination)) {
                self.recount(prefix, count, count - 1);
            }
        }
    }

    /// Put `prefix`, taken out of `by_prefix` with the count `old`, back with
    /// the count `new`, or leave it out at zero.
    fn recount(&mut self, prefix: Arc<str>, old: u32, new: u32) {
        let mut entry = (old, Reverse(prefix));
        self.ranked.remove(&entry);
        if new > 0 {
            entry.0 = new;
            self.by_prefix.insert(Arc::clone(&entry.1.0), new);
            self.ranked.insert(entry);
        }
    }

    /// The prefix with the most calls and their number. Of two with the same
    /// number it is the one that sorts first, so one capture gives one answer.
    pub(super) fn busiest_prefix(&self) -> Option<(&str, u32)> {
        self.ranked
            .last()
            .map(|(count, Reverse(prefix))| (&**prefix, *count))
    }

    /// The full number of some call whose number starts with `prefix`.
    pub(super) fn number_under(&self, prefix: &str) -> Option<&str> {
        self.calls
            .destinations
            .values()
            .find(|d| d.starts_with(prefix))
            .map(String::as_str)
    }
}

/// The digits of a dialed number as an integer, `None` when there are none or
/// too many.
fn numeric(destination: &str) -> Option<u64> {
    let digits: String = destination.chars().filter(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// The calls of one source the network refused, and the runs of consecutive
/// numbers among them.
pub(super) struct RefusedCalls {
    /// The calls themselves.
    calls: RecentCalls,
    /// How many of `calls` went to each number.
    numbers: BTreeMap<u64, u32>,
    /// How many consecutive numbers make a run, at least 2.
    run: u64,
    /// The numbers of `numbers` that `run - 1` consecutive ones come before.
    run_ends: BTreeSet<u64>,
}

impl RefusedCalls {
    /// Nothing remembered; `run` consecutive numbers make a run. One number
    /// alone is never a run.
    pub(super) fn new(run: usize) -> Self {
        Self {
            calls: RecentCalls::default(),
            numbers: BTreeMap::new(),
            run: run.max(2) as u64,
            run_ends: BTreeSet::new(),
        }
    }

    /// How many calls are remembered.
    pub(super) fn len(&self) -> usize {
        self.calls.destinations.len()
    }

    /// Whether no call is remembered.
    pub(super) fn is_empty(&self) -> bool {
        self.calls.destinations.is_empty()
    }

    /// Whether the call `call_id` is remembered.
    pub(super) fn contains(&self, call_id: &str) -> bool {
        self.calls.destinations.contains_key(call_id)
    }

    /// Remember a call to `destination` refused `at`. The caller has checked
    /// that it is not remembered yet.
    pub(super) fn insert(&mut self, call_id: &str, at: DateTime<Utc>, destination: String) {
        if let Some(number) = numeric(&destination) {
            let count = self.numbers.entry(number).or_insert(0);
            *count += 1;
            if *count == 1 {
                self.join(number);
            }
        }
        self.calls.insert(call_id, at, destination);
    }

    /// Add the ends of the runs that `number`, new in `numbers`, completes.
    fn join(&mut self, number: u64) {
        let reach = self.run - 1;
        let before = self
            .numbers
            .range(number.saturating_sub(reach)..number)
            .rev()
            .zip((0..number).rev())
            .take_while(|((n, _), expected)| *n == expected)
            .count() as u64;
        let after = self
            .numbers
            .range(number..=number.saturating_add(reach))
            .zip(number..=u64::MAX)
            .take_while(|((n, _), expected)| *n == expected)
            .count() as u64;
        // `after` counts `number` itself, so the run is `before + after` long.
        for offset in reach.saturating_sub(before)..after {
            self.run_ends.insert(number + offset);
        }
    }

    /// Forget the calls that are `max_age` or older at `now`.
    pub(super) fn expire(&mut self, now: DateTime<Utc>, max_age: TimeDelta) {
        while let Some(destination) = self.calls.pop_expired(now, max_age) {
            let Some(number) = numeric(&destination) else {
                continue;
            };
            if let Some(count) = self.numbers.get_mut(&number) {
                *count -= 1;
                if *count == 0 {
                    self.numbers.remove(&number);
                    // No run of this length reaches past the gap.
                    let last = number.saturating_add(self.run - 1);
                    while let Some(&end) = self.run_ends.range(number..=last).next() {
                        self.run_ends.remove(&end);
                    }
                }
            }
        }
    }

    /// The lowest number that completes a run, and the length of a run.
    pub(super) fn first_run(&self) -> Option<(u64, u64)> {
        self.run_ends.first().map(|&end| (end, self.run))
    }
}

/// Unit tests: the kept answers against a walk over the same calls.
#[cfg(test)]
mod tests {
    use super::*;

    /// A test failure as an error, for the workspace's own test style.
    type TestError = Box<dyn std::error::Error>;

    /// The busiest prefix, by counting every remembered call again.
    fn walked_prefix(live: &[(DateTime<Utc>, String)]) -> Option<(String, u32)> {
        let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
        for (_, d) in live {
            if !prefix_of(d).is_empty() {
                *counts.entry(prefix_of(d)).or_default() += 1;
            }
        }
        counts
            .into_iter()
            .max_by_key(|(p, c)| (*c, Reverse(*p)))
            .map(|(p, c)| (p.to_string(), c))
    }

    /// The first run of `run` numbers, by sorting every remembered number.
    fn walked_run(live: &[(DateTime<Utc>, String)], run: usize) -> Option<(u64, u64)> {
        let mut numbers: Vec<u64> = live.iter().filter_map(|(_, d)| numeric(d)).collect();
        numbers.sort_unstable();
        numbers.dedup();
        let mut length = 1;
        for pair in numbers.windows(2) {
            length = if pair[1] == pair[0] + 1 {
                length + 1
            } else {
                1
            };
            if length >= run {
                return Some((pair[1], length as u64));
            }
        }
        None
    }

    /// Over many calls whose times step back and forth, with odd, empty and
    /// largest numbers among them, the kept answers are those of a walk.
    #[test]
    fn the_kept_answers_are_those_of_a_walk_over_the_calls() -> Result<(), TestError> {
        let start = DateTime::from_timestamp(1_700_000_000, 0).ok_or("a valid time")?;
        let window = TimeDelta::seconds(60);
        for run in [0, 1, 2, 3, 5] {
            let mut state = 0x9E37_79B9_7F4A_7C15_u64 ^ run as u64;
            let mut next = |below: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state % below
            };
            let (mut short, mut refused) = (ShortCalls::default(), RefusedCalls::new(run));
            let mut live: Vec<(DateTime<Utc>, String)> = Vec::new();
            let (mut prefixes, mut runs) = (0, 0);
            for i in 0..6000_i64 {
                let now = start + TimeDelta::seconds(i + next(90) as i64);
                let destination = match next(12) {
                    0 => String::new(),
                    1 => "élodie-ß".to_string(),
                    2 => "sales".to_string(),
                    3 => (u64::MAX - next(4)).to_string(),
                    4 => next(4).to_string(),
                    _ => format!("+1809555{:04}", next(60) + next(3) * 1000),
                };
                short.expire(now, window);
                refused.expire(now, window);
                live.retain(|(t, _)| now.signed_duration_since(*t) < window);
                let id = format!("call-{i}");
                short.insert(&id, now, destination.clone());
                refused.insert(&id, now, destination.clone());
                live.push((now, destination));

                assert_eq!(
                    (short.len(), refused.len()),
                    (live.len(), live.len()),
                    "call {i}"
                );
                let kept = short.busiest_prefix().map(|(p, c)| (p.to_string(), c));
                assert_eq!(kept, walked_prefix(&live), "call {i}");
                assert_eq!(
                    refused.first_run(),
                    walked_run(&live, run.max(2)),
                    "call {i}"
                );
                prefixes += u32::from(kept.is_some());
                runs += u32::from(refused.first_run().is_some());
            }
            assert!(prefixes > 0 && runs > 0, "both answers were exercised");
            let end = start + TimeDelta::days(1);
            short.expire(end, window);
            refused.expire(end, window);
            assert!(
                short.is_empty() && short.by_prefix.is_empty() && short.ranked.is_empty(),
                "short calls outlive their window"
            );
            assert!(
                refused.is_empty() && refused.numbers.is_empty(),
                "refused calls outlive their window"
            );
            assert!(refused.run_ends.is_empty(), "runs outlive their numbers");
        }
        Ok(())
    }
}
