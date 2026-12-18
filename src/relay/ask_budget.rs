// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The control transactions REST callers and MCP agents may spend on each
//! engine with sessions asks.
//!
//! A sessions scan sends one `list` and up to its cap of `query` commands to
//! every engine it asks. The REST rate limit counts requests per source
//! address, not transactions per engine, so an agent that scans in a loop
//! could otherwise keep an engine answering as fast as it can ask.
//! [`AskBudgets`] bounds that per engine:
//!
//! - **A burst of [`ASK_BURST`] (66) per engine**: two full scans at the
//!   default cap of 32, so a first look and one refresh are never refused.
//! - **A refill of [`ASK_REFILL`]: 33 transactions a minute**, one scan's
//!   worth. After the burst, an agent scanning in a loop costs an engine at
//!   most 33 transactions a minute.
//! - **Spent before sending.** Each transaction takes a token before it is
//!   sent. A `list` that cannot take one is not sent, and the engine reads
//!   `not_permitted`. A `query` that cannot take one is not sent, and the
//!   call is named in `not_queried` with [`spent_reason`]. Nothing queues or
//!   waits.
//! - **Its own instances.** Each engine's budget here is a
//!   [`TransactionBudget`] of its own, never the one startup reconciliation
//!   spends, so an agent cannot spend the budget that names an orphan stream,
//!   and the reverse.
//! - **REST and MCP only.** The TUI and the CLI pass no budget: the operator
//!   at the terminal owns the host, and their cadence is already bounded.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::budget::{Refill, TransactionBudget};
use super::reconcile::DEFAULT_LIST_LIMIT;

/// The most transactions an engine's ask budget holds: two scans at the
/// default cap, a `list` and 32 `query` commands each.
pub const ASK_BURST: u32 = 2 * (DEFAULT_LIST_LIMIT + 1);

/// How fast an engine's ask budget refills: one scan's worth a minute.
pub const ASK_REFILL: Refill = Refill {
    tokens: DEFAULT_LIST_LIMIT + 1,
    per: Duration::from_secs(60),
};

/// The words a call or an engine left unasked carries: `ask budget spent;
/// next in N s`, with `N` the whole seconds until the next transaction,
/// at least 1.
#[must_use]
pub fn spent_reason(next_in: Option<Duration>) -> String {
    match next_in {
        Some(d) => {
            let secs = (d.as_secs() + u64::from(d.subsec_nanos() > 0)).max(1);
            format!("ask budget spent; next in {secs} s")
        }
        None => "ask budget spent".to_string(),
    }
}

/// Each engine's ask budget, by the engine's label, created full on first
/// use.
#[derive(Debug)]
pub struct AskBudgets {
    /// The most each engine's budget holds.
    burst: u32,
    /// How fast each refills.
    refill: Option<Refill>,
    /// Each engine's budget, by label.
    engines: parking_lot::Mutex<HashMap<String, TransactionBudget>>,
}

impl Default for AskBudgets {
    fn default() -> Self {
        Self::new(ASK_BURST, Some(ASK_REFILL))
    }
}

impl AskBudgets {
    /// Budgets of `burst` per engine, refilled at `refill`.
    #[must_use]
    pub fn new(burst: u32, refill: Option<Refill>) -> Self {
        Self {
            burst,
            refill,
            engines: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    /// Spend one transaction on `engine` at `now`, or say why not: the
    /// words of [`spent_reason`].
    ///
    /// # Errors
    ///
    /// The reason, when the engine's budget holds nothing at `now`.
    pub fn spend(&self, engine: &str, now: Instant) -> Result<(), String> {
        let mut engines = self.engines.lock();
        let budget = engines
            .entry(engine.to_string())
            .or_insert_with(|| TransactionBudget::new(self.burst, self.refill, now));
        if budget.try_spend(now) {
            Ok(())
        } else {
            Err(spent_reason(budget.next_in(now)))
        }
    }

    /// What `engine` holds at `now`: the whole burst for an engine never
    /// asked.
    #[must_use]
    pub fn available(&self, engine: &str, now: Instant) -> u32 {
        self.engines
            .lock()
            .get(engine)
            .map_or(self.burst, |b| b.available(now))
    }
}

/// The ask budgets one snapshot spends, and the instant it spends them at.
///
/// One instant for the whole snapshot, so every engine's thread reads the
/// same time and a test can name it.
#[derive(Debug, Clone, Copy)]
pub struct AskBudget<'a> {
    /// The budgets.
    pub budgets: &'a AskBudgets,
    /// When the snapshot was asked.
    pub now: Instant,
}

impl AskBudget<'_> {
    /// [`AskBudgets::spend`] at this snapshot's instant.
    ///
    /// # Errors
    ///
    /// The reason, when `engine`'s budget holds nothing.
    pub fn spend(&self, engine: &str) -> Result<(), String> {
        self.budgets.spend(engine, self.now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::reconcile::DEFAULT_BUDGET;

    type TestError = Box<dyn std::error::Error>;

    /// `start` moved forward by `by`.
    fn later(start: Instant, by: Duration) -> Result<Instant, TestError> {
        Ok(start
            .checked_add(by)
            .ok_or("the instant cannot be represented")?)
    }

    /// Spend on `engine` at `now` until refused; how many were granted.
    fn drain(b: &AskBudgets, engine: &str, now: Instant) -> u32 {
        let mut n = 0;
        while b.spend(engine, now).is_ok() {
            n += 1;
            assert!(n < 1_000_000, "a budget that never refuses");
        }
        n
    }

    // ── SUCCESS ────────────────────────────────────────────────────────

    #[test]
    fn success_an_engine_never_asked_holds_the_whole_burst() {
        let b = AskBudgets::default();
        let now = Instant::now();
        assert_eq!(b.available("e", now), ASK_BURST, "full before first use");
        assert_eq!(drain(&b, "e", now), 66, "two scans at the default cap");
    }

    #[test]
    fn success_a_minute_refills_one_scan() -> Result<(), TestError> {
        let b = AskBudgets::default();
        let start = Instant::now();
        drain(&b, "e", start);
        let t = later(start, Duration::from_secs(60))?;
        assert_eq!(b.available("e", t), 33, "a list and 32 queries");
        assert_eq!(drain(&b, "e", t), 33, "and no more");
        Ok(())
    }

    #[test]
    fn success_each_engine_has_its_own_budget() {
        let b = AskBudgets::default();
        let now = Instant::now();
        drain(&b, "a", now);
        assert_eq!(b.available("b", now), ASK_BURST, "a spent nothing of b");
        assert!(b.spend("b", now).is_ok(), "b still answers");
    }

    #[test]
    fn success_the_reason_names_the_next_whole_second() {
        assert_eq!(
            spent_reason(Some(Duration::from_millis(1_818))),
            "ask budget spent; next in 2 s",
            "1.818 s rounds up to the next whole second"
        );
        assert_eq!(
            spent_reason(Some(Duration::from_secs(3))),
            "ask budget spent; next in 3 s",
            "a whole second is not rounded up"
        );
        assert_eq!(
            spent_reason(Some(Duration::ZERO)),
            "ask budget spent; next in 1 s",
            "never 0 s"
        );
    }

    #[test]
    fn success_an_agent_looping_for_ten_minutes_gets_burst_plus_refill() -> Result<(), TestError> {
        let b = AskBudgets::default();
        let start = Instant::now();
        let mut granted = 0_u32;
        for ms in (0..=600_000_u64).step_by(100) {
            if b.spend("e", later(start, Duration::from_millis(ms))?)
                .is_ok()
            {
                granted += 1;
            }
        }
        assert_eq!(granted, ASK_BURST + 10 * 33, "the burst plus ten minutes");
        Ok(())
    }

    // ── FAILURE ────────────────────────────────────────────────────────

    #[test]
    fn failure_a_spent_budget_refuses_with_the_wait() -> Result<(), TestError> {
        let b = AskBudgets::default();
        let now = Instant::now();
        drain(&b, "e", now);
        let why = b.spend("e", now).err().ok_or("refused")?;
        assert_eq!(
            why, "ask budget spent; next in 2 s",
            "60 s / 33, rounded up"
        );
        Ok(())
    }

    #[test]
    fn failure_a_refusal_spends_nothing() -> Result<(), TestError> {
        let b = AskBudgets::default();
        let start = Instant::now();
        drain(&b, "e", start);
        for _ in 0..100 {
            assert!(
                b.spend("e", start).is_err(),
                "no time passed, so nothing refilled"
            );
        }
        let t = later(start, Duration::from_secs(60))?;
        assert_eq!(b.available("e", t), 33, "refusals did not delay the refill");
        Ok(())
    }

    #[test]
    fn failure_a_budget_that_never_refills_says_so() -> Result<(), TestError> {
        let b = AskBudgets::new(1, None);
        let now = Instant::now();
        assert!(b.spend("e", now).is_ok(), "a burst of one grants one");
        let why = b.spend("e", now).err().ok_or("refused")?;
        assert_eq!(why, "ask budget spent", "no time to name");
        Ok(())
    }

    #[test]
    fn failure_a_clock_stepped_back_earns_nothing() -> Result<(), TestError> {
        let b = AskBudgets::default();
        let start = Instant::now();
        let t = later(start, Duration::from_secs(600))?;
        drain(&b, "e", t);
        assert_eq!(
            b.available("e", start),
            0,
            "an earlier reading adds nothing"
        );
        Ok(())
    }

    // ── EDGE ───────────────────────────────────────────────────────────

    #[test]
    fn edge_a_part_of_a_token_is_not_a_token() -> Result<(), TestError> {
        let b = AskBudgets::default();
        let start = Instant::now();
        drain(&b, "e", start);
        let token = ASK_REFILL.token_time();
        let almost = later(start, token.saturating_sub(Duration::from_nanos(1)))?;
        assert!(b.spend("e", almost).is_err(), "not yet");
        assert!(b.spend("e", later(start, token)?).is_ok(), "now");
        Ok(())
    }

    #[test]
    fn edge_an_idle_hour_refills_only_to_the_burst() -> Result<(), TestError> {
        let b = AskBudgets::default();
        let start = Instant::now();
        drain(&b, "e", start);
        let t = later(start, Duration::from_secs(3600))?;
        assert_eq!(b.available("e", t), ASK_BURST, "never more than the burst");
        Ok(())
    }

    #[test]
    fn edge_the_ask_budget_is_not_reconciliation_s() {
        // The same burst, a faster refill: reconciliation refills 33 an hour,
        // agents 33 a minute, and neither instance is the other's.
        assert_eq!(ASK_BURST, DEFAULT_BUDGET, "both bursts are 66 transactions");
        assert_eq!(
            ASK_REFILL.tokens,
            crate::relay::budget::DEFAULT_REFILL.tokens,
            "both refill 33 tokens at a time"
        );
        assert_eq!(
            ASK_REFILL.per * 60,
            crate::relay::budget::DEFAULT_REFILL.per,
            "agents refill per minute, reconciliation per hour"
        );
        let mut reconcile = TransactionBudget::new(
            DEFAULT_BUDGET,
            Some(crate::relay::budget::DEFAULT_REFILL),
            Instant::now(),
        );
        let asks = AskBudgets::default();
        let now = Instant::now();
        drain(&asks, "e", now);
        assert!(reconcile.try_spend(now), "agents spent none of it");
        assert_eq!(
            reconcile.available(now),
            DEFAULT_BUDGET - 1,
            "only reconciliation's own spend left it"
        );
    }

    #[test]
    fn edge_the_snapshot_spends_at_its_own_instant() -> Result<(), TestError> {
        let budgets = AskBudgets::default();
        let start = Instant::now();
        drain(&budgets, "e", start);
        let ask = AskBudget {
            budgets: &budgets,
            now: later(start, Duration::from_secs(60))?,
        };
        assert!(
            ask.spend("e").is_ok(),
            "a minute later by the snapshot's clock"
        );
        Ok(())
    }
}
