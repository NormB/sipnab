// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Lockout for repeated failed bearer logins on the HTTP MCP transport.
//!
//! The MCP per-peer rate limit counts tool calls, and it counts them after
//! the bearer guard has admitted the request. A request whose token fails
//! never reaches it, so before this module a client could guess a short
//! static `--mcp-token` as fast as the server answered `401`s.
//!
//! # The rule
//!
//! Each client address gets [`FREE_FAILURES`] failed logins. The next one
//! locks the address out for [`FIRST_LOCKOUT`], and every failure after that
//! doubles the lockout, up to [`MAX_LOCKOUT`]. While an address is locked out
//! the guard answers `429` without reading the credential, so a locked-out
//! client cannot test a guess, right or wrong. A good login clears the
//! address's count. An address with no failure for [`FORGET_AFTER`] starts
//! over.
//!
//! A request with no credential at all is not a failure: an MCP client asks
//! once without one to discover how to authenticate (RFC 9728), and that is
//! not a guess.
//!
//! # Addresses
//!
//! An IPv4-mapped IPv6 address counts as its IPv4 address. An IPv6 address
//! counts as its `/64`: one host usually holds a whole `/64`, and counting
//! each address separately would give it 2^64 sets of free guesses. Clients
//! behind one NAT or reverse proxy share one address and so one count.
//!
//! # Memory
//!
//! The map holds at most `max_tracked_peers` addresses, the `[limits]
//! max_tracked_peers` value the per-peer rate limits use. A new address that
//! finds the map full first drops the addresses past [`FORGET_AFTER`], then
//! the one whose last failure is oldest. Only failed logins add an address,
//! so a client that always logs in correctly is never tracked.
//!
//! The clock belongs to the caller, as in [`crate::rate_limit`]: every method
//! takes `now`, so the tests step through a lockout without sleeping.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Failed logins an address may make before its first lockout.
///
/// Room for an operator who mistypes a token a few times, or a client
/// retrying with a stale one, without locking it out.
pub const FREE_FAILURES: u32 = 10;

/// The first lockout, after failure number `FREE_FAILURES + 1`.
pub const FIRST_LOCKOUT: Duration = Duration::from_secs(1);

/// The longest lockout. Past it, an address can still make one guess per
/// `MAX_LOCKOUT`, about 288 a day.
///
/// Five minutes rather than hours because the lockout also falls on every
/// client that shares the address (a NAT, a reverse proxy), and those clients
/// hold good tokens.
pub const MAX_LOCKOUT: Duration = Duration::from_secs(300);

/// How long an address must go without a failed login before its count
/// starts over.
pub const FORGET_AFTER: Duration = Duration::from_secs(900);

/// A lockout [`LoginThrottle::record_failure`] just started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lockout {
    /// The address as the throttle counts it: IPv4, or an IPv6 `/64`
    /// network address.
    pub peer: IpAddr,
    /// Failed logins from the address since its count last started over.
    pub failures: u32,
    /// How long the address is locked out.
    pub duration: Duration,
}

/// What the throttle knows about one address.
#[derive(Debug, Clone, Copy)]
struct Strikes {
    /// Failed logins since the count last started over.
    failures: u32,
    /// When the last of them happened.
    last_failure: Instant,
    /// When the current lockout ends, if the address has had one.
    locked_until: Option<Instant>,
}

impl Strikes {
    /// Whether the count has lapsed at `now`: no failure for
    /// [`FORGET_AFTER`] and no lockout still running.
    fn lapsed(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_failure) >= FORGET_AFTER
            && self.locked_until.is_none_or(|until| until <= now)
    }
}

/// Per-address count of failed bearer logins, with lockout.
///
/// Shared by every connection of one HTTP MCP server, behind one mutex.
#[derive(Debug)]
pub struct LoginThrottle {
    /// Strikes by address, as [`peer_key`] reduces it.
    peers: parking_lot::Mutex<HashMap<IpAddr, Strikes>>,
    /// The most addresses `peers` may hold; at least one.
    max_tracked_peers: usize,
}

impl LoginThrottle {
    /// A throttle that tracks at most `max_tracked_peers` addresses (`0`
    /// counts as one).
    #[must_use]
    pub fn new(max_tracked_peers: usize) -> Self {
        Self {
            peers: parking_lot::Mutex::new(HashMap::new()),
            max_tracked_peers: max_tracked_peers.max(1),
        }
    }

    /// How much longer `ip` is locked out at `now`, or `None` when it may
    /// try a credential.
    #[must_use]
    pub fn locked_for(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let peers = self.peers.lock();
        let until = peers.get(&peer_key(ip))?.locked_until?;
        (until > now).then(|| until - now)
    }

    /// Count a failed login from `ip` at `now`.
    ///
    /// Returns the lockout this failure starts, or `None` while the address
    /// still has free failures.
    ///
    /// # Side effects
    ///
    /// Adds or updates the address's entry; when the map is full, drops a
    /// lapsed entry or, failing that, the one whose last failure is oldest.
    pub fn record_failure(&self, ip: IpAddr, now: Instant) -> Option<Lockout> {
        let key = peer_key(ip);
        let mut peers = self.peers.lock();
        if !peers.contains_key(&key) && peers.len() >= self.max_tracked_peers {
            peers.retain(|_, s| !s.lapsed(now));
            if peers.len() >= self.max_tracked_peers {
                let oldest = peers
                    .iter()
                    .min_by_key(|(_, s)| s.last_failure)
                    .map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    peers.remove(&oldest);
                }
            }
        }
        let strikes = peers.entry(key).or_insert(Strikes {
            failures: 0,
            last_failure: now,
            locked_until: None,
        });
        if strikes.lapsed(now) {
            strikes.failures = 0;
            strikes.locked_until = None;
        }
        strikes.failures = strikes.failures.saturating_add(1);
        strikes.last_failure = now;
        let over = strikes.failures.checked_sub(FREE_FAILURES + 1)?;
        let duration = lockout_after(over);
        strikes.locked_until = Some(now + duration);
        Some(Lockout {
            peer: key,
            failures: strikes.failures,
            duration,
        })
    }

    /// Clear `ip`'s count after a good login.
    ///
    /// # Side effects
    ///
    /// Removes the address's entry, if it has one.
    pub fn record_success(&self, ip: IpAddr) {
        self.peers.lock().remove(&peer_key(ip));
    }

    /// How many addresses the throttle holds, for asserting the memory
    /// bound.
    #[cfg(test)]
    #[must_use]
    pub fn tracked_peers(&self) -> usize {
        self.peers.lock().len()
    }
}

/// The lockout for the failure `over` places past the first locked one:
/// [`FIRST_LOCKOUT`] doubled `over` times, at most [`MAX_LOCKOUT`].
fn lockout_after(over: u32) -> Duration {
    FIRST_LOCKOUT
        .checked_mul(2u32.checked_pow(over).unwrap_or(u32::MAX))
        .map_or(MAX_LOCKOUT, |d| d.min(MAX_LOCKOUT))
}

/// The address the throttle counts `ip` under: an IPv4-mapped address as
/// IPv4, any other IPv6 address as its `/64` network address.
fn peer_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
    }
}

/// The lockout rule, stepped through with a caller-supplied clock.
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// An IPv4 test address.
    fn v4(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    /// Fail `n` times from `ip` at `now`, returning the last answer.
    fn fail(t: &LoginThrottle, ip: IpAddr, now: Instant, n: u32) -> Option<Lockout> {
        let mut last = None;
        for _ in 0..n {
            last = t.record_failure(ip, now);
        }
        last
    }

    /// The free failures lock nothing; the next one locks the address for
    /// `FIRST_LOCKOUT`, and only that address.
    #[test]
    fn the_failure_after_the_free_ones_locks_the_address_out() -> Result<(), TestError> {
        let t = LoginThrottle::new(16);
        let now = Instant::now();
        assert_eq!(
            fail(&t, v4(1), now, FREE_FAILURES),
            None,
            "free failures start no lockout"
        );
        assert_eq!(t.locked_for(v4(1), now), None, "free failures lock nothing");
        let lock = t
            .record_failure(v4(1), now)
            .ok_or("the first failure past the free ones locks")?;
        assert_eq!(lock.duration, FIRST_LOCKOUT, "the first lockout");
        assert_eq!(lock.failures, FREE_FAILURES + 1, "failures so far");
        assert_eq!(
            t.locked_for(v4(1), now),
            Some(FIRST_LOCKOUT),
            "the whole first lockout remains"
        );
        assert_eq!(t.locked_for(v4(2), now), None, "another address is free");
        assert_eq!(
            t.locked_for(v4(1), now + FIRST_LOCKOUT),
            None,
            "the lockout ends on time"
        );
        Ok(())
    }

    /// Each failure after a lockout doubles the next one, up to the cap.
    #[test]
    fn lockouts_double_up_to_the_cap() {
        let t = LoginThrottle::new(16);
        let mut now = Instant::now();
        fail(&t, v4(1), now, FREE_FAILURES);
        let mut seen = Vec::new();
        for _ in 0..12 {
            if let Some(lock) = t.record_failure(v4(1), now) {
                seen.push(lock.duration.as_secs());
                now += lock.duration;
            }
        }
        assert_eq!(
            seen,
            [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300],
            "doubling from FIRST_LOCKOUT, capped at MAX_LOCKOUT"
        );
    }

    /// A good login clears the count, so the next failure is a free one.
    #[test]
    fn a_good_login_clears_the_count() {
        let t = LoginThrottle::new(16);
        let now = Instant::now();
        fail(&t, v4(1), now, FREE_FAILURES);
        t.record_success(v4(1));
        assert_eq!(
            t.record_failure(v4(1), now),
            None,
            "after a good login the next failure is free"
        );
        assert_eq!(t.tracked_peers(), 1, "the address is tracked again");
    }

    /// A count with no failure for `FORGET_AFTER` starts over.
    #[test]
    fn a_quiet_address_starts_over() {
        let t = LoginThrottle::new(16);
        let now = Instant::now();
        fail(&t, v4(1), now, FREE_FAILURES);
        let later = now + FORGET_AFTER;
        assert_eq!(
            fail(&t, v4(1), later, FREE_FAILURES),
            None,
            "a lapsed count gives the free failures again"
        );
    }

    /// Every address in one IPv6 /64 shares a count, and an IPv4-mapped
    /// address shares its IPv4 address's count.
    #[test]
    fn a_v6_slash_64_and_a_mapped_v4_share_one_count() -> Result<(), TestError> {
        let t = LoginThrottle::new(16);
        let now = Instant::now();
        for host in 0..=u16::try_from(FREE_FAILURES)? {
            t.record_failure(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, host)),
                now,
            );
        }
        let other_host = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 9, 9, 9, 9));
        assert!(t.locked_for(other_host, now).is_some(), "same /64");
        let other_net = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 1));
        assert_eq!(t.locked_for(other_net, now), None, "another /64");

        fail(&t, v4(7), now, FREE_FAILURES + 1);
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped());
        assert!(
            t.locked_for(mapped, now).is_some(),
            "a mapped address is its IPv4 address"
        );
        Ok(())
    }

    /// A full map makes room by dropping the oldest entry, never by
    /// refusing to count the new address.
    #[test]
    fn a_full_map_drops_the_oldest_entry() {
        let t = LoginThrottle::new(2);
        let now = Instant::now();
        t.record_failure(v4(1), now);
        t.record_failure(v4(2), now + Duration::from_secs(1));
        fail(&t, v4(3), now + Duration::from_secs(2), FREE_FAILURES + 1);
        assert_eq!(t.tracked_peers(), 2, "the map stays at its bound");
        assert!(
            t.locked_for(v4(3), now + Duration::from_secs(2)).is_some(),
            "the new address was counted"
        );
        // v4(1), the oldest, went; v4(2) kept its one failure, so nine more
        // use up its free ones and the tenth locks it.
        let at = now + Duration::from_secs(2);
        assert_eq!(
            fail(&t, v4(2), at, FREE_FAILURES - 1),
            None,
            "v4(2) still has free failures"
        );
        assert!(
            t.record_failure(v4(2), at).is_some(),
            "v4(2) kept its earlier failure"
        );
    }
}
