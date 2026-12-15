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
//! max_tracked_peers` value the per-peer rate limits use. Only failed logins
//! add an address, so a client that always logs in correctly is never
//! tracked. A new address that finds the map full first drops the addresses
//! past [`FORGET_AFTER`]. When none has lapsed, the new address is counted in
//! one shared overflow count instead, and so is every other address the map
//! does not hold: while that count is locked out, so are they.
//!
//! The map never drops an address whose count still runs. Dropping the
//! oldest one handed it a fresh set of free failures, so an attacker with one
//! address more than the map holds could cycle through them and guess at full
//! speed, locked out by nothing.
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
    /// The lockout fell on the shared overflow count, so it holds every
    /// address the map does not, not only `peer`.
    pub shared: bool,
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
    /// The counts, behind one lock so the map and the overflow count change
    /// together.
    counts: parking_lot::Mutex<Counts>,
    /// The most addresses the map may hold; at least one.
    max_tracked_peers: usize,
}

/// What [`LoginThrottle`] holds behind its lock.
#[derive(Debug, Default)]
struct Counts {
    /// Strikes by address, as [`peer_key`] reduces it.
    peers: HashMap<IpAddr, Strikes>,
    /// The one count shared by every address `peers` has no room for.
    overflow: Option<Strikes>,
}

impl Strikes {
    /// A count with no failure yet, as of `now`.
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            last_failure: now,
            locked_until: None,
        }
    }

    /// Count one failure at `now`: start over first if the count lapsed.
    /// Returns the failures so far and the lockout this one starts, if any.
    fn record(&mut self, now: Instant) -> (u32, Option<Duration>) {
        if self.lapsed(now) {
            self.failures = 0;
            self.locked_until = None;
        }
        self.failures = self.failures.saturating_add(1);
        self.last_failure = now;
        let Some(duration) = lockout_for(self.failures) else {
            return (self.failures, None);
        };
        self.locked_until = Some(now + duration);
        (self.failures, Some(duration))
    }

    /// How much longer this count is locked out at `now`, if it is.
    fn locked_for(&self, now: Instant) -> Option<Duration> {
        let until = self.locked_until?;
        (until > now).then(|| until - now)
    }
}

impl LoginThrottle {
    /// A throttle that tracks at most `max_tracked_peers` addresses (`0`
    /// counts as one).
    #[must_use]
    pub fn new(max_tracked_peers: usize) -> Self {
        Self {
            counts: parking_lot::Mutex::new(Counts::default()),
            max_tracked_peers: max_tracked_peers.max(1),
        }
    }

    /// How much longer `ip` is locked out at `now`, or `None` when it may
    /// try a credential. An address the map does not hold answers to the
    /// shared overflow count.
    #[must_use]
    pub fn locked_for(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let counts = self.counts.lock();
        counts
            .peers
            .get(&peer_key(ip))
            .or(counts.overflow.as_ref())?
            .locked_for(now)
    }

    /// Count a failed login from `ip` at `now`.
    ///
    /// Returns the lockout this failure starts, or `None` while the address
    /// still has free failures.
    ///
    /// # Side effects
    ///
    /// Adds or updates the address's entry. When the map is full it drops
    /// the lapsed entries; when none has lapsed, the failure counts against
    /// the shared overflow count instead.
    pub fn record_failure(&self, ip: IpAddr, now: Instant) -> Option<Lockout> {
        let key = peer_key(ip);
        let mut counts = self.counts.lock();
        let Counts { peers, overflow } = &mut *counts;
        if !peers.contains_key(&key) && peers.len() >= self.max_tracked_peers {
            peers.retain(|_, s| !s.lapsed(now));
        }
        let (strikes, shared) = if peers.contains_key(&key) || peers.len() < self.max_tracked_peers
        {
            (peers.entry(key).or_insert_with(|| Strikes::new(now)), false)
        } else {
            (overflow.get_or_insert_with(|| Strikes::new(now)), true)
        };
        let (failures, duration) = strikes.record(now);
        Some(Lockout {
            peer: key,
            shared,
            failures,
            duration: duration?,
        })
    }

    /// Clear `ip`'s count after a good login.
    ///
    /// # Side effects
    ///
    /// Removes the address's entry, if it has one. The shared overflow count
    /// stays: one good login does not vouch for the other addresses in it.
    pub fn record_success(&self, ip: IpAddr) {
        self.counts.lock().peers.remove(&peer_key(ip));
    }

    /// How many addresses the throttle holds, for asserting the memory
    /// bound.
    #[cfg(test)]
    #[must_use]
    pub fn tracked_peers(&self) -> usize {
        self.counts.lock().peers.len()
    }
}

/// The lockout failed login number `failures` starts: none for the first
/// [`FREE_FAILURES`], then [`lockout_after`].
fn lockout_for(failures: u32) -> Option<Duration> {
    failures.checked_sub(FREE_FAILURES + 1).map(lockout_after)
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

/// Kani proofs: the lockout arithmetic for every failure count, and the
/// address reduction for every address. Run with `cargo kani --lib
/// --features mcp-http`; see docs/internals/testing.md.
#[cfg(kani)]
mod proofs {
    use std::net::Ipv4Addr;

    use super::{
        Duration, FIRST_LOCKOUT, FREE_FAILURES, IpAddr, Ipv6Addr, MAX_LOCKOUT, lockout_after,
        lockout_for, peer_key,
    };

    /// For every failure count a `u32` holds: the first [`FREE_FAILURES`]
    /// start no lockout, every later one does, and the lockout is
    /// [`FIRST_LOCKOUT`] doubled once per failure past the first locked one,
    /// never under [`FIRST_LOCKOUT`] and never over [`MAX_LOCKOUT`]. Nothing
    /// overflows or panics, at `u32::MAX` failures as well.
    #[kani::proof]
    #[kani::unwind(7)]
    fn lockout_is_free_then_doubles_to_the_cap() {
        let failures: u32 = kani::any();
        let Some(lockout) = lockout_for(failures) else {
            assert!(
                failures <= FREE_FAILURES,
                "a count past the free failures started no lockout"
            );
            return;
        };
        assert!(failures > FREE_FAILURES, "a free failure started a lockout");
        assert!(
            lockout >= FIRST_LOCKOUT,
            "a lockout is shorter than the first one"
        );
        assert!(lockout <= MAX_LOCKOUT, "a lockout passes the cap");
        let over = failures - FREE_FAILURES - 1;
        // 2^8 s = 256 s is the last doubling under MAX_LOCKOUT's 300 s.
        if over <= 8 {
            assert!(
                lockout == Duration::from_secs(1 << over),
                "the lockout is not the first one doubled once per later failure"
            );
        } else {
            assert!(
                lockout == MAX_LOCKOUT,
                "a lockout past the last doubling is not the cap"
            );
        }
    }

    /// One more failure never shortens the lockout: for every pair of
    /// doubling counts, the later one's lockout is at least the earlier
    /// one's.
    #[kani::proof]
    #[kani::unwind(7)]
    fn lockout_never_shrinks() {
        let earlier: u32 = kani::any();
        let later: u32 = kani::any();
        kani::assume(earlier <= later);
        assert!(
            lockout_after(earlier) <= lockout_after(later),
            "one more failure shortened the lockout"
        );
    }

    /// For every pair of IPv6 addresses that are not IPv4-mapped: they share
    /// one count exactly when they share a `/64`, and the key is that `/64`'s
    /// network address.
    #[kani::proof]
    #[kani::unwind(17)]
    fn ipv6_addresses_share_a_count_exactly_within_a_64() {
        let a = Ipv6Addr::from_bits(kani::any());
        let b = Ipv6Addr::from_bits(kani::any());
        kani::assume(a.to_ipv4_mapped().is_none() && b.to_ipv4_mapped().is_none());
        let same_64 = a.to_bits() >> 64 == b.to_bits() >> 64;
        let (key_a, key_b) = (peer_key(IpAddr::V6(a)), peer_key(IpAddr::V6(b)));
        assert!(
            (key_a == key_b) == same_64,
            "two addresses share a count without sharing a /64, or the reverse"
        );
        assert!(
            key_a == IpAddr::V6(Ipv6Addr::from_bits(a.to_bits() >> 64 << 64)),
            "the key is not the network address of the /64"
        );
    }

    /// For every IPv4 address: it and its IPv4-mapped IPv6 form are counted
    /// as the same IPv4 address, so a client cannot double its free failures
    /// by reaching a dual-stack listener both ways.
    #[kani::proof]
    #[kani::unwind(17)]
    fn an_ipv4_mapped_address_counts_as_its_ipv4_address() {
        let v4 = Ipv4Addr::from_bits(kani::any());
        let key = peer_key(IpAddr::V4(v4));
        assert!(key == IpAddr::V4(v4), "an IPv4 address is not its own key");
        assert!(
            peer_key(IpAddr::V6(v4.to_ipv6_mapped())) == key,
            "the IPv4-mapped form has a count of its own"
        );
    }

    /// Reducing an address twice gives what reducing it once gives, for
    /// every address: a key read back out of the map finds its own entry.
    #[kani::proof]
    #[kani::unwind(17)]
    fn the_key_of_a_key_is_itself() {
        let ip = if kani::any() {
            IpAddr::V4(Ipv4Addr::from_bits(kani::any()))
        } else {
            IpAddr::V6(Ipv6Addr::from_bits(kani::any()))
        };
        let key = peer_key(ip);
        assert!(peer_key(key) == key, "reducing a key changed it");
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

    /// A full map keeps every count that still runs: an address locked out
    /// stays locked out however many new addresses fail after it, and the
    /// new ones are counted in the shared overflow count.
    #[test]
    fn a_full_map_never_drops_a_running_count() -> Result<(), TestError> {
        let t = LoginThrottle::new(2);
        let now = Instant::now();
        fail(&t, v4(1), now, FREE_FAILURES + 1);
        t.record_failure(v4(2), now);
        for last in 3..=20 {
            t.record_failure(v4(last), now);
        }
        assert_eq!(t.tracked_peers(), 2, "the map stays at its bound");
        assert!(
            t.locked_for(v4(1), now).is_some(),
            "the locked-out address was not dropped to make room"
        );
        assert_eq!(
            fail(&t, v4(2), now, FREE_FAILURES - 1),
            None,
            "v4(2) kept its earlier failure: nine more use up its free ones"
        );
        assert!(
            t.record_failure(v4(2), now).is_some(),
            "and the tenth locks it"
        );
        let shared = t
            .record_failure(v4(21), now)
            .ok_or("18 overflow failures already passed the free ones")?;
        assert!(shared.shared, "the lockout falls on the overflow count");
        assert!(
            t.locked_for(v4(99), now).is_some(),
            "an address the map does not hold answers to the overflow count"
        );
        Ok(())
    }

    /// Cycling through one address more than the map holds gains nothing:
    /// guesses past the free ones are refused, as they are from one address.
    #[test]
    fn cycling_addresses_past_the_bound_still_locks_out() {
        let t = LoginThrottle::new(2);
        let now = Instant::now();
        let mut tested = 0;
        for _ in 0..10 {
            for last in 1..=3 {
                for _ in 0..FREE_FAILURES {
                    if t.locked_for(v4(last), now).is_none() {
                        tested += 1;
                        t.record_failure(v4(last), now);
                    }
                }
            }
        }
        // Two tracked addresses and the overflow count each get the free
        // failures and one more that starts the lockout; nothing else.
        assert!(
            tested <= 3 * (FREE_FAILURES + 1),
            "{tested} guesses reached the credential check"
        );
    }

    /// A lapsed entry still makes room: once an address has gone quiet for
    /// `FORGET_AFTER`, a new address is tracked on its own again.
    #[test]
    fn a_lapsed_entry_makes_room_for_a_new_address() {
        let t = LoginThrottle::new(1);
        let now = Instant::now();
        t.record_failure(v4(1), now);
        let later = now + FORGET_AFTER;
        fail(&t, v4(2), later, FREE_FAILURES + 1);
        assert!(t.locked_for(v4(2), later).is_some(), "v4(2) is locked out");
        assert_eq!(
            t.locked_for(v4(3), later),
            None,
            "on its own entry, not the overflow count"
        );
    }
}
