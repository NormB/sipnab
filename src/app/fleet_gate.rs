// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The fleet center's front door: what a request passes before any route
//! reads its body.
//!
//! In order, for every route the center serves:
//!
//! 1. **In flight.** At most [`MAX_IN_FLIGHT`] requests are handled at
//!    once; past that the answer is `503` with `Retry-After`. A member's
//!    check-in for asks ([`ASKS_PATH`]) gives its place back once its token
//!    passes step 3: it waits up to a minute, and the relay holds at most
//!    two of them a member.
//! 2. **Before login.** Requests are counted per network ([`network_of`]:
//!    the address for IPv4, the `/64` for IPv6) against
//!    `--rate-limit-per-peer`. The table of networks holds
//!    [`MAX_TRACKED`] of them and drops the one heard from longest ago to
//!    take a new one, so a flood from many addresses cannot fill it and
//!    lock a member out: the flood only forgets its own counts, and each of
//!    its requests still ends at step 3.
//! 3. **The token.** A request without a token the verifier accepts gets
//!    `401` here, before its body is read; the ingest and the check-in
//!    take a `fleet-report` token only. A route still checks the scope it
//!    needs.
//! 4. **After login.** Requests are counted per token id against
//!    `--rate-limit-per-peer`: one token cannot spend its allowance from
//!    many addresses. With `--tls-bind-token-to-cert`, a member's
//!    request (its ingest, its check-in for asks and its answers) whose
//!    verified client certificate does not name the token's id gets `403`
//!    ([`CertBinding`]); a `fleet-admin` token always needs that binding.
//!    A token of the audience `api`, minted before the audience `fleet`,
//!    is taken for this release and warned of once per id.
//! 5. **A member's budget** ([`Budgets`]): the ingest of a member that
//!    spent [`MEMBER_BYTES_PER_SEC`] bytes or [`MEMBER_RECORDS_PER_SEC`]
//!    records a second, over [`MEMBER_WINDOW`], is answered `503` with
//!    `Retry-After` until the window ends, before its body is read.
//!
//! Requests' headers are bounded in time by the server
//! ([`HEADER_READ_TIMEOUT`]); the ingest bounds the time its body takes
//! ([`BODY_READ_TIMEOUT`]).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::lru::LruMap;
use crate::output::api::Problem;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;

/// The most requests the center handles at once.
pub const MAX_IN_FLIGHT: usize = 256;

/// How long a connection may take to send a request's line and headers,
/// and may stay idle between requests.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the ingest waits for a request's body: a member sends at most
/// 2 MiB in one delivery.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The most networks, and the most token ids, the counts of one window
/// hold. Past it the one heard from longest ago is forgotten.
pub const MAX_TRACKED: usize = 4096;

/// The window a member's budget is counted over.
pub const MEMBER_WINDOW: Duration = Duration::from_secs(10);

/// The bytes of ingest bodies one member may send a second, counted over
/// [`MEMBER_WINDOW`]: twice the most a member sends in one delivery.
pub const MEMBER_BYTES_PER_SEC: u64 = 4 * 1024 * 1024;

/// The records one member may send a second, counted over
/// [`MEMBER_WINDOW`].
pub const MEMBER_RECORDS_PER_SEC: u64 = 2000;

/// The ingest route, which takes a `fleet-report` token only.
pub const INGEST_PATH: &str = "/v1/fleet/ingest";

/// A member's check-in for relayed asks, a long poll that takes a
/// `fleet-report` token only.
pub const ASKS_PATH: &str = "/v1/fleet/asks";

/// The network a request is counted against before login: the address
/// for IPv4 (an IPv4-mapped IPv6 address included), its `/64` for IPv6,
/// the block one host is commonly given.
#[must_use]
pub fn network_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut segments = v6.segments();
            segments[4..].fill(0);
            IpAddr::V6(segments.into())
        }
    }
}

/// Requests per key in fixed windows of one second, over a table of at
/// most [`MAX_TRACKED`] keys that forgets the key heard from longest ago
/// to take a new one: a full table never refuses a key.
pub struct Window<K> {
    /// The most requests per key and window; `0` counts nothing.
    per_window: u64,
    /// When the current window started.
    start: Instant,
    /// The number of the current window.
    epoch: u64,
    /// Per key, the window its count is of and the count.
    counts: LruMap<K, (u64, u64)>,
}

impl<K: Eq + std::hash::Hash + Clone> Window<K> {
    /// A window of `per_window` requests per key a second, starting at
    /// `now`, holding at most `capacity` keys.
    #[must_use]
    pub fn new(per_window: u32, capacity: usize, now: Instant) -> Self {
        Self {
            per_window: u64::from(per_window),
            start: now,
            epoch: 0,
            counts: LruMap::new(capacity.max(1)),
        }
    }

    /// Count a request of `key` at `now`; `false` when it is past the
    /// allowance of its window.
    pub fn check(&mut self, key: K, now: Instant) -> bool {
        if self.per_window == 0 {
            return true;
        }
        if now.saturating_duration_since(self.start) >= crate::rate_limit::WINDOW {
            self.start = now;
            self.epoch += 1;
        }
        let epoch = self.epoch;
        let count = self.counts.get_or_insert_with(key, || (epoch, 0));
        if count.0 != epoch {
            *count = (epoch, 0);
        }
        count.1 += 1;
        count.1 <= self.per_window
    }

    /// How many keys the table holds.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.counts.len()
    }
}

/// What one member spent in one window of [`MEMBER_WINDOW`].
#[derive(Debug, Clone, Copy)]
struct Spent {
    /// The window.
    epoch: u64,
    /// The bytes of its ingest bodies.
    bytes: u64,
    /// Its records.
    records: u64,
}

/// Each member's budget of bytes and records ([`MEMBER_BYTES_PER_SEC`],
/// [`MEMBER_RECORDS_PER_SEC`]), counted in fixed windows of
/// [`MEMBER_WINDOW`] per token id.
pub struct Budgets {
    /// The bytes of one window.
    bytes: u64,
    /// The records of one window.
    records: u64,
    /// When the current window started.
    start: Instant,
    /// The number of the current window.
    epoch: u64,
    /// Per member, what it spent.
    spent: LruMap<String, Spent>,
}

impl Budgets {
    /// The budgets of [`MEMBER_BYTES_PER_SEC`] and
    /// [`MEMBER_RECORDS_PER_SEC`], starting at `now`.
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self::with(MEMBER_BYTES_PER_SEC, MEMBER_RECORDS_PER_SEC, now)
    }

    /// Budgets of `bytes_per_sec` and `records_per_sec`, starting at `now`.
    #[must_use]
    pub fn with(bytes_per_sec: u64, records_per_sec: u64, now: Instant) -> Self {
        let secs = MEMBER_WINDOW.as_secs();
        Self {
            bytes: bytes_per_sec.saturating_mul(secs),
            records: records_per_sec.saturating_mul(secs),
            start: now,
            epoch: 0,
            spent: LruMap::new(MAX_TRACKED),
        }
    }

    /// Move to the window `now` is in.
    fn roll(&mut self, now: Instant) {
        let since = now.saturating_duration_since(self.start);
        if since >= MEMBER_WINDOW {
            let windows = since.as_secs() / MEMBER_WINDOW.as_secs();
            self.epoch += windows;
            self.start += MEMBER_WINDOW * u32::try_from(windows).unwrap_or(u32::MAX);
        }
    }

    /// The seconds left of the window at `now`, at least one.
    fn left(&self, now: Instant) -> u64 {
        MEMBER_WINDOW
            .saturating_sub(now.saturating_duration_since(self.start))
            .as_secs()
            .max(1)
    }

    /// What `member` spent in the window of `now`.
    fn spent(&mut self, member: &str, now: Instant) -> Spent {
        self.roll(now);
        let epoch = self.epoch;
        match self.spent.get_mut(member) {
            Some(spent) if spent.epoch == epoch => *spent,
            _ => Spent {
                epoch,
                bytes: 0,
                records: 0,
            },
        }
    }

    /// `None` while `member` has budget left at `now`; else the seconds
    /// until its window ends.
    pub fn exhausted(&mut self, member: &str, now: Instant) -> Option<u64> {
        let spent = self.spent(member, now);
        (spent.bytes >= self.bytes || spent.records >= self.records).then(|| self.left(now))
    }

    /// Spend `bytes` and `records` of `member`'s budget at `now`. A batch
    /// that would go past the budget is refused and not counted, with the
    /// seconds until the window ends; the first batch of a window is always
    /// taken, so a budget never refuses every batch.
    ///
    /// # Errors
    ///
    /// The seconds to wait.
    pub fn spend(
        &mut self,
        member: &str,
        bytes: u64,
        records: u64,
        now: Instant,
    ) -> Result<(), u64> {
        let mut spent = self.spent(member, now);
        let first = spent.bytes == 0 && spent.records == 0;
        let over = spent.bytes.saturating_add(bytes) > self.bytes
            || spent.records.saturating_add(records) > self.records;
        if over && !first {
            return Err(self.left(now));
        }
        spent.bytes = spent.bytes.saturating_add(bytes);
        spent.records = spent.records.saturating_add(records);
        self.spent.insert(member.to_string(), spent);
        Ok(())
    }
}

pub use crate::config::CertBinding;

/// Whether `client`'s certificate names `id` the way `binding` says.
#[must_use]
pub(crate) fn binds(
    binding: CertBinding,
    client: &crate::tls_listener::ClientIdentity,
    id: &str,
) -> bool {
    match binding {
        CertBinding::SanUri => client
            .uris
            .iter()
            .any(|uri| uri.trim_end_matches('/').rsplit('/').next() == Some(id)),
        CertBinding::SanDns => client
            .dns_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(id)),
        CertBinding::Cn => client
            .subject
            .split(',')
            .filter_map(|rdn| rdn.trim().strip_prefix("CN="))
            .any(|cn| cn == id),
    }
}

/// The `403` of a request whose certificate does not name its token's id,
/// or that holds no verified certificate.
fn not_bound(binding: Option<CertBinding>, id: &str) -> Problem {
    Problem::detailed(
        StatusCode::FORBIDDEN,
        match binding {
            Some(binding) => format!(
                "the client certificate does not name the token's id '{id}' \
                 (--tls-bind-token-to-cert {}): use the certificate issued to it",
                binding.name()
            ),
            None => format!(
                "a {} token is taken only when the center binds tokens to certificates \
                 (--tls-bind-token-to-cert)",
                crate::auth::SCOPE_FLEET_ADMIN
            ),
        },
    )
}

/// The front door of one center ([`front`]).
pub struct Gate {
    /// The center's token verifier.
    verifier: Arc<crate::auth::TokenVerifier>,
    /// One permit per request in flight.
    in_flight: Arc<tokio::sync::Semaphore>,
    /// Requests per network, before login.
    before_login: parking_lot::Mutex<Window<IpAddr>>,
    /// Requests per token id, after login.
    by_token: parking_lot::Mutex<Window<String>>,
    /// Each member's budget.
    pub(crate) budgets: parking_lot::Mutex<Budgets>,
    /// `--tls-bind-token-to-cert`.
    binding: Option<CertBinding>,
    /// The token ids a token of a legacy audience was warned of, so each is
    /// warned of once.
    warned: parking_lot::Mutex<LruMap<String, ()>>,
}

impl Gate {
    /// The front door of a center whose tokens `verifier` checks, counting
    /// `per_sec` requests a second per network and per token id (`0`:
    /// none), and binding tokens to certificates as `binding` says.
    #[must_use]
    pub fn new(
        verifier: Arc<crate::auth::TokenVerifier>,
        per_sec: u32,
        binding: Option<CertBinding>,
    ) -> Self {
        let now = Instant::now();
        Self {
            verifier,
            in_flight: Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT)),
            before_login: parking_lot::Mutex::new(Window::new(per_sec, MAX_TRACKED, now)),
            by_token: parking_lot::Mutex::new(Window::new(per_sec, MAX_TRACKED, now)),
            budgets: parking_lot::Mutex::new(Budgets::new(now)),
            binding,
            warned: parking_lot::Mutex::new(LruMap::new(MAX_TRACKED)),
        }
    }

    /// The permits of requests in flight, for a test that holds them.
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.in_flight)
    }

    /// How many networks the count before login holds.
    #[cfg(test)]
    pub(crate) fn networks(&self) -> usize {
        self.before_login.lock().tracked()
    }
}

/// The front door as a route layer: the steps of the module's doc, then the
/// route, with the accepted token as a request extension.
pub async fn front(
    axum::extract::State(gate): axum::extract::State<Arc<Gate>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let Ok(permit) = Arc::clone(&gate.in_flight).try_acquire_owned() else {
        return Problem::detailed(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("the center is answering {MAX_IN_FLIGHT} requests; try again"),
        )
        .retry_after(1)
        .into_response();
    };
    let now = Instant::now();
    if !gate.before_login.lock().check(network_of(peer.ip()), now) {
        return Problem::new(StatusCode::SERVICE_UNAVAILABLE).into_response();
    }
    let ingest = request.uri().path() == INGEST_PATH;
    let check_in = request.uri().path() == ASKS_PATH;
    let token =
        crate::output::api::bearer_claims(&gate.verifier, request.headers()).filter(|token| {
            !(ingest || check_in)
                || crate::auth::scope_satisfies(&token.scope, crate::auth::SCOPE_FLEET_REPORT)
        });
    let Some(token) = token else {
        return Problem::new(StatusCode::UNAUTHORIZED).into_response();
    };
    let id = token.id.clone().unwrap_or_default();
    if !gate.by_token.lock().check(id.clone(), now) {
        return Problem::new(StatusCode::SERVICE_UNAVAILABLE).into_response();
    }
    let admin = token.scope == crate::auth::SCOPE_FLEET_ADMIN;
    // Whatever route it asks: a member's relayed asks and answers are its
    // own as much as its records are.
    if admin || token.scope == crate::auth::SCOPE_FLEET_REPORT {
        let bound = match gate.binding {
            Some(binding) => request
                .extensions()
                .get::<crate::tls_listener::ClientIdentity>()
                .is_some_and(|client| binds(binding, client, &id)),
            None => !admin,
        };
        if !bound {
            tracing::warn!(
                "fleet center: token '{id}' from {} was refused: its client certificate does \
                 not name it",
                peer.ip().to_canonical()
            );
            return not_bound(gate.binding, &id).into_response();
        }
    }
    if let Some(audience) = &token.legacy_audience
        && gate.warned.lock().insert(id.clone(), ()).is_none()
    {
        tracing::warn!(
            "fleet center: token '{id}' was minted for the audience '{audience}'; this release \
             takes it and the next refuses it: mint it again with --token-audience {}",
            crate::auth::AUDIENCE_FLEET
        );
    }
    if ingest && let Some(wait) = gate.budgets.lock().exhausted(&id, now) {
        return budget_spent(wait).into_response();
    }
    let _permit = (!check_in).then_some(permit);
    request.extensions_mut().insert(token);
    next.run(request).await
}

/// The `503` of a member past its budget, which asks it to wait `secs`.
#[must_use]
pub fn budget_spent(secs: u64) -> Problem {
    Problem::detailed(
        StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "this member sent more than {MEMBER_BYTES_PER_SEC} bytes or \
             {MEMBER_RECORDS_PER_SEC} records a second over {} seconds; send again in {secs} \
             second(s)",
            MEMBER_WINDOW.as_secs()
        ),
    )
    .retry_after(secs)
}

/// Why the ingest did not read a body.
#[derive(Debug, PartialEq, Eq)]
pub enum BodyRefusal {
    /// Past the most bytes.
    TooLarge,
    /// Not all of it arrived within [`BODY_READ_TIMEOUT`].
    TooSlow,
    /// The connection failed.
    Broken,
}

impl BodyRefusal {
    /// The problem this answers with: `413`, `408` or `400`.
    #[must_use]
    pub fn problem(&self, max: usize) -> Problem {
        match self {
            Self::TooLarge => Problem::detailed(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("the body is over {max} bytes"),
            ),
            Self::TooSlow => Problem::detailed(
                StatusCode::REQUEST_TIMEOUT,
                format!(
                    "the body did not arrive within {} seconds",
                    BODY_READ_TIMEOUT.as_secs()
                ),
            ),
            Self::Broken => Problem::detailed(StatusCode::BAD_REQUEST, "the body was cut off"),
        }
    }
}

/// Read `body`, at most `max` bytes, within `within`.
///
/// # Errors
///
/// [`BodyRefusal`]: more than `max` bytes (by `Content-Length` before a
/// byte is read, or as they arrive), not within `within`, or a failed
/// connection.
pub async fn read_body(
    body: axum::body::Body,
    max: usize,
    within: Duration,
) -> Result<axum::body::Bytes, BodyRefusal> {
    use http_body::Body as _;
    // A `Content-Length` sets the lower bound of the hint.
    if body.size_hint().lower() > max as u64 {
        return Err(BodyRefusal::TooLarge);
    }
    let read = async move {
        let mut body = std::pin::pin!(body);
        let mut out = Vec::new();
        while let Some(frame) = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
            let frame = frame.map_err(|_| BodyRefusal::Broken)?;
            if let Ok(data) = frame.into_data() {
                if out.len().saturating_add(data.len()) > max {
                    return Err(BodyRefusal::TooLarge);
                }
                out.extend_from_slice(&data);
            }
        }
        Ok(axum::body::Bytes::from(out))
    };
    tokio::time::timeout(within, read)
        .await
        .unwrap_or(Err(BodyRefusal::TooSlow))
}

#[cfg(test)]
#[path = "fleet_gate_tests.rs"]
mod tests;
