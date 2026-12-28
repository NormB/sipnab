// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `resources/subscribe` and the change detection behind
//! `notifications/resources/updated` (PB4).
//!
//! An agent watching a live capture polls. `tail_dialogs` plus
//! `source_exhausted` is a loop that costs one model call per turn and learns
//! nothing on the turns where nothing happened. A subscription inverts that:
//! the client asks once and is told when the answer would be different.
//!
//! Three properties are load-bearing here, and each one exists because the
//! obvious implementation is wrong.
//!
//! # The state dies with the connection
//!
//! `SipnabMcp` is cloned once per MCP session (`transport.rs`), and every other
//! piece of shared state on it is an `Arc` *precisely so* the clones agree.
//! This one is the opposite: [`Subscriptions`] implements [`Clone`] by handing
//! back an EMPTY registry, because a clone is a new connection and a new
//! connection is not subscribed to anything. Sharing the registry would let one
//! agent's `resources/unsubscribe` silence another agent's subscription, and
//! would leave every departed session's entries behind with nothing able to
//! remove them.
//!
//! That also settles the lifecycle question a subscription registry usually
//! raises — what happens when a subscriber goes away without saying so. A
//! watcher holds a [`Watcher`], which is a WEAK handle. When the connection's
//! `SipnabMcp` is dropped the registry goes with it, the upgrade fails, and the
//! watcher reports [`Tick::Gone`] and stops. Nothing has to notice the
//! disconnect, because nothing is holding the connection open.
//!
//! # A notification means the content is different
//!
//! Not "a packet arrived", and not "the clock ticked". Detection is two
//! layered tests, cheap one first:
//!
//! 1. **The store generation.** `DialogStore::generation` is bumped by every
//!    mutation, so an unchanged generation PROVES an unchanged store, and the
//!    tick costs one `u64` read. An idle capture is free. RTP does not bump it
//!    — media moves the stream store — so a subscriber to a dialog list is not
//!    woken by audio the list does not show.
//! 2. **A digest of the rendered content.** A generation that moved is only a
//!    hint: `DialogStore::get_mut` bumps it on a MISS, and `compact_idle` bumps
//!    it unconditionally. So the rendered bytes are hashed and compared with
//!    what was last announced, and identical content sends nothing.
//!
//! The render only runs when step 1 says something moved, and at most once per
//! [`DEBOUNCE`] window. On a busy capture step 1 says so at every look, so the
//! window is what makes step 2 affordable there. [`Watcher::tick`] takes the
//! render as a closure so that
//! ordering is a property of the type rather than a convention a caller can
//! forget — and so a test can prove the closure was never called.
//!
//! # A burst is one notification
//!
//! A capture doing 200 calls a second mutates the dialog store thousands of
//! times a second. One notification per mutation is a denial of service
//! against the client, delivered politely. [`DEBOUNCE`] is the floor on the
//! interval between two notifications for one URI: changes inside the window
//! are held, not dropped, and the next tick past the window announces the
//! content as it then stands.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// Shortest interval between two `notifications/resources/updated` for one URI.
///
/// **One second.** The notification carries no data — it says "read again" —
/// so its whole value is one `resources/read` round trip, through a model, on
/// the client's side. A shorter interval sends the second notification before
/// the client can have finished acting on the first, which is the storm
/// restated rather than avoided. A longer one would put the subscription
/// behind `tail_dialogs`, which an operator can already poll at a rate they
/// choose, and a feature slower than the loop it replaces is not worth the
/// state it costs.
///
/// It matches `progress::TICK` for the same underlying reason: one second is
/// the granularity at which a human or an agent can act on being told
/// something.
pub const DEBOUNCE: Duration = Duration::from_secs(1);

/// How often a watcher LOOKS, which is deliberately finer than [`DEBOUNCE`].
///
/// A tenth of the window, and the two numbers must not be equal. Sleeping the
/// whole window would make the SLEEP, rather than the debounce rule, the thing
/// enforcing the rate — and mutation testing showed exactly that: with a
/// one-second sleep, deleting the debounce check left every wire test green,
/// because the watcher could not look often enough to break the floor it was
/// no longer enforcing. A guarantee that holds only because of a sleep
/// somewhere else is not a guarantee, and it evaporates the day someone tunes
/// the sleep.
///
/// Looking ten times per window also puts the worst-case delay between a change
/// and its notification at one window plus one look rather than two windows.
/// The cost is ten wakeups per second per subscription, each one a read lock
/// and a `u64` compare that ends the tick on an idle capture — which is the
/// whole reason the cheap generation gate in [`Watcher::tick`] exists.
pub const POLL: Duration = Duration::from_millis(100);

/// Most resources one connection may subscribe to at once.
///
/// A cap for the reason `--mcp-max-concurrent` is one: each subscription is a
/// task waking once per [`POLL`] to read a `u64`, and an unbounded number of
/// them is unbounded work bought with one cheap request. Sixteen is well past
/// what an agent can reason about at once and far short of anything the
/// process would notice.
pub const MAX_SUBSCRIPTIONS: usize = 16;

/// Most resources all connections of one server may subscribe to at once.
///
/// [`MAX_SUBSCRIPTIONS`] is per connection, and one client can open many MCP
/// sessions over HTTP. The watchers of one resource share its render, but
/// each of these can name a resource of its own, so the total is what bounds
/// the renders in a [`DEBOUNCE`] window. Sixteen connections at their own
/// ceiling reach it.
pub const MAX_SERVER_SUBSCRIPTIONS: usize = 16 * MAX_SUBSCRIPTIONS;

/// 64-bit FNV-1a over `bytes`.
///
/// Written out rather than reached for because the requirement is narrow and
/// unusual: the value is compared only against another value produced by the
/// same process in the same run, so collision resistance does not matter and
/// determinism does. `DefaultHasher` would also work today and is documented
/// as unspecified across releases, which is a promise this needs and does not
/// have.
#[must_use]
pub fn digest(bytes: &[u8]) -> u64 {
    /// FNV-1a 64-bit offset basis.
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    /// FNV-1a 64-bit prime.
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// What a resource held when it was last read for its watchers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rendered {
    /// Store revision taken BEFORE the content was read, so a change that
    /// lands during the read is looked at again rather than lost.
    pub generation: u64,
    /// [`digest`] of the content.
    pub digest: u64,
}

/// The renders of the last [`DEBOUNCE`] window by URI, for every connection
/// of one server: up to [`MAX_SERVER_SUBSCRIPTIONS`] clients can watch the
/// same list, and each of them reading all of it would cost that many passes
/// over the store a second.
type SharedRenders = parking_lot::Mutex<HashMap<String, (Instant, Rendered)>>;

/// What one watcher tick concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    /// Nothing is subscribed to this URI any more — either the client
    /// unsubscribed or the connection is gone. The watcher must stop.
    Gone,
    /// The store has not been mutated since the last look, so the content
    /// cannot have changed and nothing was rendered.
    Unchanged,
    /// The store moved but the rendered content is byte-identical to what was
    /// last announced. Nothing is owed.
    SameContent,
    /// The store moved, and [`DEBOUNCE`] has not elapsed since the content was
    /// last rendered, so nothing was. Held, not dropped: the next tick past the
    /// window renders and sends it.
    Debounced,
    /// Send `notifications/resources/updated` for this URI now.
    Notify,
}

/// Why a `resources/subscribe` was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// This connection is already watching [`MAX_SUBSCRIPTIONS`] resources.
    TooMany {
        /// The ceiling that was reached.
        limit: usize,
    },
    /// All connections together already watch [`MAX_SERVER_SUBSCRIPTIONS`]
    /// resources.
    ServerFull {
        /// The ceiling that was reached.
        limit: usize,
    },
}

impl Refusal {
    /// A sentence naming what to change, addressed to the client.
    #[must_use]
    pub fn explain(&self) -> String {
        match self {
            Self::TooMany { limit } => format!(
                "this connection already holds the maximum of {limit} resource \
                 subscriptions; unsubscribe from one before subscribing to another"
            ),
            Self::ServerFull { limit } => format!(
                "this server already holds the maximum of {limit} resource \
                 subscriptions over all connections; close a session that no \
                 longer needs its own, or ask with tail_dialogs instead"
            ),
        }
    }
}

/// One of the server's [`MAX_SERVER_SUBSCRIPTIONS`] places, given back when
/// the subscription that holds it is dropped: by an unsubscribe, or with the
/// connection's whole registry.
#[derive(Debug)]
struct Place(Arc<AtomicUsize>);

impl Place {
    /// Take a place, or `None` when the server has none left.
    fn take(watching: &Arc<AtomicUsize>) -> Option<Self> {
        watching
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held < MAX_SERVER_SUBSCRIPTIONS).then_some(held + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(watching)))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What is remembered about one watched URI.
#[derive(Debug)]
struct Watched {
    /// Store revision at the last look. An unchanged value means the content
    /// cannot have changed, so nothing is rendered.
    generation: u64,
    /// Digest of the content the client was last told about.
    announced: u64,
    /// When the content was last rendered: for a notification, to find that
    /// nothing differed, or for the subscription itself.
    ///
    /// The window starts at subscribe rather than at the first change, so a
    /// burst that begins the instant a client subscribes is collapsed like any
    /// other burst.
    rendered_at: Instant,
    /// This subscription's place in the server's total.
    _place: Place,
}

/// One connection's resource subscriptions.
///
/// Cheap to clone in the `Arc` sense internally, and deliberately NOT cheap in
/// the semantic sense: see the module docs and [`Subscriptions::clone`].
#[derive(Debug)]
pub struct Subscriptions {
    /// Watched URIs and their last-announced state.
    inner: Arc<parking_lot::Mutex<HashMap<String, Watched>>>,
    /// Subscriptions held over ALL connections of this server. Every clone
    /// shares this count and `renders`, and nothing else.
    watching: Arc<AtomicUsize>,
    /// What the resources held at their last read, over ALL connections.
    renders: Arc<SharedRenders>,
}

impl Clone for Subscriptions {
    /// A NEW, EMPTY registry — this is not a copy, and that is the point.
    ///
    /// `SipnabMcp` is cloned once per MCP session, so cloning it means a new
    /// connection, and a new connection has subscribed to nothing. A derived
    /// `Clone` would share one `Arc` across every session on the server: one
    /// agent's `resources/unsubscribe` would silence another's subscription,
    /// and a session that ended without unsubscribing would leave entries
    /// nothing could ever remove.
    ///
    /// The same choice is what makes the disconnect lifecycle free. Each
    /// connection owns its registry outright, so when the connection's
    /// `SipnabMcp` drops, the registry drops, and every [`Watcher`] holding a
    /// weak handle to it reports [`Tick::Gone`] on its next tick.
    ///
    /// The count behind [`MAX_SERVER_SUBSCRIPTIONS`] and the last renders are
    /// shared, because they bound the server and not one connection.
    fn clone(&self) -> Self {
        Self {
            inner: Arc::default(),
            watching: Arc::clone(&self.watching),
            renders: Arc::clone(&self.renders),
        }
    }
}

impl Default for Subscriptions {
    fn default() -> Self {
        Self::new()
    }
}

impl Subscriptions {
    /// A connection subscribed to nothing.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::default(),
            watching: Arc::default(),
            renders: Arc::default(),
        }
    }

    /// What `uri` holds: read by `render`, or what any connection of this
    /// server read less than a [`DEBOUNCE`] window before `now`.
    ///
    /// An answer from the window keeps the generation it was read at, so a
    /// watcher that takes it sees the store as moved at its next look and
    /// reads again. A change can then reach that client one window later than
    /// its own read would have told it, and is never lost.
    ///
    /// The lock is held across `render`, so two threads cannot both read one
    /// URI. `render` must not come back to this registry.
    pub fn shared_render(
        &self,
        uri: &str,
        now: Instant,
        render: impl FnOnce() -> Rendered,
    ) -> Rendered {
        let mut renders = self.renders.lock();
        // What is older than the window is of no use to anyone, and dropping
        // it here is what keeps the map as small as the reads of one window.
        renders.retain(|_, (at, _)| now.duration_since(*at) < DEBOUNCE);
        if let Some((_, rendered)) = renders.get(uri) {
            return *rendered;
        }
        let rendered = render();
        renders.insert(uri.to_string(), (now, rendered));
        rendered
    }

    /// How many resources this connection is watching.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// Whether this connection is watching nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `uri` is watched by this connection.
    #[must_use]
    pub fn contains(&self, uri: &str) -> bool {
        self.inner.lock().contains_key(uri)
    }

    /// Start watching `uri` from the state it is in right now.
    ///
    /// `rendered` describes the content at that moment. When it comes from
    /// another client's read ([`Self::shared_render`]) it can be up to a
    /// [`DEBOUNCE`] window old, and the client may be told once of a change it
    /// could already have read.
    ///
    /// Returns `true` when a watcher must be started, and `false` when this
    /// connection was already subscribed. MCP makes `resources/subscribe`
    /// idempotent, and this is what keeps that cheap.
    ///
    /// It is NOT what keeps the notification count right, and the difference
    /// is worth stating because the obvious reason is the wrong one. All the
    /// watchers for one URI share ONE map entry, so whichever ticks first
    /// records the digest and the rest see [`Tick::SameContent`] — removing
    /// this guard does not double anything a client receives. What it doubles
    /// is the WORK: one task per repeated subscribe, each waking every
    /// [`DEBOUNCE`] and each rendering the resource, for the lifetime of the
    /// connection. A client that re-subscribes in a loop would accumulate them
    /// without ever seeing a symptom. Mutation testing found this: deleting
    /// the guard left every wire test green, and only
    /// `a_repeated_subscribe_does_not_start_a_second_watcher` went red.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooMany`] past [`MAX_SUBSCRIPTIONS`], and
    /// [`Refusal::ServerFull`] past [`MAX_SERVER_SUBSCRIPTIONS`].
    /// Re-subscribing to a URI already held is never refused, because it adds
    /// nothing to count.
    pub fn add(&self, uri: &str, rendered: Rendered, now: Instant) -> Result<bool, Refusal> {
        let mut held = self.inner.lock();
        if held.contains_key(uri) {
            return Ok(false);
        }
        if held.len() >= MAX_SUBSCRIPTIONS {
            return Err(Refusal::TooMany {
                limit: MAX_SUBSCRIPTIONS,
            });
        }
        let place = Place::take(&self.watching).ok_or(Refusal::ServerFull {
            limit: MAX_SERVER_SUBSCRIPTIONS,
        })?;
        held.insert(
            uri.to_string(),
            Watched {
                generation: rendered.generation,
                announced: rendered.digest,
                rendered_at: now,
                _place: place,
            },
        );
        Ok(true)
    }

    /// Stop watching `uri`. Returns whether it was being watched.
    ///
    /// The removal IS the cancellation: a watcher checks membership before it
    /// sends, so a URI no longer in the map cannot produce another
    /// notification.
    pub fn remove(&self, uri: &str) -> bool {
        self.inner.lock().remove(uri).is_some()
    }

    /// A non-owning handle for the task that watches `uri`.
    ///
    /// Weak on purpose: the watcher must not keep a departed connection's
    /// registry alive. See the module docs.
    #[must_use]
    pub fn watcher(&self, uri: &str) -> Watcher {
        Watcher {
            inner: Arc::downgrade(&self.inner),
            uri: uri.to_string(),
        }
    }
}

/// One watcher task's non-owning view of the subscription it serves.
#[derive(Debug, Clone)]
pub struct Watcher {
    /// Weak handle to the connection's registry. A failed upgrade means the
    /// connection is gone.
    inner: Weak<parking_lot::Mutex<HashMap<String, Watched>>>,
    /// The URI this watcher serves.
    uri: String,
}

impl Watcher {
    /// The URI this watcher serves.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Decide what this tick owes the client, recording the decision.
    ///
    /// `generation` is the cheap test — an unchanged store cannot have changed
    /// content — and `render` is only called when it moved and the last render
    /// is a [`DEBOUNCE`] window old. That ordering is
    /// the whole cost model of this feature, so it is enforced by the
    /// signature: a caller cannot render first by accident.
    ///
    /// Every render records `now`, which is what opens the next [`DEBOUNCE`]
    /// window, and the generation the render was made at, which is older than
    /// `generation` when another client's render answered. On
    /// [`Tick::Debounced`] NOTHING is recorded — not even the generation — so
    /// the held change is retried on the next tick rather than lost.
    ///
    /// # What the lock covers, and the straggler it does not prevent
    ///
    /// The registry lock is held across `render` on purpose: checking
    /// membership, rendering, and recording the decision have to be one step,
    /// or an `unsubscribe` landing between the check and the record would be
    /// overwritten. The cost is that a concurrent subscribe or unsubscribe on
    /// the SAME connection waits out one render, which is bounded by
    /// `--mcp-max-rows` and is less work than any `list_dialogs` call.
    ///
    /// What it does not prevent: an `unsubscribe` arriving after this returned
    /// [`Tick::Notify`] and before the caller has sent the notification. The
    /// client then receives one straggler for a subscription it has canceled.
    /// That is inherent to a message already on its way rather than a race
    /// worth locking against, and MCP has no rule a late notification breaks.
    pub fn tick(&self, generation: u64, now: Instant, render: impl FnOnce() -> Rendered) -> Tick {
        let Some(inner) = self.inner.upgrade() else {
            return Tick::Gone;
        };
        let mut held = inner.lock();
        let Some(state) = held.get_mut(&self.uri) else {
            return Tick::Gone;
        };
        if state.generation == generation {
            return Tick::Unchanged;
        }
        // Before the render, never after it: a busy capture moves the
        // generation between every two looks, and a render thrown away here
        // would scan the store ten times per window.
        if now.duration_since(state.rendered_at) < DEBOUNCE {
            return Tick::Debounced;
        }
        let rendered = render();
        state.generation = rendered.generation;
        state.rendered_at = now;
        if rendered.digest == state.announced {
            // The store moved and the answer did not: `get_mut` bumps the
            // generation on a miss, and `compact_idle` bumps it whether or not
            // it evicted anything.
            return Tick::SameContent;
        }
        state.announced = rendered.digest;
        Tick::Notify
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A render at store revision `generation` with the digest `digest`.
    fn read(generation: u64, digest: u64) -> Rendered {
        Rendered { generation, digest }
    }

    /// All clients that watch one URI share one read a window, and a change
    /// that the shared read did not hold still reaches each of them.
    #[test]
    fn watchers_of_one_uri_share_one_render_a_window() -> Result<(), TestError> {
        const URI: &str = "sipnab://live/dialogs";
        let server = Subscriptions::new();
        let t = Instant::now();
        let connections: Vec<_> = (0..20).map(|_| server.clone()).collect();
        for connection in &connections {
            connection
                .add(URI, read(0, 0), t)
                .map_err(|e| format!("subscribe: {e:?}"))?;
        }
        // The store moves with every look and stops just after the second
        // shared read, with a change that this read did not hold.
        const LAST: u32 = 2_005;
        let mut renders = 0_u64;
        let mut last_told = vec![0_u64; connections.len()];
        for look in 1..=60_u32 {
            for (client, connection) in (0_u32..).zip(&connections) {
                let now = t + POLL * look + Duration::from_millis(1) * client;
                let revision = u64::from((look * 100 + client).min(LAST));
                let mut seen = 0;
                let tick = connection.watcher(URI).tick(revision, now, || {
                    let rendered = connection.shared_render(URI, now, || {
                        renders += 1;
                        read(revision, revision)
                    });
                    seen = rendered.digest;
                    rendered
                });
                if tick == Tick::Notify {
                    last_told[usize::try_from(client)?] = seen;
                }
            }
        }
        assert_eq!(
            renders, 3,
            "one read a window for 20 clients, and none for a store at rest"
        );
        assert!(
            last_told.iter().all(|&told| told == u64::from(LAST)),
            "every client is told of the last change: {last_told:?}"
        );
        Ok(())
    }

    /// A render answers for its own URI only, and only inside its window.
    #[test]
    fn a_shared_render_is_for_one_uri_and_one_window() {
        let subs = Subscriptions::new();
        let t = Instant::now();
        assert_eq!(
            subs.shared_render("a", t, || read(1, 10)),
            read(1, 10),
            "the first answer for a URI is read"
        );
        assert_eq!(
            subs.shared_render("b", t, || read(1, 20)),
            read(1, 20),
            "another URI is read for itself"
        );
        let inside = t + DEBOUNCE - Duration::from_millis(1);
        assert_eq!(
            subs.shared_render("a", inside, || read(2, 11)),
            read(1, 10),
            "inside the window the first answer is shared"
        );
        assert_eq!(
            subs.shared_render("a", t + DEBOUNCE, || read(3, 12)),
            read(3, 12),
            "after the window the URI is read again"
        );
        assert_eq!(
            subs.renders.lock().len(),
            1,
            "a render past its window is dropped, so the map cannot grow"
        );
    }

    /// A digest that ignores its input would make every change invisible.
    #[test]
    fn different_bytes_digest_differently() -> Result<(), TestError> {
        assert_ne!(digest(b"one dialog"), digest(b"two dialogs"));
        assert_eq!(
            digest(b"one dialog"),
            digest(b"one dialog"),
            "the same bytes must digest the same, or every tick notifies"
        );
        Ok(())
    }

    /// An empty input still produces the basis rather than zero, so "no
    /// content" and "not yet rendered" cannot be confused.
    #[test]
    fn an_empty_render_is_not_the_zero_digest() -> Result<(), TestError> {
        assert_ne!(digest(b""), 0);
        Ok(())
    }

    /// A fresh connection watches nothing.
    #[test]
    fn a_new_registry_is_empty() -> Result<(), TestError> {
        assert!(Subscriptions::new().is_empty());
        Ok(())
    }

    /// Cloning is a new connection, not a copy of this one.
    ///
    /// The failure this guards is the derived `Clone`: with it, every HTTP
    /// session on the server shares one registry, so one agent's unsubscribe
    /// silences another's subscription.
    #[test]
    fn a_clone_starts_with_no_subscriptions() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        subs.add("sipnab://live/dialogs", read(1, 7), Instant::now())
            .map_err(|e| format!("first subscription fits: {e:?}"))?;
        assert_eq!(subs.len(), 1);

        let other = subs.clone();
        assert!(
            other.is_empty(),
            "a clone is a NEW connection; sharing the registry would let one \
             session unsubscribe another"
        );
        assert_eq!(subs.len(), 1, "and cloning must not disturb the original");
        Ok(())
    }

    /// Removing from a clone cannot reach the original's subscription.
    #[test]
    fn one_connection_cannot_unsubscribe_another() -> Result<(), TestError> {
        let a = Subscriptions::new();
        a.add("sipnab://live/dialogs", read(1, 7), Instant::now())
            .map_err(|e| format!("subscribe: {e:?}"))?;
        let b = a.clone();
        assert!(!b.remove("sipnab://live/dialogs"));
        assert!(
            a.contains("sipnab://live/dialogs"),
            "session B removed session A's subscription"
        );
        Ok(())
    }

    /// Subscribing twice to one URI is idempotent and starts one watcher.
    #[test]
    fn a_repeated_subscribe_does_not_start_a_second_watcher() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        assert_eq!(subs.add("sipnab://live/dialogs", read(1, 7), t), Ok(true));
        assert_eq!(
            subs.add("sipnab://live/dialogs", read(1, 7), t),
            Ok(false),
            "each repeat would spawn another task waking every DEBOUNCE and \
             rendering the resource, for the life of the connection, with \
             nothing a client could observe to reveal it"
        );
        assert_eq!(subs.len(), 1);
        Ok(())
    }

    /// The per-connection ceiling is enforced.
    #[test]
    fn the_subscription_ceiling_refuses_the_next_uri() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        for i in 0..MAX_SUBSCRIPTIONS {
            subs.add(&format!("sipnab://live/dialogs/{i}"), read(1, 7), t)
                .map_err(|e| format!("inside the ceiling: {e:?}"))?;
        }
        assert_eq!(
            subs.add("sipnab://live/dialogs/one-too-many", read(1, 7), t),
            Err(Refusal::TooMany {
                limit: MAX_SUBSCRIPTIONS
            }),
            "an uncapped registry is unbounded work bought with one cheap request"
        );
        Ok(())
    }

    /// An unchanged generation costs nothing: the render is never called.
    ///
    /// This is the cost model of the whole feature. Without it an idle capture
    /// re-renders and re-hashes its dialog list once a second per subscriber,
    /// forever, to conclude nothing happened.
    #[test]
    fn an_unchanged_store_is_never_rendered() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        subs.add("sipnab://live/dialogs", read(9, 7), t)
            .map_err(|e| format!("subscribe: {e:?}"))?;
        let mut rendered = false;
        let tick = subs.watcher("sipnab://live/dialogs").tick(9, t, || {
            rendered = true;
            read(9, 7)
        });
        assert_eq!(tick, Tick::Unchanged);
        assert!(
            !rendered,
            "the render ran on an untouched store; the cheap gate is not gating"
        );
        Ok(())
    }

    /// A generation that moved without changing the answer sends nothing.
    #[test]
    fn a_generation_bump_with_identical_content_sends_nothing() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        subs.add("sipnab://live/dialogs", read(9, 7), t)
            .map_err(|e| format!("subscribe: {e:?}"))?;
        assert_eq!(
            subs.watcher("sipnab://live/dialogs")
                .tick(10, t + DEBOUNCE * 2, || read(10, 7)),
            Tick::SameContent,
            "DialogStore::get_mut bumps the generation on a MISS; notifying on \
             that would wake a client for nothing"
        );
        Ok(())
    }

    /// A real change, past the window, notifies exactly once.
    #[test]
    fn a_change_past_the_window_notifies_once() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        subs.add("sipnab://live/dialogs", read(9, 7), t)
            .map_err(|e| format!("subscribe: {e:?}"))?;
        let w = subs.watcher("sipnab://live/dialogs");
        let later = t + DEBOUNCE + Duration::from_millis(1);
        assert_eq!(w.tick(10, later, || read(10, 42)), Tick::Notify);
        assert_eq!(
            w.tick(10, later + Duration::from_millis(1), || read(10, 42)),
            Tick::Unchanged,
            "the same change must not be announced twice"
        );
        Ok(())
    }

    /// A burst inside one window is ONE notification, and nothing is lost.
    #[test]
    fn a_burst_inside_the_window_collapses_to_one_notification() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        subs.add("sipnab://live/dialogs", read(0, 7), t)
            .map_err(|e| format!("subscribe: {e:?}"))?;
        let w = subs.watcher("sipnab://live/dialogs");

        // Twenty mutations inside one second, each with different content.
        let mut notifications = 0;
        for i in 1..=20_u64 {
            let at = t + Duration::from_millis(i * 40);
            if w.tick(i, at, || read(i, 1000 + i)) == Tick::Notify {
                notifications += 1;
            }
        }
        assert_eq!(
            notifications, 0,
            "every change inside the first window must be held"
        );

        // Past the window the accumulated change is announced, once.
        let past = t + DEBOUNCE + Duration::from_millis(1);
        assert_eq!(w.tick(21, past, || read(21, 9999)), Tick::Notify);
        assert_eq!(
            w.tick(21, past + Duration::from_millis(1), || read(21, 9999)),
            Tick::Unchanged,
            "the burst must produce one notification, not one per mutation"
        );
        Ok(())
    }

    /// A store that changes at every look is rendered once per window, whether
    /// or not the content differs.
    #[test]
    fn watcher_renders_at_most_once_per_debounce_window() -> Result<(), TestError> {
        for same_content in [false, true] {
            let subs = Subscriptions::new();
            let t = Instant::now();
            subs.add("sipnab://live/dialogs", read(0, 7), t)
                .map_err(|e| format!("subscribe: {e:?}"))?;
            let w = subs.watcher("sipnab://live/dialogs");
            let mut renders = 0;
            // Five windows, looked at as often as the server looks.
            for look in 1..=50_u32 {
                w.tick(u64::from(look), t + POLL * look, || {
                    renders += 1;
                    let content = if same_content { 7 } else { 1000 + renders };
                    read(u64::from(look), content)
                });
            }
            assert_eq!(
                renders, 5,
                "five windows, same content {same_content}: each further render is a \
                 scan of the whole store for an answer nobody gets"
            );
        }
        Ok(())
    }

    /// The server's total is one count over every connection, and a place is
    /// given back by an unsubscribe and by a connection that goes away.
    #[test]
    fn the_server_ceiling_counts_every_connection() -> Result<(), TestError> {
        let server = Subscriptions::new();
        let t = Instant::now();
        let mut connections = Vec::new();
        for _ in 0..MAX_SERVER_SUBSCRIPTIONS / MAX_SUBSCRIPTIONS {
            let connection = server.clone();
            for i in 0..MAX_SUBSCRIPTIONS {
                connection
                    .add(&format!("sipnab://live/dialogs/{i}"), read(1, 7), t)
                    .map_err(|e| format!("inside the ceiling: {e:?}"))?;
            }
            connections.push(connection);
        }
        let late = server.clone();
        let full = Err(Refusal::ServerFull {
            limit: MAX_SERVER_SUBSCRIPTIONS,
        });
        assert_eq!(
            late.add("sipnab://live/dialogs", read(1, 7), t),
            full.clone(),
            "a new connection must not get around the server's ceiling"
        );
        assert!(
            connections[0].remove("sipnab://live/dialogs/0"),
            "the first connection watches it"
        );
        assert_eq!(
            late.add("sipnab://live/dialogs", read(1, 7), t),
            Ok(true),
            "an unsubscribe gives its place back"
        );
        assert_eq!(
            late.add("sipnab://live/dialogs/x", read(1, 7), t),
            full,
            "one place came back, not two"
        );
        connections.pop();
        assert_eq!(
            late.add("sipnab://live/dialogs/x", read(1, 7), t),
            Ok(true),
            "a connection that goes away gives its places back"
        );
        Ok(())
    }

    /// A debounced change is HELD, not dropped.
    ///
    /// The distinction is the whole difference between a debounce and a
    /// sampler: a dropped change means a client that is told nothing happened
    /// when something did.
    #[test]
    fn a_debounced_change_is_retried_rather_than_lost() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        subs.add("sipnab://live/dialogs", read(1, 7), t)
            .map_err(|e| format!("subscribe: {e:?}"))?;
        let w = subs.watcher("sipnab://live/dialogs");
        assert_eq!(
            w.tick(2, t + Duration::from_millis(10), || read(2, 42)),
            Tick::Debounced
        );
        assert_eq!(
            w.tick(2, t + DEBOUNCE + Duration::from_millis(10), || read(2, 42)),
            Tick::Notify,
            "a change suppressed by the window must still reach the client"
        );
        Ok(())
    }

    /// After `unsubscribe`, a change produces nothing at all.
    #[test]
    fn an_unsubscribed_uri_notifies_nothing() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        subs.add("sipnab://live/dialogs", read(1, 7), t)
            .map_err(|e| format!("subscribe: {e:?}"))?;
        let w = subs.watcher("sipnab://live/dialogs");
        assert!(subs.remove("sipnab://live/dialogs"));
        assert_eq!(
            w.tick(2, t + DEBOUNCE * 5, || read(2, 42)),
            Tick::Gone,
            "an unsubscribed URI must not produce another notification"
        );
        Ok(())
    }

    /// Unsubscribing something that was never subscribed says so.
    #[test]
    fn removing_an_unwatched_uri_reports_false() -> Result<(), TestError> {
        assert!(!Subscriptions::new().remove("sipnab://live/dialogs"));
        Ok(())
    }

    /// A watcher whose connection is gone stops, with nobody telling it.
    ///
    /// This is the lifecycle answer to "a subscriber went away without saying
    /// so": the registry is owned by the connection, so dropping the
    /// connection drops the registry and every watcher sees it.
    #[test]
    fn a_watcher_stops_when_its_connection_is_dropped() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        let t = Instant::now();
        subs.add("sipnab://live/dialogs", read(1, 7), t)
            .map_err(|e| format!("subscribe: {e:?}"))?;
        let w = subs.watcher("sipnab://live/dialogs");
        drop(subs);
        assert_eq!(
            w.tick(2, t + DEBOUNCE * 5, || read(2, 42)),
            Tick::Gone,
            "a watcher must not outlive the connection that asked for it"
        );
        Ok(())
    }

    /// The watcher knows which URI it serves, so the notification names it.
    #[test]
    fn a_watcher_carries_its_uri() -> Result<(), TestError> {
        let subs = Subscriptions::new();
        assert_eq!(
            subs.watcher("sipnab://live/dialogs").uri(),
            "sipnab://live/dialogs"
        );
        Ok(())
    }

    /// The refusal names the ceiling rather than saying "no".
    #[test]
    fn the_refusal_names_the_ceiling() -> Result<(), TestError> {
        let text = Refusal::TooMany { limit: 16 }.explain();
        assert!(text.contains("16"), "{text}");
        assert!(text.contains("unsubscribe"), "{text}");
        Ok(())
    }
}
