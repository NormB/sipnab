// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The relay sessions view's state and its off-thread snapshot.
//!
//! `H` in the relay view opens it. While it is open it refreshes `list` and the
//! selected call every `--relay-stats-interval`, or every
//! [`DEFAULT_REFRESH_SECS`] when no interval was given, and queries the other
//! held calls only when the scan key is pressed, once per press. Nothing is
//! asked while the view is closed.
//!
//! The snapshot is taken by [`relay_sessions_routed`], the function every
//! other surface uses, on a worker thread, as [`super::relay_stats::spawn_ask`] does:
//! the input and render thread never waits on the relay. The text is rendered
//! by the same functions `--relay-sessions` prints with, so a word cannot
//! differ between surfaces.

use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use super::relay_stats::TuiRelayAccess;
use crate::output::query::relay_sessions::{
    MediaVerdict, RelaySessions, Routed, SessionCall, SessionsAsk, relay_sessions_routed,
};

/// How often the open view refreshes when the run set no
/// `--relay-stats-interval`: `list` plus the selected call, two transactions.
pub const DEFAULT_REFRESH_SECS: u64 = 2;

/// The view's last answer and the snapshot in flight.
#[derive(Default)]
pub struct SessionsCache {
    /// The newest snapshot in which the relay answered its `list`.
    pub answered: Option<RelaySessions>,
    /// The newest snapshot in which it did not, when that is newer than
    /// `answered`. Shown above the kept answer, never in place of it.
    pub failed: Option<RelaySessions>,
    /// When `answered` arrived, for its age.
    pub answered_at: Option<Instant>,
    /// When the last snapshot was started, for the refresh cadence.
    pub asked_at: Option<Instant>,
    /// The channel the worker sends its one snapshot on, while one is in
    /// flight.
    pub rx: Option<Receiver<RelaySessions>>,
    /// Whether the scan key was pressed since the last snapshot started.
    pub scan_requested: bool,
    /// The row under the cursor in the list.
    pub selected: usize,
    /// The previous sample of each socket, for its rate; bounded per tier.
    pub rates: crate::relay::rate::RateMemories,
    /// Whether the list shows only calls with a `never_received` or `stalled`
    /// direction (`p`).
    pub problems_only: bool,
    /// The answers the view was given, so each refresh says what changed
    /// since the one before it.
    pub history: crate::output::query::relay_changes::SnapshotHistory,
}

impl SessionsCache {
    /// Whether a snapshot is in flight.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.rx.is_some()
    }

    /// Take a finished snapshot, if one landed. A snapshot the relay answered
    /// replaces the kept answer; one it did not is kept beside it.
    pub fn absorb(&mut self, now: Instant) {
        self.absorb_rated(now, crate::relay::rate::monotonic_now(), None, None);
    }

    /// [`Self::absorb`], giving the landed snapshot's sockets their rates
    /// and its directions what the capture saw (the relay's rate from the
    /// reply stamps, the capture's from `capture` sampled at `capture_at`),
    /// and naming each direction's SIP party from `sip`.
    pub fn absorb_rated(
        &mut self,
        now: Instant,
        capture_at: Duration,
        capture: Option<&crate::output::query::relay_sessions::CaptureCounts<'_>>,
        sip: Option<&crate::output::query::relay_join::SipLookup<'_>>,
    ) {
        let Some(snapshot) = self.rx.as_ref().and_then(|rx| rx.try_recv().ok()) else {
            return;
        };
        let mut snapshot = snapshot;
        snapshot.attach_capture(&mut self.rates, capture, capture_at);
        if let Some(sip) = sip {
            snapshot.attach_sip(sip);
        }
        // What changed since the kept answer, which this one replaces.
        let since = self.answered.as_ref().and_then(|a| a.snapshot_id.clone());
        self.history.observe(&mut snapshot, since.as_deref());
        self.rx = None;
        if snapshot.answered() {
            self.answered = Some(snapshot);
            self.answered_at = Some(now);
            self.failed = None;
        } else {
            self.failed = Some(snapshot);
        }
    }

    /// The verdicts the list keeps: the problems with `p` on, else all.
    #[must_use]
    pub fn shown_verdicts(&self) -> Option<&'static [MediaVerdict]> {
        self.problems_only
            .then_some(&crate::output::query::relay_join::PROBLEM_VERDICTS[..])
    }

    /// Show only the problem calls, or every call again, with the cursor
    /// back on the first row.
    pub fn toggle_problems_only(&mut self) {
        self.problems_only = !self.problems_only;
        self.selected = 0;
    }

    /// The Call-ID under the cursor, from the kept answer.
    #[must_use]
    pub fn selected_call(&self) -> Option<String> {
        let rows = self.answered.as_ref()?.rows_matching(self.shown_verdicts());
        rows.get(self.selected.min(rows.len().saturating_sub(1)))
            .map(|s| (*s).to_string())
    }

    /// Move the cursor by `delta` rows, clamped to the rows there are.
    pub fn move_cursor(&mut self, delta: isize) {
        let n = self
            .answered
            .as_ref()
            .map_or(0, |s| s.rows_matching(self.shown_verdicts()).len());
        let max = n.saturating_sub(1);
        self.selected = self.selected.saturating_add_signed(delta).min(max);
    }
}

/// Whether the open view is due a refresh: none taken yet, or the interval
/// (`--relay-stats-interval`, else [`DEFAULT_REFRESH_SECS`]) has passed since
/// the last one started. Pure, so the cadence is tested without a clock.
#[must_use]
pub fn refresh_due(asked_at: Option<Instant>, now: Instant, interval_secs: Option<u64>) -> bool {
    let every = Duration::from_secs(interval_secs.unwrap_or(DEFAULT_REFRESH_SECS));
    asked_at.is_none_or(|then| now.saturating_duration_since(then) >= every)
}

/// Take one snapshot on a worker thread and hand back the receiver it will
/// arrive on.
///
/// `sip_ended` answers, for a Call-ID, whether sipnab saw its SIP dialog end;
/// it is read on the worker, never on the caller's thread.
#[must_use]
pub fn spawn_snapshot(
    access: TuiRelayAccess,
    selected: Option<String>,
    scan: bool,
    cap: crate::relay::scan_cap::ScanCap,
    sip_ended: Arc<dyn Fn(&str) -> bool + Send + Sync>,
) -> Receiver<RelaySessions> {
    spawn_snapshot_for(
        access,
        selected,
        scan,
        cap,
        sip_ended,
        Arc::new(|_: &str| crate::relay::engines::CallEvidence::default()),
    )
}

/// [`spawn_snapshot`], with `sdp_of` answering a Call-ID's SDP sightings,
/// which choose its engine when an engine rule is configured. Read on the
/// worker, like `sip_ended`.
#[must_use]
pub fn spawn_snapshot_for(
    access: TuiRelayAccess,
    selected: Option<String>,
    scan: bool,
    cap: crate::relay::scan_cap::ScanCap,
    sip_ended: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    sdp_of: crate::relay::engines::SdpLookup,
) -> Receiver<RelaySessions> {
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("relay-sessions".to_owned())
        .spawn(move || {
            let ask = SessionsAsk::capped(selected.as_deref(), scan, cap);
            let sdp = |c: &str| sdp_of(c);
            let routed = access.routing.as_deref().map(|routing| Routed {
                routing,
                sdp_of: &sdp,
            });
            let snapshot = relay_sessions_routed(
                access.relay.as_ref(),
                routed.as_ref(),
                &access.permit,
                &ask,
                sip_ended.as_ref(),
                &chrono::Utc::now,
            );
            // The receiver is gone when the view closed first: that ordinary
            // race is not an error.
            let _ = tx.send(snapshot);
        });
    // A thread that will not spawn leaves the view on its kept answer.
    let _ = spawned;
    rx
}

/// The list view's text: the kept answer with the cursor, the failure of a
/// newer snapshot above it with the kept answer's age, or a waiting line.
#[must_use]
pub fn compose_list(cache: &SessionsCache, now: Instant) -> String {
    let mut out = String::new();
    if let Some(failed) = &cache.failed {
        out.push_str(&failed.render_status());
        if let Some(at) = cache.answered_at {
            out.push_str(&format!(
                "Showing the last answer, from {} s ago.\n\n",
                now.saturating_duration_since(at).as_secs()
            ));
        }
    }
    match &cache.answered {
        Some(s) => {
            out.push_str(&s.render_status());
            out.push_str(&s.render_rows_matching(Some(cache.selected), cache.shown_verdicts()));
            out.push_str(
                "\nEnter opens the call under the cursor; a asks every held call once \
                 (up to the cap); p shows only calls never_received or stalled, or all.\n",
            );
        }
        None if cache.failed.is_none() => out.push_str("asking the relay…\n"),
        None => {}
    }
    out
}

/// The per-call view's text: that call's directions and sockets from the kept
/// answer, or a line saying it is being asked.
#[must_use]
pub fn compose_call(cache: &SessionsCache, call_id: &str) -> String {
    let call = cache
        .answered
        .as_ref()
        .and_then(|s| s.calls.iter().find(|c| c.call_id == call_id));
    match call {
        Some(c) => {
            let mut out = String::new();
            if let Some(failed) = &cache.failed {
                out.push_str(&failed.render_status());
            }
            out.push_str(&c.render());
            out.push_str("\nK compares each relay socket with what this capture saw.\n");
            out
        }
        None => format!("asking the relay about call {call_id}…\n"),
    }
}

pub use crate::output::query::relay_capture::{SocketCapture, Way};

/// The per-socket comparison: what the relay counted on each socket beside
/// what this capture saw sent to and from it. Two tiers side by side, never
/// subtracted. `captured` answers for a socket and a way, scoped to this
/// call by [`crate::output::query::relay_capture::captured_on`]: `linked` is
/// `None` when the capture holds no stream of this call there, and an
/// `unlinked` count is shown apart, labeled, never added to it.
#[must_use]
pub fn compose_socket_compare(
    call: &SessionCall,
    captured: &dyn Fn(&str, u16, Way) -> SocketCapture,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Call {}: relay sockets beside this capture",
        call.call_id
    );
    let _ = writeln!(
        out,
        "relay_reported is what the relay counted; sipnab_measured is what this capture saw.\n"
    );
    let shown =
        |v: Option<u64>, absent: &str| v.map_or_else(|| absent.to_string(), |n| n.to_string());
    // The capture's count for this call, and apart from it what streams
    // linked to no dialog carried on the socket: never added together.
    let measured = |c: SocketCapture| {
        let mut text = format!("sipnab_measured {}", shown(c.linked, "not captured"));
        if let Some(n) = c.unlinked {
            let _ = write!(text, "  not linked to a dialog {n}");
        }
        text
    };
    for tag in &call.tags {
        for s in &tag.sockets {
            let _ = writeln!(
                out,
                "{} {}:{} ({})",
                tag.tag, s.local_address, s.local_port, s.kind
            );
            let _ = writeln!(
                out,
                "  in:  relay_reported {}  {}",
                shown(s.ingress.packets, "not reported"),
                measured(captured(&s.local_address, s.local_port, Way::ToRelay)),
            );
            let _ = writeln!(
                out,
                "  out: relay_reported {}  {}",
                shown(s.egress.packets, "not reported"),
                measured(captured(&s.local_address, s.local_port, Way::FromRelay)),
            );
        }
    }
    out
}

/// The cadence, the worker and the texts, against relays that answer in
/// memory. Nothing here opens a socket.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::query::relay_sessions::{
        Counters, KernelVerdict, NotQueried, SessionSocket, SessionTag, SipDialog,
    };
    use crate::relay::reconcile::ReadOnlyRelay;
    use crate::relay::types::{ControlReply, Enumeration};
    use crate::security::transmit_guard::TransmitPermit;
    use std::sync::Mutex;
    use std::sync::mpsc::{self, TryRecvError};

    type TestError = Box<dyn std::error::Error>;

    /// A relay whose `list` blocks until the test releases it, recording
    /// that it was asked.
    struct GatedRelay {
        gate: Mutex<mpsc::Receiver<()>>,
        asked: Mutex<Vec<String>>,
    }

    impl ReadOnlyRelay for GatedRelay {
        fn list(&self, _: &TransmitPermit, limit: u32) -> anyhow::Result<ControlReply> {
            self.asked
                .lock()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .push(format!("list {limit}"));
            self.gate
                .lock()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .recv()
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(ControlReply::Calls(Enumeration {
                call_ids: vec!["a@example.invalid".to_string()],
                truncated: false,
            }))
        }
        fn query(&self, _: &TransmitPermit, c: &str) -> anyhow::Result<ControlReply> {
            anyhow::bail!("not asked for {c} in these tests")
        }
        fn statistics(&self, _: &TransmitPermit) -> anyhow::Result<ControlReply> {
            anyhow::bail!("never asked")
        }
        fn describe(&self) -> String {
            "gated".to_string()
        }
    }

    fn access(relay: Arc<GatedRelay>) -> Result<TuiRelayAccess, TestError> {
        let live = crate::capture::CaptureSource::Live {
            device: "eth0".to_string(),
        };
        Ok(TuiRelayAccess {
            relay,
            permit: TransmitPermit::for_source(&live).ok_or("a live source grants a permit")?,
            addr: "192.0.2.10:22222".parse()?,
            routing: None,
            holdings_max: None,
        })
    }

    /// The first refresh is due at once; the next after the interval, which
    /// is `--relay-stats-interval` when set and 2 s when not.
    #[test]
    fn a_refresh_is_due_at_open_and_then_every_interval() {
        let t0 = Instant::now();
        assert!(
            refresh_due(None, t0, None),
            "The first refresh is due at once"
        );
        assert!(
            !refresh_due(Some(t0), t0 + Duration::from_millis(1999), None),
            "The first refresh is due at once"
        );
        assert!(
            refresh_due(Some(t0), t0 + Duration::from_secs(2), None),
            "The first refresh is due at once"
        );
        assert!(
            !refresh_due(Some(t0), t0 + Duration::from_secs(4), Some(5)),
            "The first refresh is due at once"
        );
        assert!(
            refresh_due(Some(t0), t0 + Duration::from_secs(5), Some(5)),
            "The first refresh is due at once"
        );
    }

    /// The snapshot is taken on a worker: starting it returns while the relay
    /// has not answered, and the snapshot arrives once it does.
    #[test]
    fn starting_a_snapshot_returns_before_a_slow_relay_answers() -> Result<(), TestError> {
        let (release, gate) = mpsc::channel();
        let relay = Arc::new(GatedRelay {
            gate: Mutex::new(gate),
            asked: Mutex::new(Vec::new()),
        });
        let rx = spawn_snapshot(
            access(Arc::clone(&relay))?,
            None,
            false,
            crate::relay::scan_cap::scan_cap(None, None)?,
            Arc::new(|_: &str| false),
        );
        assert!(
            matches!(rx.try_recv(), Err(TryRecvError::Empty)),
            "nothing has arrived while the relay holds its answer"
        );
        release.send(())?;
        let snapshot = rx.recv_timeout(Duration::from_secs(10))?;
        assert!(snapshot.answered(), "The snapshot is taken on a worker");
        assert_eq!(
            snapshot.rows(),
            ["a@example.invalid"],
            "The snapshot is taken on a worker"
        );
        assert_eq!(
            *relay.asked.lock().map_err(|e| e.to_string())?,
            ["list 32"],
            "The snapshot is taken on a worker"
        );
        Ok(())
    }

    /// A snapshot with no rows queried, answered or not.
    fn snapshot(reach: &str, ids: &[&str]) -> RelaySessions {
        RelaySessions {
            relay: "relay (gated)".to_string(),
            obtained_at: "2026-11-04T12:00:00+00:00".to_string(),
            tier: "relay_reported".to_string(),
            reach: reach.to_string(),
            detail: (reach != "ok").then(|| "relay (gated) did not answer".to_string()),
            held: (reach == "ok").then_some(ids.len()),
            list_limit: 32,
            truncated: (reach == "ok").then_some(false),
            scan: false,
            cap: 32,
            cap_clamped: None,
            calls: Vec::new(),
            not_queried: ids
                .iter()
                .map(|c| NotQueried {
                    call_id: (*c).to_string(),
                    sip_dialog: SipDialog::NotSeenEnded,
                    engine: None,
                    reason: None,
                    listed: true,
                })
                .collect(),
            stall_seconds: 2,
            notes: Vec::new(),
            engines: None,
            filter: None,
            snapshot_id: None,
            changes: None,
        }
    }

    /// A refresh the relay does not answer keeps the last answer on screen,
    /// says the relay is unreachable, and gives the kept answer's age.
    #[test]
    fn an_unreachable_refresh_keeps_the_last_answer_with_its_age() -> Result<(), TestError> {
        let t0 = Instant::now();
        let mut cache = SessionsCache::default();
        let (tx, rx) = mpsc::channel();
        cache.rx = Some(rx);
        tx.send(snapshot("ok", &["a@example.invalid"]))?;
        cache.absorb(t0);
        let (tx, rx) = mpsc::channel();
        cache.rx = Some(rx);
        tx.send(snapshot("unreachable", &[]))?;
        cache.absorb(t0 + Duration::from_secs(4));
        assert!(
            !cache.pending(),
            "A refresh the relay does not answer keeps the last answer on screen, says the relay is unreachable, and gives the kept answer's age"
        );
        let text = compose_list(&cache, t0 + Duration::from_secs(7));
        assert!(
            text.contains("unreachable: relay (gated) did not answer"),
            "{text}"
        );
        assert!(text.contains("from 7 s ago"), "{text}");
        assert!(text.contains("> a@example.invalid"), "the kept row: {text}");
        Ok(())
    }

    /// The cursor stays on the rows there are, and names the call under it.
    #[test]
    fn the_cursor_is_clamped_and_names_its_call() {
        let mut cache = SessionsCache {
            answered: Some(snapshot("ok", &["b@example.invalid", "a@example.invalid"])),
            ..SessionsCache::default()
        };
        cache.move_cursor(5);
        assert_eq!(
            cache.selected, 1,
            "The cursor stays on the rows there are, and names the call under it"
        );
        assert_eq!(
            cache.selected_call().as_deref(),
            Some("b@example.invalid"),
            "The cursor stays on the rows there are, and names the call under it"
        );
        cache.move_cursor(-9);
        assert_eq!(
            cache.selected_call().as_deref(),
            Some("a@example.invalid"),
            "The cursor stays on the rows there are, and names the call under it"
        );
    }

    /// One answered call c@example.invalid whose caller socket 30000 counted
    /// `packets` of 172 bytes, its reply stamped at `at_ms`.
    fn counted(packets: u64, at_ms: u64) -> RelaySessions {
        let mut s = snapshot("ok", &[]);
        s.calls = vec![SessionCall {
            incarnation: None,
            answered_at: Some(Duration::from_millis(at_ms)),
            listed: true,
            call_id: "c@example.invalid".to_string(),
            outcome: "ok".to_string(),
            detail: None,
            sip_dialog: SipDialog::NotSeenEnded,
            sip_state: None,
            directions: Vec::new(),
            unjudged: None,
            tags: vec![SessionTag {
                tag: "caller-tag-1".to_string(),
                in_dialogue_with: Vec::new(),
                is_media_subscriber: false,
                sockets: vec![SessionSocket {
                    ingress_rate: None,
                    captured_rate: None,
                    local_address: "192.0.2.11".to_string(),
                    local_port: 30000,
                    media_index: Some(1),
                    kind: "rtp".to_string(),
                    endpoint: None,
                    ingress: Counters {
                        packets: Some(packets),
                        bytes: Some(packets * 172),
                        errors: None,
                    },
                    egress: Counters::default(),
                    last_packet: None,
                    kernel: KernelVerdict::Userspace,
                }],
            }],
            engine: None,
        }];
        s
    }

    /// Land `snapshot` in `cache` and absorb it with `capture` at `at_ms`.
    fn land(
        cache: &mut SessionsCache,
        snapshot: RelaySessions,
        at_ms: u64,
        capture: &crate::output::query::relay_sessions::CaptureCounts<'_>,
    ) -> Result<(), TestError> {
        let (tx, rx) = mpsc::channel();
        cache.rx = Some(rx);
        tx.send(snapshot)?;
        cache.absorb_rated(
            Instant::now(),
            Duration::from_millis(at_ms),
            Some(capture),
            None,
        );
        Ok(())
    }

    /// The selected call's sockets carry both tiers' rates from the second
    /// refresh, and the per-call view prints them.
    #[test]
    fn success_the_second_refresh_shows_both_rates_in_the_call_view() -> Result<(), TestError> {
        let mut cache = SessionsCache::default();
        let first = |_: &str, _: &str, _: u16| SocketCapture {
            linked: Some(0),
            linked_bytes: Some(0),
            ..SocketCapture::default()
        };
        let second = |_: &str, _: &str, _: u16| SocketCapture {
            linked: Some(100),
            linked_bytes: Some(16_000),
            ..SocketCapture::default()
        };
        land(&mut cache, counted(1000, 0), 0, &first)?;
        let text = compose_call(&cache, "c@example.invalid");
        assert!(
            text.contains("relay no rate yet: one answer so far; capture no rate yet"),
            "first refresh: {text}"
        );
        land(&mut cache, counted(1100, 2000), 2000, &second)?;
        let text = compose_call(&cache, "c@example.invalid");
        assert!(
            text.contains(
                "relay 50.0 pps, 68.8 kbps (UDP payload, RTP header included) over 2.000 s; \
                 capture 50.0 pps, 64.0 kbps (RTP payload only) over 2.000 s"
            ),
            "second refresh: {text}"
        );
        Ok(())
    }

    /// The TUI memory is bounded: a refresh never grows it past one entry
    /// per socket per tier.
    #[test]
    fn edge_refreshing_one_call_keeps_one_entry_per_tier() -> Result<(), TestError> {
        let mut cache = SessionsCache::default();
        let none = |_: &str, _: &str, _: u16| SocketCapture::default();
        for n in 0..50u64 {
            land(&mut cache, counted(n * 100, n * 2000), n * 2000, &none)?;
        }
        assert_eq!(cache.rates.relay.len(), 1, "one relay socket");
        assert!(
            cache.rates.capture.is_empty(),
            "nothing captured, nothing kept"
        );
        Ok(())
    }

    /// Each relay socket's counts sit beside what the capture saw on it, two
    /// tiers named and never subtracted; a socket the capture has no stream
    /// on says so instead of 0.
    #[test]
    fn the_socket_compare_sets_two_tiers_side_by_side() {
        let socket = |port: u16, packets_in: u64| SessionSocket {
            ingress_rate: None,
            captured_rate: None,
            local_address: "192.0.2.11".to_string(),
            local_port: port,
            media_index: Some(1),
            kind: "rtp".to_string(),
            endpoint: None,
            ingress: Counters {
                packets: Some(packets_in),
                bytes: None,
                errors: None,
            },
            egress: Counters::default(),
            last_packet: None,
            kernel: KernelVerdict::Userspace,
        };
        let call = SessionCall {
            incarnation: None,
            answered_at: None,
            listed: true,
            call_id: "c@example.invalid".to_string(),
            outcome: "ok".to_string(),
            detail: None,
            sip_dialog: SipDialog::NotSeenEnded,
            sip_state: None,
            directions: Vec::new(),
            unjudged: None,
            tags: vec![SessionTag {
                tag: "caller-tag-1".to_string(),
                in_dialogue_with: Vec::new(),
                is_media_subscriber: false,
                sockets: vec![socket(30000, 2250), socket(30002, 0)],
            }],
            engine: None,
        };
        let captured = |_: &str, port: u16, way: Way| match (port, way) {
            (30000, Way::ToRelay) => SocketCapture {
                linked: Some(2249),
                linked_bytes: Some(359_840),
                ..SocketCapture::default()
            },
            _ => SocketCapture::default(),
        };
        let text = compose_socket_compare(&call, &captured);
        assert!(
            text.contains("caller-tag-1 192.0.2.11:30000 (rtp)\n  in:  relay_reported 2250  sipnab_measured 2249"),
            "{text}"
        );
        assert!(
            text.contains(
                "192.0.2.11:30002 (rtp)\n  in:  relay_reported 0  sipnab_measured not captured"
            ),
            "{text}"
        );
        assert!(text.contains("out: relay_reported not reported"), "{text}");
        assert!(
            !text.contains("difference") && !text.contains(" 1\n"),
            "{text}"
        );
    }

    /// One engine that lists `m-1@example.invalid` and holds it.
    struct Holder(&'static str);

    impl ReadOnlyRelay for Holder {
        fn list(&self, _: &TransmitPermit, _: u32) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Calls(Enumeration {
                call_ids: vec!["m-1@example.invalid".to_string()],
                truncated: false,
            }))
        }
        fn query(&self, _: &TransmitPermit, c: &str) -> anyhow::Result<ControlReply> {
            Ok(ControlReply::Call(crate::relay::types::CallView {
                incarnation: None,
                call_id: c.to_string(),
                tags: Vec::new(),
            }))
        }
        fn statistics(&self, _: &TransmitPermit) -> anyhow::Result<ControlReply> {
            anyhow::bail!("never asked")
        }
        fn describe(&self) -> String {
            self.0.to_string()
        }
    }

    /// With an engine rule the view's snapshot lists every engine and asks
    /// the call's own engine, chosen from the SDP the view hands it.
    #[test]
    fn a_snapshot_with_an_engine_rule_asks_the_calls_engine() -> Result<(), TestError> {
        use crate::relay::engines::{
            Connect, EngineMap, EngineRouting, EngineRow, EngineRule, SdpSighting,
        };
        let rows = vec![
            "203.0.113.5 30000-39999 192.0.2.5:2223".parse::<EngineRow>()?,
            "203.0.113.5 40000-49999 192.0.2.6:2223".parse::<EngineRow>()?,
        ];
        let connect: Connect = Arc::new(|_| Arc::new(Holder("engine-b")));
        let live = crate::capture::CaptureSource::Live {
            device: "eth0".to_string(),
        };
        let access = TuiRelayAccess {
            relay: Arc::new(Holder("engine-a")),
            permit: TransmitPermit::for_source(&live).ok_or("a live source grants a permit")?,
            addr: "192.0.2.5:2223".parse()?,
            routing: Some(Arc::new(EngineRouting::new(
                EngineRule::Map(EngineMap::new(rows)?),
                "192.0.2.5:2223".parse()?,
                false,
                connect,
            ))),
            holdings_max: None,
        };
        let sdp_of: crate::relay::engines::SdpLookup = Arc::new(|_: &str| {
            vec![SdpSighting {
                at: chrono::DateTime::UNIX_EPOCH,
                from_request: true,
                address: "203.0.113.5".to_string(),
                port: 40010,
            }]
            .into()
        });
        let rx = spawn_snapshot_for(
            access,
            Some("m-1@example.invalid".to_string()),
            false,
            crate::relay::scan_cap::scan_cap(None, None)?,
            Arc::new(|_: &str| false),
            sdp_of,
        );
        let snapshot = rx.recv_timeout(Duration::from_secs(10))?;
        assert_eq!(
            snapshot.engines.as_ref().map(Vec::len),
            Some(2),
            "a snapshot with an engine rule asks the calls engine"
        );
        let engine = snapshot
            .calls
            .first()
            .and_then(|c| c.engine.as_ref())
            .ok_or("the call names its engine")?;
        assert_eq!(
            engine.asked.as_deref(),
            Some("relay (engine-b)"),
            "a snapshot with an engine rule asks the calls engine"
        );
        assert!(engine.held_by_several_engines, "both engines list it");
        Ok(())
    }

    /// With `p` on, the list shows the problem calls only, the cursor moves
    /// over them alone.
    #[test]
    fn problems_only_lists_and_selects_the_problem_calls_alone() {
        use crate::output::query::relay_join::fixtures::{one_way, stalled, two_way};
        use crate::output::query::relay_sessions::judge_call;
        let mut s = snapshot("ok", &[]);
        s.calls = vec![
            judge_call(&two_way("a-fine@example.invalid"), SipDialog::NotSeenEnded),
            judge_call(
                &stalled("b-stalled@example.invalid"),
                SipDialog::NotSeenEnded,
            ),
            judge_call(
                &one_way("c-silent@example.invalid"),
                SipDialog::NotSeenEnded,
            ),
        ];
        s.held = Some(3);
        let mut cache = SessionsCache {
            answered: Some(s),
            ..SessionsCache::default()
        };
        cache.toggle_problems_only();
        let text = compose_list(&cache, Instant::now());
        assert!(!text.contains("a-fine"), "{text}");
        let silent = text.find("> c-silent").unwrap_or(usize::MAX);
        let stalled_at = text.find("b-stalled").unwrap_or(0);
        assert!(silent < stalled_at, "never received sorts first: {text}");
        cache.move_cursor(5);
        assert_eq!(
            cache.selected_call().as_deref(),
            Some("b-stalled@example.invalid"),
            "the cursor stops on the last problem row"
        );
    }

    /// Each refresh says what changed since the answer before it, and marks
    /// the rows of the calls that changed.
    #[test]
    fn a_refresh_marks_what_changed_since_the_last() -> Result<(), TestError> {
        use crate::output::query::relay_join::fixtures::{Holding, scan, stalled, two_way};
        let none = |_: &str, _: &str, _: u16| SocketCapture::default();
        let mut cache = SessionsCache::default();
        land(
            &mut cache,
            scan(&Holding::of(vec![two_way("a@example.invalid")]), 32)?,
            0,
            &none,
        )?;
        let first = compose_list(&cache, Instant::now());
        assert!(
            !first.contains("Changes since"),
            "nothing to compare yet: {first}"
        );
        land(
            &mut cache,
            scan(
                &Holding::of(vec![
                    stalled("a@example.invalid"),
                    two_way("b@example.invalid"),
                ]),
                32,
            )?,
            2000,
            &none,
        )?;
        let text = compose_list(&cache, Instant::now());
        assert!(text.contains("  + b@example.invalid (new)"), "{text}");
        assert!(text.contains("a@example.invalid  changed  from"), "{text}");
        assert!(text.contains("b@example.invalid  new  from"), "{text}");
        Ok(())
    }

    /// A refresh the relay does not answer keeps the chain: the next answer
    /// is compared with the last one shown.
    #[test]
    fn a_failed_refresh_does_not_break_the_comparison() -> Result<(), TestError> {
        use crate::output::query::relay_join::fixtures::{Holding, scan, two_way};
        let none = |_: &str, _: &str, _: u16| SocketCapture::default();
        let mut cache = SessionsCache::default();
        land(
            &mut cache,
            scan(&Holding::of(vec![two_way("a@example.invalid")]), 32)?,
            0,
            &none,
        )?;
        land(&mut cache, snapshot("unreachable", &[]), 1000, &none)?;
        land(
            &mut cache,
            scan(
                &Holding::of(vec![
                    two_way("a@example.invalid"),
                    two_way("b@example.invalid"),
                ]),
                32,
            )?,
            2000,
            &none,
        )?;
        let c = cache
            .answered
            .as_ref()
            .and_then(|s| s.changes.clone())
            .ok_or("compared")?;
        assert_eq!(
            c.added,
            ["b@example.invalid"],
            "compared with the first answer"
        );
        Ok(())
    }
}
