// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Dialog store for tracking concurrent SIP conversations.
//!
//! [`DialogStore`] is the central data structure that receives parsed SIP
//! messages and routes them to the appropriate [`SipDialog`]. It handles
//! dialog creation, state machine updates, timing, SDP tracking,
//! retransmission detection, and capacity-based eviction.

use indexmap::IndexMap;

use super::SipMessage;
use super::call_reuse::{NEWEST_CALLS, Owner, identity, owner, starts_new_call};
use super::dialog::{DialogState, SipDialog, update_state};
use super::method::SipMethod;
use super::sdp::SdpRead;
use super::sdp_timeline::{track_sdp_read, track_transfer_indexed};
use super::timing::update_timing;
use crate::event_counts::{ABANDONED_SWEEPS, Before, DialogCounts, Look, QUIET_SWEEPS};
use crate::rtp::diagnosis::{CaptureMedia, MediaContext, diagnose_media};
use crate::rtp::stream::RtpStream;
use crate::rtp::stream_store::StreamStore;

/// Default maximum messages stored per dialog (D17 defense-in-depth).
pub const DEFAULT_MAX_MESSAGES_PER_DIALOG: usize = 500;

/// Runtime-configurable limit (set once at startup from config).
static MAX_MESSAGES_PER_DIALOG: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_MAX_MESSAGES_PER_DIALOG);

/// Set the per-dialog message limit from configuration. Call once at startup.
///
/// # Arguments
///
/// * `limit` — Maximum number of messages retained per dialog.
///
/// # Side effects
///
/// Stores `limit` into the process-wide `MAX_MESSAGES_PER_DIALOG` atomic
/// (relaxed ordering), affecting every `DialogStore` in the process from
/// the next message onward.
pub fn set_max_messages_per_dialog(limit: usize) {
    MAX_MESSAGES_PER_DIALOG.store(limit, std::sync::atomic::Ordering::Relaxed);
}

/// The per-dialog message limit the message path applies now.
fn max_messages_per_dialog() -> usize {
    MAX_MESSAGES_PER_DIALOG.load(std::sync::atomic::Ordering::Relaxed)
}

/// How many dialog keys refused by method are remembered (see
/// `DialogStore::method_refused`).
const METHOD_REFUSED_CAP: usize = 65_536;

/// The most recent `cap` keys remembered, oldest forgotten first, one at a
/// time: remembering one more key at the cap forgets exactly the oldest.
/// Both operations are O(1).
#[derive(Debug, Default)]
struct RecentKeys {
    /// The keys, oldest first.
    order: std::collections::VecDeque<std::sync::Arc<str>>,
    /// The same keys, for lookup.
    set: std::collections::HashSet<std::sync::Arc<str>, ahash::RandomState>,
}

impl RecentKeys {
    /// Whether `key` is among the remembered keys.
    fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }

    /// Remember `key` (a key already remembered is left in place), keeping
    /// at most `cap` keys (at least one).
    fn remember(&mut self, key: &str, cap: usize) {
        if self.set.contains(key) {
            return;
        }
        while self.order.len() >= cap.max(1) {
            match self.order.pop_front() {
                Some(old) => {
                    self.set.remove(&old);
                }
                None => break,
            }
        }
        let key: std::sync::Arc<str> = std::sync::Arc::from(key);
        self.set.insert(key.clone());
        self.order.push_back(key);
    }
}

/// The method lists applied at ingest by every [`DialogStore`] built after
/// [`set_method_filter`]: `(drop, only)`; see [`DialogStore::set_drop_methods`]
/// and [`DialogStore::set_only_methods`].
static METHOD_FILTER: std::sync::OnceLock<(Vec<String>, Vec<String>)> = std::sync::OnceLock::new();

#[cfg(test)]
thread_local! {
    /// Test-only per-thread count of [`DialogStore::capture_now`] calls (a
    /// scan of every dialog), asserted by the call list's per-frame tests.
    pub(crate) static CAPTURE_NOW_CALLS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Filter SIP messages by method at ingest, in every [`DialogStore`] built
/// after this call: `drop` (`--drop-method`, `[capture] drop_methods`) and
/// `only` (`--only-method`, `[capture] only_methods`). Call once at startup;
/// a second call is ignored. Methods compare case-insensitively.
pub fn set_method_filter(drop: Vec<String>, only: Vec<String>) {
    let _ = METHOD_FILTER.set((normalize_methods(drop), normalize_methods(only)));
}

/// Upper-case, trimmed, empty entries removed, each method once.
fn normalize_methods(methods: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in methods {
        let m = m.trim().to_ascii_uppercase();
        if !m.is_empty() && !out.contains(&m) {
            out.push(m);
        }
    }
    out
}

/// Reason a dialog was correlated to another.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CorrelationReason {
    /// Matched via the RFC 7989 `Session-ID` header.
    ///
    /// The strongest of the three, and the only one that crosses a B2BUA by
    /// design: an SBC rewrites Call-ID and Via branch, and RFC 7989 exists so
    /// the session identifier survives that. Scored the same 100 as
    /// [`Self::XCallId`] because both are identifier matches rather than
    /// guesses, but reported separately — one is a standard, the other a vendor
    /// convention, and a reader deciding how much to trust a call tree needs to
    /// know which they have.
    SessionId,
    /// Matched via the RFC 8866 SDP origin tuple.
    ///
    /// An identifier comparison, not a guess — but it identifies the MEDIA
    /// SESSION rather than the dialog, and any SBC that re-originates SDP
    /// rewrites it. So it is scored below the dedicated correlation headers and
    /// above a shared Via branch, which crosses a B2BUA not at all.
    ///
    /// Compares the whole uniqueness tuple the RFC defines, never `sess-id`
    /// alone: the RFC recommends deriving `sess-id` from a timestamp, so two
    /// unrelated calls from one user agent in the same second can share it.
    ///
    /// The tuple alone is not enough either: SIPp and some endpoints write one
    /// origin into every call. A shared tuple counts only when the two legs
    /// were open at one time and the store shows no reuse of the tuple, by the
    /// rule in [`crate::sip::sdp_origin`].
    SdpOrigin,
    /// Matched via X-Call-ID header.
    XCallId,
    /// One leg's RFC 7315 `related-icid` names the other leg's `icid-value`.
    ///
    /// The B2BUA case, in the parameter the RFC provides for it. [RFC 7315 section 4.6.4.1](https://www.rfc-editor.org/rfc/rfc7315.html#section-4.6.4.1): a
    /// UAS acting as a B2BUA *MAY* add `related-icid`, whose *"value is the
    /// icid value of the original dialog towards the remote end"*. So a match
    /// here is an intermediary DECLARING the link rather than sipnab inferring
    /// one, which is why it outranks plain [`Self::ChargingVectorIcid`].
    ///
    /// Scored 95, below both 100s. `Session-ID` is a Proposed Standard whose
    /// purpose is surviving intermediaries and whose match is symmetric set
    /// intersection; `X-Call-ID` only exists because an operator deliberately
    /// configured a header to mean "this is the other leg". `related-icid` is
    /// standardized, which beats a vendor convention, but it is optional, it is
    /// a one-way pointer, and it lives in a header that [RFC 7315 section 4.6.2.2](https://www.rfc-editor.org/rfc/rfc7315.html#section-4.6.2.2) explicitly permits
    /// the next hop to modify.
    ChargingVectorRelatedIcid,
    /// Two legs carry the same RFC 7315 `icid-value`.
    ///
    /// An identifier comparison — [RFC 7315 section 4.6](https://www.rfc-editor.org/rfc/rfc7315.html#section-4.6) requires the value to be globally
    /// unique, a real normative MUST — but read what it identifies: *"a dialog
    /// or a transaction outside a dialog"*. A B2BUA is two dialogs, so a
    /// CONFORMANT one emits two different icids and this strategy is silent
    /// across it. Equality across two differing Call-IDs therefore means some
    /// intermediary copied a per-dialog identifier onto a second dialog: useful
    /// where it happens, and a vendor behavior rather than anything an RFC
    /// grants.
    ///
    /// Scored 85, between [`Self::SdpOrigin`] (90) and [`Self::ViaBranch`]
    /// (80). Below the SDP origin tuple because that tuple's uniqueness is
    /// structural and its failure mode is silence, whereas this is a value the
    /// next hop MAY rewrite and whose semantic scope (one dialog) is not what
    /// it is being used for (two). Above a shared Via branch because a branch
    /// match is a transaction coincidence with no uniqueness requirement behind
    /// it, and this at least carries a MUST.
    ChargingVectorIcid,
    /// Matched via shared Via branch parameter.
    ViaBranch,
    /// Matched via endpoint overlap + timing heuristic.
    TimingHeuristic,
    /// One leg's Call-ID is the other's, encoded by OpenSIPS
    /// `topology_hiding("C")`, decoded with the configured secret, and the From
    /// tags agree. See `crate::sip::th_callid` (`tls` builds) for the encoding
    /// and for why the tag check, not the decode, is what rules out a false
    /// join.
    TopologyHidingCallid,
    /// OpenSIPS named the two Call-IDs as one call's two legs, in an
    /// `E_SIPNAB_TH_MAP` event sent to the HEP listener. See
    /// [`crate::sip::th_mapping`].
    TopologyHidingMapping,
}

impl CorrelationReason {
    /// Every strategy, in declaration order.
    ///
    /// The vocabulary a reader is promised: `tests/vocabulary_lists_test.rs`
    /// holds every prose list of strategy names in `src/` to it, and checks
    /// that it names each variant of this enum. Without it, the doc comments
    /// that feed the OpenAPI and MCP schemas listed eight strategies after
    /// `th_callid_mapping` became the ninth.
    pub const ALL: [Self; 9] = [
        Self::SessionId,
        Self::SdpOrigin,
        Self::XCallId,
        Self::ChargingVectorRelatedIcid,
        Self::ChargingVectorIcid,
        Self::ViaBranch,
        Self::TimingHeuristic,
        Self::TopologyHidingCallid,
        Self::TopologyHidingMapping,
    ];

    /// The wire name for this strategy, and whether it is an identifier
    /// comparison rather than a guess.
    ///
    /// Lives here, beside the enum, because more than one surface reports it
    /// and a second copy of the mapping is how `timing_heuristic` ends up
    /// labeled an identifier match on one tool and a guess on another. The
    /// name is part of sipnab's wire contract: `find_correlated` and
    /// `get_call_tree` both return it, and an agent selecting on it must get
    /// one vocabulary.
    ///
    /// # Returns
    ///
    /// `(strategy, identifier_match)`. `identifier_match` is `false` for
    /// exactly one variant — [`Self::TimingHeuristic`] — and that split is the
    /// whole point: every other strategy compares a value two legs both carry,
    /// while that one infers a link from endpoint overlap and elapsed time, on
    /// which a busy server routinely puts unrelated calls.
    pub fn strategy(&self) -> (&'static str, bool) {
        match self {
            Self::SessionId => ("session_id", true),
            Self::XCallId => ("x_call_id", true),
            // An identifier comparison, so `true` — but of the MEDIA SESSION
            // rather than the dialog. It is the whole RFC 8866 uniqueness
            // tuple, never `sess-id` alone, and it is reported only when
            // `crate::sip::sdp_origin` finds the tuple is not reused.
            Self::SdpOrigin => ("sdp_origin", true),
            // Both charging-vector strategies compare identifiers, so both are
            // `true` — and they are two names rather than one because they are
            // two claims. RFC 7315's `related-icid` is an intermediary
            // DECLARING the link across a B2BUA; plain `icid-value` equality is
            // an intermediary having copied a per-dialog identifier onto a
            // second dialog, which no RFC grants.
            //
            // Neither value leaves the server. RFC 7315 §4.6's own suggested
            // construction embeds the generating proxy's hostname or address in
            // the icid, so it is treated as operator-internal, not as an opaque
            // token.
            Self::ChargingVectorRelatedIcid => ("charging_vector_related_icid", true),
            Self::ChargingVectorIcid => ("charging_vector_icid", true),
            Self::ViaBranch => ("via_branch", true),
            Self::TimingHeuristic => ("timing_heuristic", false),
            // The decoded value is compared exactly, and the From tags must
            // match as well, so it is an identifier comparison.
            Self::TopologyHidingCallid => ("th_callid_decoded", true),
            // OpenSIPS stated the pair; both Call-IDs are compared exactly.
            Self::TopologyHidingMapping => ("th_callid_mapping", true),
            // NO CATCH-ALL, deliberately. `CorrelationReason` is
            // `#[non_exhaustive]` for external crates, but this match lives in
            // the defining crate, so it is checked exhaustively: a new strategy
            // is a COMPILE ERROR here rather than something that quietly
            // reports as "unknown, not an identifier". Whoever adds the next
            // strategy has to decide, in this file, whether it is an identifier
            // match — which is exactly the decision that must not be made by
            // default.
        }
    }

    /// The strategy's confidence, 0-100: what `find_correlated` and a fleet
    /// center's cross-member join both score it. Exhaustive, like
    /// [`Self::strategy`].
    #[must_use]
    pub fn score(&self) -> u8 {
        match self {
            Self::SessionId
            | Self::XCallId
            | Self::TopologyHidingCallid
            | Self::TopologyHidingMapping => 100,
            Self::ChargingVectorRelatedIcid => 95,
            Self::SdpOrigin => 90,
            Self::ChargingVectorIcid => 85,
            Self::ViaBranch => 80,
            Self::TimingHeuristic => 50,
        }
    }

    /// How the link was made: see [`CorrelationMethod`].
    ///
    /// Exhaustive, like [`Self::strategy`], so a new strategy must choose.
    #[must_use]
    pub fn method(&self) -> CorrelationMethod {
        match self {
            Self::TopologyHidingCallid => CorrelationMethod::Decoded,
            Self::TopologyHidingMapping => CorrelationMethod::Mapping,
            // Each compares a value carried in a SIP header both legs have:
            // a header the operator named, `Session-ID`, `P-Charging-Vector`
            // or `Via`.
            Self::XCallId
            | Self::SessionId
            | Self::ChargingVectorRelatedIcid
            | Self::ChargingVectorIcid
            | Self::ViaBranch => CorrelationMethod::Header,
            Self::SdpOrigin => CorrelationMethod::Sdp,
            Self::TimingHeuristic => CorrelationMethod::Timing,
        }
    }
}

/// How a correlation was made, one level coarser than the strategy: what the
/// two legs were compared on.
///
/// The strategy name says WHICH rule matched; this says what kind of evidence
/// it was, so an operator can tell an exact join from a guess at a glance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CorrelationMethod {
    /// An OpenSIPS topology-hiding Call-ID, decoded with the configured
    /// secret, equals the other leg's Call-ID, and the From tags agree.
    Decoded,
    /// OpenSIPS named the two Call-IDs as one call's legs in an
    /// `E_SIPNAB_TH_MAP` event.
    Mapping,
    /// The two legs carry the same value in a SIP header: a header named in
    /// `[sip] xcid_headers`, `Session-ID`, `P-Charging-Vector` or a `Via`
    /// branch.
    Header,
    /// The two legs carry the same SDP origin ([RFC 8866 section 5.2](https://www.rfc-editor.org/rfc/rfc8866.html#section-5.2)).
    Sdp,
    /// The two legs started close together and share an endpoint. A guess.
    Timing,
}

impl CorrelationMethod {
    /// Every method, in declaration order. See [`CorrelationReason::ALL`]
    /// for the test that holds prose lists to it.
    pub const ALL: [Self; 5] = [
        Self::Decoded,
        Self::Mapping,
        Self::Header,
        Self::Sdp,
        Self::Timing,
    ];

    /// The wire name: `decoded`, `mapping`, `header`, `sdp` or `timing`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decoded => "decoded",
            Self::Mapping => "mapping",
            Self::Header => "header",
            Self::Sdp => "sdp",
            Self::Timing => "timing",
        }
    }
}

impl std::fmt::Display for CorrelationMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A correlated dialog with a confidence score.
#[derive(Debug, Clone)]
pub struct CorrelationResult<'a> {
    /// The correlated dialog.
    pub dialog: &'a SipDialog,
    /// Confidence score (0-100).
    pub score: u8,
    /// Why this dialog was considered correlated.
    pub reason: CorrelationReason,
}

/// What [`DialogStore::find_correlated_scored`] reads off one source dialog
/// before it compares the source with the candidates: read once per source,
/// not once per candidate.
struct CorrelationSource<'a> {
    /// The source dialog.
    dialog: &'a SipDialog,
    /// Correlation-header values the source carried, every configured name.
    x_call_ids: std::collections::HashSet<&'a str>,
    /// Every RFC 7989 `Session-ID` the source carried.
    src_session_ids: Vec<crate::sip::session_id::SessionId>,
    /// Every RFC 7315 `icid-value` the source carried.
    src_icids: std::collections::HashSet<std::borrow::Cow<'a, str>>,
    /// Every RFC 7315 `related-icid` the source carried.
    src_related_icids: std::collections::HashSet<std::borrow::Cow<'a, str>>,
    /// Via branches of the source's INVITE messages.
    src_branches: std::collections::HashSet<&'a str>,
    /// The source's two endpoint addresses.
    src_ips: [std::net::IpAddr; 2],
    /// Whether the source is an INVITE dialog.
    is_invite: bool,
    /// The topology-hiding decoder and the source decoded by it.
    #[cfg(feature = "tls")]
    src_th: Option<(
        &'a crate::sip::th_callid::ThCallid,
        crate::sip::th_callid::Decode,
    )>,
}

impl CorrelationResult<'_> {
    /// The strategy's name, whether it compared identifiers, and -- for a
    /// timing guess only -- the observed creation gap against `source_created`
    /// in milliseconds.
    ///
    /// One place, so `find_correlated`, `get_call_tree` and the REST route
    /// cannot disagree about whether a strategy is an identifier match, and the
    /// gap is attached only where it IS the evidence: on an identifier match it
    /// would be a number with no bearing on why they matched.
    pub fn strategy_and_gap(
        &self,
        source_created: Option<chrono::DateTime<chrono::Utc>>,
    ) -> (&'static str, bool, Option<i64>) {
        let (strategy, identifier_match) = self.reason.strategy();
        let observed_gap_ms = (!identifier_match)
            .then(|| {
                source_created.map(|src| (self.dialog.created_at - src).num_milliseconds().abs())
            })
            .flatten();
        (strategy, identifier_match, observed_gap_ms)
    }
}

/// One leg of a correlation tree: which dialog, and how the walk reached it.
///
/// Carries only the edge -- the Call-IDs and the strategy -- not the dialog's
/// rendering, so each surface (`get_call_tree`, the REST tree route) attaches
/// its own dialog projection to the same walk.
#[derive(Debug, Clone)]
pub struct TreeLeg {
    /// Call-ID of this leg.
    pub call_id: String,
    /// Hops from the root. Zero for the root itself.
    pub depth: u32,
    /// The leg this one was correlated FROM. `None` for the root.
    pub parent_call_id: Option<String>,
    /// Confidence of the edge from the parent. `None` for the root.
    pub score: Option<u8>,
    /// Which strategy matched this edge. `None` for the root.
    pub strategy: Option<&'static str>,
    /// How the edge was made (see [`CorrelationMethod`]). `None` for the
    /// root.
    pub method: Option<CorrelationMethod>,
    /// Whether the edge is an identifier comparison rather than a guess. `None`
    /// for the root, which the caller named rather than the walk matching.
    pub identifier_match: Option<bool>,
    /// Whether the walk continued THROUGH this leg. False on a leg reached by a
    /// timing guess, and on any leg the cap cut the walk short of -- the two
    /// produce the same leaf shape for opposite reasons.
    pub followed: bool,
    /// This leg's own OpenSIPS topology-hiding status (see
    /// [`DialogStore::th_callid_status`]). `None` when it is not a hidden leg.
    pub th_callid: Option<ThCallidStatus>,
}

/// The correlation graph reachable from one dialog, breadth-first.
///
/// Returned by [`DialogStore::correlation_tree`]. The one walk both
/// `get_call_tree` and the REST `/v1/dialogs/{id}/tree` route render, so the two
/// surfaces cannot disagree about the shape of a call.
#[derive(Debug, Clone)]
pub struct CorrelationTree {
    /// Every leg found, ordered by depth then creation time then Call-ID.
    pub legs: Vec<TreeLeg>,
    /// Deepest hop count reached.
    pub max_depth: u32,
    /// True when the leg cap stopped the walk before it ran out of legs.
    pub truncated: bool,
    /// How many edges are timing guesses rather than identifier matches.
    pub heuristic_edges: usize,
    /// Total SIP messages across every leg -- the size of the merged ladder.
    pub total_messages: usize,
    /// Earliest leg creation time in the tree.
    pub first_activity: Option<chrono::DateTime<chrono::Utc>>,
    /// Latest leg update time in the tree.
    pub last_activity: Option<chrono::DateTime<chrono::Utc>>,
}
/// How messages are grouped into tracked units (`--dialog-track`).
///
/// See `docs/design/dialog-tracking-modes.md`. The short version: `CallId` is
/// RFC 3261 dialog identity and is right for ordinary traffic; `Branch` groups
/// by transaction instead, which is what load generators and proxies-under-test
/// need when one Call-ID is reused across many transactions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DialogTracking {
    /// Group by Call-ID — one tracked unit per dialog.
    #[default]
    CallId,
    /// Group by Call-ID + top-Via branch — one tracked unit per transaction.
    ///
    /// A single call becomes several units: RFC 3261 gives the ACK to a 2xx a
    /// new branch ([RFC 3261 section 17.1.1.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.1.3)) and the BYE another. That is the transaction view
    /// working as intended, not a bug.
    Branch,
}

impl std::str::FromStr for DialogTracking {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "call-id" | "callid" | "call_id" => Ok(Self::CallId),
            "branch" => Ok(Self::Branch),
            other => Err(format!(
                "unknown dialog-tracking method '{other}' (expected 'call-id' or 'branch')"
            )),
        }
    }
}

/// In-memory store of active and completed SIP dialogs.
///
/// # Lock Ordering
///
/// When both `DialogStore` and `StreamStore` are held under `RwLock`,
/// always acquire `DialogStore` first, then `StreamStore`. This prevents
/// deadlocks between the capture/processing thread and the API/TUI threads.
///
/// Dialogs are indexed by Call-ID for O(1) lookup. When the store reaches
/// its capacity limit and `rotate` is enabled, the oldest dialog is evicted
/// to make room for new ones.
///
/// # Examples
///
/// ```
/// use sipnab::{DialogStore, DialogState};
/// use sipnab::net::TransportProto;
/// use sipnab::sip::parser::parse_sip;
/// use std::net::{IpAddr, Ipv4Addr};
///
/// let raw = b"INVITE sip:bob@example.com SIP/2.0\r\n\
///     Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n\
///     From: <sip:alice@example.com>;tag=a1\r\n\
///     To: <sip:bob@example.com>\r\n\
///     Call-ID: demo@example.com\r\n\
///     CSeq: 1 INVITE\r\n\
///     Content-Length: 0\r\n\r\n";
/// let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
/// let msg = parse_sip(raw, chrono::Utc::now(), ip, ip, 5060, 5060, TransportProto::Udp)?;
///
/// let mut store = DialogStore::new(10_000, false);
/// store.process_message(msg);
/// assert_eq!(store.len(), 1);
///
/// let dialog = store.get("demo@example.com").expect("dialog tracked by Call-ID");
/// assert_eq!(*dialog.state(), DialogState::Trying);
/// # Ok::<(), sipnab::ParseError>(())
/// ```
#[derive(Debug)]
pub struct DialogStore {
    /// All tracked dialogs, keyed by Call-ID in insertion order.
    dialogs: IndexMap<String, SipDialog, ahash::RandomState>,
    /// How messages are grouped into tracked units.
    tracking: DialogTracking,
    /// Under `Branch` tracking, each Call-ID that has a unit keyed
    /// `Call-ID` + newline + branch, and the key of the first such unit in
    /// the map's order: what [`Self::find_dialog`] answers for the Call-ID
    /// when no unit has the bare Call-ID as its key. Empty under `CallId`
    /// tracking. Kept by [`Self::note_unit_at`] on insert and rebuilt by
    /// [`Self::rebuild_first_units`] after anything that removes or reorders
    /// units.
    first_units: std::collections::HashMap<String, String, ahash::RandomState>,
    /// Each Call-ID more than one call used, and those calls. Empty in a
    /// capture that keeps RFC 3261's rule, which is what the message path
    /// asks first. Under `CallId` tracking only.
    reused: std::collections::HashMap<String, ReusedCallId, ahash::RandomState>,
    /// Maximum number of dialogs to retain.
    max_dialogs: usize,
    /// Whether to evict the oldest dialog when at capacity.
    rotate: bool,
    /// Lifetime count of dialogs OPENED, split by the method that opened
    /// them. Only ever rises; nothing removes from it.
    ///
    /// `dialogs.len()` is occupancy, and a rate built on occupancy reads zero
    /// on exactly the server an operator is asking about: at the cap, `len()`
    /// is pinned while calls arrive and leave, and below the cap it cancels
    /// out whenever completions match arrivals. The split is stored rather
    /// than a bare total because the total is its sum — two counters for one
    /// fact is how the two come to disagree.
    dialogs_opened_by_method: std::collections::BTreeMap<String, u64>,
    /// Lifetime count of messages dropped by [`compact_idle`]
    /// (DialogStore::compact_idle) — observability for long-run memory
    /// behavior.
    idle_messages_evicted: u64,
    /// Lifetime count of NEW dialogs REJECTED because the store was at
    /// capacity with `rotate` disabled — the observability sibling of
    /// `idle_messages_evicted`. In rotate mode nothing is rejected (the
    /// oldest is evicted instead), so this stays zero there and
    /// `capacity_dialogs_evicted` moves instead.
    ///
    /// One per refused dialog, which is one per tracking key (Call-ID), not
    /// one per message: a refused call's provisional responses, `200 OK`,
    /// `ACK` and `BYE` are the same refused dialog (see [`Self::refused`]).
    capacity_dialogs_dropped: u64,
    /// The keys refused at capacity, most recent last, so a refused dialog's
    /// later messages are not counted as more refusals. Holds at most
    /// `max_dialogs` keys, the oldest forgotten first: a key refused, then
    /// forgotten behind that many newer refusals, then seen again counts
    /// again. Bounded by the cap for the reason the dialogs are.
    refused: indexmap::IndexSet<String, ahash::RandomState>,
    /// Lifetime count of dialogs DISCARDED by drop-oldest rotation — the
    /// default disposal policy, and until this field existed the only one
    /// that counted nothing.
    ///
    /// Kept separate from `capacity_dialogs_dropped` because the two losses
    /// are not interchangeable: rejecting the newest keeps a complete record
    /// of the earliest calls, while evicting the oldest keeps a complete
    /// record of the latest. An operator reading "5000 dialogs lost to
    /// capacity" needs to know which end of the capture is missing.
    capacity_dialogs_evicted: u64,
    /// What `/metrics` publishes as counters about these dialogs.
    counts: DialogCounts,
    /// Methods dropped at ingest: a request with one of these methods, and
    /// every reply whose CSeq names one, never reaches a dialog. Upper case.
    drop_methods: Vec<String>,
    /// When not empty, the only methods kept at ingest (requests by their
    /// method, replies by their CSeq method). Upper case.
    only_methods: Vec<String>,
    /// Lifetime count of messages dropped by [`Self::drop_methods`] and
    /// [`Self::only_methods`].
    messages_dropped_by_method: u64,
    /// Dialog keys (Call-IDs) refused by method, so every later message of
    /// such a dialog is dropped too. Bounded: the most recent
    /// [`METHOD_REFUSED_CAP`] are remembered; one more forgets the oldest,
    /// whose later messages are then decided again by their own method.
    method_refused: RecentKeys,
    /// How many keys `method_refused` remembers: [`METHOD_REFUSED_CAP`]
    /// (tests set a smaller one).
    method_refused_cap: usize,
    /// Mutation counter for cache invalidation — see [`Self::generation`].
    generation: u64,
    /// The change sequence: the number of the last change stamped on a
    /// dialog (see [`SipDialog::change_seq`]). Only rises, across `clear`
    /// too, so a tail cursor from before a clear still names a point before
    /// every later change.
    changes: u64,
    /// The number of the last dialog opened (see [`SipDialog::number`]). Only
    /// rises, across `clear` and eviction too, so no two dialogs this store
    /// ever held share a number.
    numbered: u64,
    /// Header names used for B2BUA leg correlation (`sip.xcid`). A
    /// candidate dialog whose message carries one of these headers pointing at
    /// another dialog's Call-ID (or vice versa) is correlated at score 100.
    /// Empty by default: an operator names their estate's header in
    /// `[sip] xcid_headers`, and RFC 7989 `Session-ID` needs no configuration.
    xcid_headers: Vec<String>,
    /// What a message must match to open a dialog; see
    /// [`Self::set_admission`]. The matcher needs the command line, so
    /// builds without `native` have no admission.
    #[cfg(feature = "native")]
    admission: Option<crate::sip::matcher::SipMatcher>,
    /// How far apart, in milliseconds, two `INVITE`s from overlapping
    /// endpoints may be created and still be reported as legs of one call by
    /// the timing heuristic.
    ///
    /// The heuristic's whole content. It is the only strategy left once a
    /// B2BUA has rewritten every identifier, and the shipped two seconds
    /// describes a PBX that places the outbound leg immediately — not one
    /// doing an LNP or ENUM dip, or an LCR cascade, before it places one.
    leg_correlation_window_ms: u64,
    /// The OpenSIPS topology-hiding Call-ID decoder, when a secret is
    /// configured. Defaults to the process-wide one set at startup by
    /// [`set_th_callid`], so every store the process builds (batch, TUI, each
    /// `--cores` shard) decodes alike.
    #[cfg(feature = "tls")]
    th_callid: Option<std::sync::Arc<crate::sip::th_callid::ThCallid>>,
    /// OpenSIPS topology-hiding Call-ID mappings received as
    /// `E_SIPNAB_TH_MAP` events.
    th_mappings: crate::sip::th_mapping::ThMappingTable,
    /// When the mapping table was last swept for expiry, in capture time.
    th_mappings_swept: Option<chrono::DateTime<chrono::Utc>>,
    /// Which relay engine each call's `offer` and `delete` reached, from
    /// rtpengine's control traffic. Kept apart from the dialogs: a capture
    /// on a relay host sees the control traffic and no SIP.
    engine_sightings: crate::relay_vocab::EngineSightings,
}

/// The calls that used one Call-ID.
#[derive(Debug, Default)]
struct ReusedCallId {
    /// The keys of the ones the store holds, by when each began.
    keys: Vec<String>,
    /// The place the next one gets.
    next: u32,
}

impl ReusedCallId {
    /// The keys of the calls a message is compared with ([`NEWEST_CALLS`]).
    fn newest(&self) -> &[String] {
        &self.keys[self.keys.len().saturating_sub(NEWEST_CALLS)..]
    }
}

/// Where [`DialogStore::route`] says a message goes.
enum Routed {
    /// To the dialog at this index of the store's map.
    To(usize),
    /// To a dialog the store does not hold, under the key the message was
    /// looked up by.
    Unknown,
    /// To a new call, under this key and at this place among the calls with
    /// its Call-ID.
    Another(String, u32),
    /// Nowhere: it belongs to a later call the store refused at capacity.
    Refused,
}

/// The process-wide topology-hiding decoder; see [`set_th_callid`].
#[cfg(feature = "tls")]
static TH_CALLID: std::sync::OnceLock<std::sync::Arc<crate::sip::th_callid::ThCallid>> =
    std::sync::OnceLock::new();

/// Install the topology-hiding Call-ID decoder for every [`DialogStore`]
/// built after this call. Call once at startup.
///
/// Process-wide for the reason [`set_active_idle_window_secs`] is: stores are
/// built in several places, and a decoder threaded to some of them would join
/// legs on one surface and not on another. A second call is ignored.
#[cfg(feature = "tls")]
pub fn set_th_callid(th: std::sync::Arc<crate::sip::th_callid::ThCallid>) {
    let _ = TH_CALLID.set(th);
}

/// The state of one callee-side leg of an OpenSIPS `topology_hiding("C")`
/// call, as `--correlate`, REST, MCP and the terminal interface report it.
///
/// Defined in every build: one without `tls` cannot decode, and reports no
/// status at all rather than a status it did not work out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
#[non_exhaustive]
pub enum ThCallidStatus {
    /// Decoded, and joined to the captured leg with that Call-ID and From tag.
    Decoded,
    /// A hidden Call-ID, and no secret is configured.
    // The wire name stays `no_secret`. The identifier avoids "secret" because
    // CodeQL's `rust/cleartext-logging` reads a name containing it as secret
    // data, and every test that prints the Prometheus scrape became an alert.
    #[serde(rename = "no_secret")]
    NotConfigured,
    /// A hidden Call-ID that the configured secret does not decode: a wrong
    /// secret, or a wrong `th_callid_prefix`.
    Undecodable,
    /// Decoded, but no captured leg has that Call-ID and From tag: the caller
    /// side was not captured, or the secret is wrong and its output happened
    /// to look like a Call-ID.
    Unmatched,
    /// OpenSIPS named this leg's caller-side Call-ID in an `E_SIPNAB_TH_MAP`
    /// event, and the caller leg is captured: the legs joined.
    Mapped,
    /// Two `E_SIPNAB_TH_MAP` events named this Call-ID with different
    /// partners, so neither mapping joins.
    Conflict,
}

impl ThCallidStatus {
    /// Every status, in declaration order. See [`CorrelationReason::ALL`]
    /// for the test that holds prose lists to it.
    pub const ALL: [Self; 6] = [
        Self::Decoded,
        Self::NotConfigured,
        Self::Undecodable,
        Self::Unmatched,
        Self::Mapped,
        Self::Conflict,
    ];

    /// The wire name: `decoded`, `no_secret`, `undecodable`, `unmatched`,
    /// `mapped` or `conflict`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decoded => "decoded",
            Self::NotConfigured => "no_secret",
            Self::Undecodable => "undecodable",
            Self::Unmatched => "unmatched",
            Self::Mapped => "mapped",
            Self::Conflict => "conflict",
        }
    }

    /// What the status means and what to check, in one sentence, for the
    /// text report and the terminal interface. Names settings, never a value.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::Decoded => "the hidden Call-ID decoded to a captured leg with the same From tag",
            Self::NotConfigured => {
                "an OpenSIPS hidden Call-ID; set [sip] th_callid_secret_file to decode it"
            }
            Self::Undecodable => {
                "the configured secret or prefix does not decode this Call-ID; check \
                 [sip] th_callid_secret_file and th_callid_prefix"
            }
            Self::Unmatched => {
                "decoded, but no captured leg has that Call-ID and From tag: the caller \
                 side was not captured, or the secret is wrong"
            }
            Self::Mapped => {
                "OpenSIPS named the caller leg in an E_SIPNAB_TH_MAP event, and it is captured"
            }
            Self::Conflict => {
                "two E_SIPNAB_TH_MAP events named this Call-ID with different partners, so \
                 neither joins; check the OpenSIPS script that raises them"
            }
        }
    }
}

impl std::fmt::Display for ThCallidStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `[sip] th_mapping_max` and `th_mapping_ttl_secs` every store is built
/// with; see [`set_th_mapping_limits`].
static TH_MAPPING_LIMITS: std::sync::OnceLock<(usize, u64)> = std::sync::OnceLock::new();

/// Set the mapping table's bound and lifetime for every [`DialogStore`] built
/// after this call. Call once at startup; a second call is ignored.
///
/// Process-wide for the reason [`set_active_idle_window_secs`] is: the batch
/// run, the terminal interface and each `--cores` shard build their own
/// stores, and a limit threaded to some of them would hold mappings on one
/// surface and drop them on another.
pub fn set_th_mapping_limits(max: usize, ttl_secs: u64) {
    let _ = TH_MAPPING_LIMITS.set((max, ttl_secs));
}

/// Counts of hidden dialogs by [`ThCallidStatus`], from
/// [`DialogStore::th_callid_summary`]. The `th_callid` object REST
/// `/v1/stats` and MCP `capture_status` return, and the source of the
/// `sipnab_th_callid_*` series. Counts of dialogs held now, not running totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "api", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "mcp", derive(rmcp::schemars::JsonSchema))]
#[cfg_attr(feature = "mcp", schemars(crate = "rmcp::schemars"))]
pub struct ThCallidSummary {
    /// Hidden legs decoded and joined.
    pub decoded: usize,
    /// Hidden legs seen with no secret configured.
    // Serialized as `no_secret`; `ThCallidStatus::NotConfigured` says why the
    // field is not named so.
    #[serde(rename = "no_secret")]
    pub not_configured: usize,
    /// Hidden legs the secret did not decode.
    pub undecodable: usize,
    /// Hidden legs decoded to no observed caller leg.
    pub unmatched: usize,
    /// Hidden legs joined by an `E_SIPNAB_TH_MAP` event.
    pub mapped: usize,
    /// Hidden legs whose mapping a conflicting event stopped.
    pub conflict: usize,
    /// Undecodable or unmatched hidden legs whose From tag IS on an observed
    /// non-hidden leg: the caller side was captured, so the secret (or the
    /// prefix) is the likely fault.
    pub undecoded_with_peer: usize,
}

impl ThCallidSummary {
    /// Every status with its count, in the order the statuses are declared,
    /// zeros included: the one list the scrape and the text report walk, so a
    /// status added to [`ThCallidStatus`] cannot reach one and not the other.
    #[must_use]
    pub const fn by_status(&self) -> [(ThCallidStatus, usize); 6] {
        [
            (ThCallidStatus::Decoded, self.decoded),
            (ThCallidStatus::NotConfigured, self.not_configured),
            (ThCallidStatus::Undecodable, self.undecodable),
            (ThCallidStatus::Unmatched, self.unmatched),
            (ThCallidStatus::Mapped, self.mapped),
            (ThCallidStatus::Conflict, self.conflict),
        ]
    }

    /// Whether the evidence points at a wrong secret or prefix: a hidden leg
    /// whose caller leg was captured did not decode to it.
    #[must_use]
    pub fn wrong_secret_suspected(&self) -> bool {
        self.undecoded_with_peer > 0
    }
}

/// Shipped width of the B2BUA timing-heuristic window, in milliseconds.
/// Reachable as `[sip] leg_correlation_window_ms`.
pub const DEFAULT_LEG_CORRELATION_WINDOW_MS: u64 = 2000;

/// Default idle window before a dialog's stored messages are compacted.
///
/// Per-dialog message Vecs are capped in *count* but never shrank: a
/// weeks-long capture accumulates idle dialogs each pinning up to
/// `MAX_MESSAGES_PER_DIALOG` full messages (raw bytes + bodies) forever.
/// Ten minutes of silence on a dialog means the call is over or stale; the
/// message tail is enough context. (Dialog *count* is separately bounded by
/// the store capacity, which evicts the oldest dialog when `rotate` is on —
/// the default since SNB-0004.)
///
/// Ten minutes is a memory policy, not a protocol fact, and the two diverge
/// on real captures: a call parked on hold, a dialog waiting on a slow PSTN
/// leg, or a capture the operator paused all exceed it while still being the
/// thing under investigation. Override with `[limits] idle_compact_after_secs`
/// when the ladder matters more than the footprint.
pub const DEFAULT_IDLE_COMPACT_AFTER: chrono::TimeDelta = chrono::TimeDelta::minutes(10);

/// Default number of messages an idle dialog keeps.
///
/// A hard cap: compaction never leaves more than this, whatever the retention
/// rule decides is worth keeping. Raise it with
/// `[limits] keep_messages_per_idle_dialog`.
pub const DEFAULT_KEEP_MESSAGES_PER_IDLE_DIALOG: usize = 20;

/// Runtime-configurable idle window, in seconds (set once at startup).
static IDLE_COMPACT_AFTER_SECS: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(DEFAULT_IDLE_COMPACT_AFTER.num_seconds());

/// Runtime-configurable idle retention (set once at startup).
static KEEP_MESSAGES_PER_IDLE_DIALOG: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(DEFAULT_KEEP_MESSAGES_PER_IDLE_DIALOG);

/// How long a dialog must be silent before compaction touches it.
#[must_use]
pub fn idle_compact_after() -> chrono::TimeDelta {
    chrono::TimeDelta::seconds(IDLE_COMPACT_AFTER_SECS.load(std::sync::atomic::Ordering::Relaxed))
}

/// How many messages compaction leaves on an idle dialog.
#[must_use]
pub fn keep_messages_per_idle_dialog() -> usize {
    KEEP_MESSAGES_PER_IDLE_DIALOG.load(std::sync::atomic::Ordering::Relaxed)
}

/// Set the idle-compaction window from configuration. Call once at startup.
///
/// # Arguments
///
/// * `secs` — seconds of silence before a dialog is eligible for compaction.
///
/// # Side effects
///
/// Stores `secs` into a process-wide atomic (relaxed ordering), affecting
/// every `DialogStore` in the process from the next sweep onward.
pub fn set_idle_compact_after_secs(secs: i64) {
    IDLE_COMPACT_AFTER_SECS.store(secs, std::sync::atomic::Ordering::Relaxed);
}

/// Set the idle-dialog message retention from configuration. Call once at
/// startup.
///
/// # Arguments
///
/// * `keep` — messages an idle dialog retains after compaction.
///
/// # Side effects
///
/// Stores `keep` into a process-wide atomic (relaxed ordering), affecting
/// every `DialogStore` in the process from the next sweep onward.
pub fn set_keep_messages_per_idle_dialog(keep: usize) {
    KEEP_MESSAGES_PER_IDLE_DIALOG.store(keep, std::sync::atomic::Ordering::Relaxed);
}

/// Default window a dialog may go untouched and still count as active.
///
/// Twice RFC 4028's default `Session-Expires` of 1800 s. A call using session
/// timers refreshes at half its interval, so a healthy one is seen again inside
/// 900 s and never approaches this; a call that is genuinely up but silent for
/// a full hour is indistinguishable, from signaling alone, from one whose BYE
/// was lost.
///
/// Both errors are possible and they are not symmetric. Counting a dead dialog
/// forever makes the number grow with UPTIME and useless for the alert it
/// exists for — measured at 38,509 "active calls" against 100 RTP streams on a
/// five-day capture. Dropping a silent-for-an-hour call under-reports one call
/// until it speaks again. The second is recoverable; the first is not, because
/// nothing ever brings the figure back down.
///
/// That reasoning grounds the DEFAULT, not a fixed number. A contact center
/// parks callers on hold past an hour and its gauge then under-reports every
/// one of them, so the window is settable with `--active-idle-window` or
/// `[sip] active_idle_window_secs`; widening it moves the figure back toward
/// the first error above, which is why it is not widened by default.
pub const DEFAULT_ACTIVE_IDLE_WINDOW: chrono::TimeDelta = chrono::TimeDelta::seconds(3600);

/// Runtime-configurable active-dialog idle window, in seconds (set once at
/// startup).
static ACTIVE_IDLE_WINDOW_SECS: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(DEFAULT_ACTIVE_IDLE_WINDOW.num_seconds());

/// How long a dialog may go untouched and still count as active.
///
/// Read by [`DialogStore::active_dialog_count_at`] and
/// [`DialogStore::active_call_count_at`], the two gauges the window bounds.
#[must_use]
pub fn active_idle_window() -> chrono::TimeDelta {
    chrono::TimeDelta::seconds(ACTIVE_IDLE_WINDOW_SECS.load(std::sync::atomic::Ordering::Relaxed))
}

/// Set the active-dialog idle window from configuration. Call once at startup.
///
/// Process-wide for the reason its two neighbors above are: a `DialogStore` is
/// built by the batch runner, the TUI and every `--cores` shard, and a window
/// threaded to some of them is a setting honored on some surfaces and ignored
/// on others — while every one of those surfaces publishes the same gauge.
///
/// # Arguments
///
/// * `secs` — seconds of silence a dialog may have and still count as active.
///
/// # Side effects
///
/// Stores `secs` into a process-wide atomic (relaxed ordering), affecting every
/// active-count read in the process from the next call onward.
pub fn set_active_idle_window_secs(secs: i64) {
    ACTIVE_IDLE_WINDOW_SECS.store(secs, std::sync::atomic::Ordering::Relaxed);
}

/// Whether a message states something about the dialog that its POSITION in
/// the ladder does not.
///
/// # Why position is the wrong question
///
/// Compaction used to keep the last N messages, which treats a dialog as a
/// log. It is a state machine. On an `INVITE` dialog the `200 OK` arrives
/// second or third, so it was among the FIRST messages evicted, and
/// [`SipDialog::final_status_code`](crate::sip::dialog::SipDialog::final_status_code)
/// then returned `None` on a call that had completed normally. That is worse
/// than a shortened ladder: a shortened ladder loses detail, this loses the
/// outcome — and "no final response" is a diagnosis sipnab emits in its own
/// right (`NoFinalResponse`, Timer C), so the loss did not read as missing
/// data. It read as a specific fault that never happened.
///
/// # What counts
///
/// * The dialog's opening request (`INVITE`, `REGISTER`, `SUBSCRIBE` …) —
///   the thing the call *was*, and the message every evidence index and the
///   report header are anchored on.
/// * `BYE` and `CANCEL` — deliberate teardown. A `CANCEL` sits early in a
///   long ladder and would otherwise go the same way as the `200`.
/// * Every final (`>= 200`) response, and the `401`/`407` challenges, since
///   `final_status_code` falls back to a challenge for a dialog that was only
///   ever challenged.
///
/// Retransmissions of an anchor are not themselves anchors: the caller keeps
/// the first occurrence of each distinct `(status, CSeq method)` pair, so a
/// `200` sent eight times pins one message rather than eight.
///
/// Everything else — provisionals, `ACK`, in-dialog `OPTIONS`/`INFO`/`UPDATE`
/// — is mid-call detail whose value really is positional, and the most recent
/// of those fill whatever budget the anchors leave.
fn carries_dialog_outcome(msg: &SipMessage, dialog_method: &SipMethod) -> bool {
    if msg.is_request {
        return matches!(msg.method, Some(SipMethod::Bye | SipMethod::Cancel))
            || msg.method.as_ref() == Some(dialog_method);
    }
    matches!(msg.status_code, Some(c) if c >= 200 || c == 401 || c == 407)
}

/// The indices of `messages` to keep when compacting an idle dialog, in
/// capture order.
///
/// Anchors ([`carries_dialog_outcome`], de-duplicated) take the budget first;
/// the remainder goes to the most recent non-anchor messages. Returns `None`
/// when nothing would be dropped, so the caller can skip the dialog and stay
/// idempotent.
///
/// # Arguments
///
/// * `messages` — the dialog's stored messages, in capture order.
/// * `dialog_method` — the method the dialog was opened with.
/// * `budget` — the hard maximum to keep ([`keep_messages_per_idle_dialog`]).
///
/// # Returns
///
/// `Some(indices)` — strictly ascending, at most `budget` long, strictly
/// shorter than `messages` — or `None` when `messages` already fits.
fn retained_indices(
    messages: &[SipMessage],
    dialog_method: &SipMethod,
    budget: usize,
) -> Option<Vec<usize>> {
    if messages.len() <= budget {
        return None;
    }

    let mut anchors: Vec<usize> = Vec::new();
    let mut seen_responses: Vec<(u16, String)> = Vec::new();
    let mut seen_opening_request = false;
    let mut seen_request_methods: Vec<&SipMethod> = Vec::new();

    for (idx, msg) in messages.iter().enumerate() {
        if !carries_dialog_outcome(msg, dialog_method) {
            continue;
        }
        if msg.is_request {
            let Some(method) = msg.method.as_ref() else {
                continue;
            };
            // One INVITE anchor, not one per re-INVITE or retransmission;
            // one BYE, one CANCEL.
            if method == dialog_method {
                if seen_opening_request {
                    continue;
                }
                seen_opening_request = true;
            } else if seen_request_methods.contains(&method) {
                continue;
            } else {
                seen_request_methods.push(method);
            }
        } else {
            let key = (
                msg.status_code.unwrap_or_default(),
                msg.cseq().map(|(_, m)| m.to_string()).unwrap_or_default(),
            );
            if seen_responses.contains(&key) {
                continue;
            }
            seen_responses.push(key);
        }
        anchors.push(idx);
    }

    // A peer that answers one request with hundreds of DISTINCT status codes
    // could otherwise use the anchor rule to defeat the bound. The budget is
    // a memory guarantee, so it wins: the earliest anchors and the last one
    // survive, which keeps both ends of the exchange.
    //
    // `budget == 0` is not reachable from `keep_messages_per_idle_dialog`, but
    // it is reachable from the signature, and `budget - 1` on it would panic
    // in debug and wrap in release — the shape of bug this module exists to
    // stop shipping.
    if anchors.len() > budget {
        let Some(last) = anchors.last().copied() else {
            return Some(Vec::new());
        };
        anchors.truncate(budget.saturating_sub(1));
        if anchors.len() < budget {
            anchors.push(last);
        }
        return Some(anchors);
    }

    // Whatever the anchors leave goes to the most recent messages, which is
    // what the old rule did with the whole budget.
    let mut keep: std::collections::BTreeSet<usize> = anchors.iter().copied().collect();
    for idx in (0..messages.len()).rev() {
        if keep.len() >= budget {
            break;
        }
        keep.insert(idx);
    }
    Some(keep.into_iter().collect())
}

/// What one [`DialogStore::compact_idle`] sweep did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CompactStats {
    /// Dialogs that had messages evicted this sweep.
    pub dialogs_compacted: usize,
    /// Messages evicted this sweep.
    pub messages_evicted: usize,
}

impl DialogStore {
    /// Create a new dialog store with the given capacity limit.
    ///
    /// # Arguments
    ///
    /// * `max_dialogs` — Maximum number of dialogs to track simultaneously.
    /// * `rotate` — If `true`, evict the oldest dialog when at capacity.
    ///   If `false`, new messages for unknown Call-IDs are silently dropped
    ///   when at capacity.
    ///
    /// # Returns
    ///
    /// An empty store (generation 0) with no correlation header configured:
    /// the header strategy stays off until [`Self::with_xcid_headers`] names one.
    pub fn new(max_dialogs: usize, rotate: bool) -> Self {
        Self {
            dialogs: IndexMap::with_capacity_and_hasher(
                max_dialogs.min(1024),
                ahash::RandomState::default(),
            ),
            max_dialogs,
            rotate,
            tracking: DialogTracking::default(),
            first_units: std::collections::HashMap::default(),
            reused: std::collections::HashMap::default(),
            dialogs_opened_by_method: std::collections::BTreeMap::new(),
            idle_messages_evicted: 0,
            capacity_dialogs_dropped: 0,
            refused: indexmap::IndexSet::default(),
            capacity_dialogs_evicted: 0,
            counts: DialogCounts::default(),
            drop_methods: METHOD_FILTER.get().map(|f| f.0.clone()).unwrap_or_default(),
            only_methods: METHOD_FILTER.get().map(|f| f.1.clone()).unwrap_or_default(),
            messages_dropped_by_method: 0,
            method_refused: RecentKeys::default(),
            method_refused_cap: METHOD_REFUSED_CAP,
            generation: 0,
            changes: 0,
            numbered: 0,
            xcid_headers: Vec::new(),
            #[cfg(feature = "native")]
            admission: None,
            leg_correlation_window_ms: DEFAULT_LEG_CORRELATION_WINDOW_MS,
            #[cfg(feature = "tls")]
            th_callid: TH_CALLID.get().cloned(),
            th_mappings: TH_MAPPING_LIMITS.get().map_or_else(
                crate::sip::th_mapping::ThMappingTable::default,
                |&(max, ttl)| crate::sip::th_mapping::ThMappingTable::new(max, ttl),
            ),
            th_mappings_swept: None,
            engine_sightings: crate::relay_vocab::EngineSightings::for_dialogs(max_dialogs),
        }
    }

    /// Remember that an `offer` or `delete` for `call_id` reached an engine.
    pub fn record_engine_sighting(
        &mut self,
        call_id: &str,
        sighting: crate::relay_vocab::EngineSighting,
    ) {
        self.engine_sightings.record(call_id, sighting);
    }

    /// The engine sightings of `call_id`, oldest first.
    #[must_use]
    pub fn engine_sightings(&self, call_id: &str) -> Vec<crate::relay_vocab::EngineSighting> {
        self.engine_sightings.of(call_id)
    }

    /// Apply one `E_SIPNAB_TH_MAP` event datagram, parsed or refused,
    /// received at `now`. See [`crate::sip::th_mapping`].
    ///
    /// A refused datagram is counted as malformed. A conflict is logged at
    /// `warn`, naming both Call-IDs, because it means the OpenSIPS script
    /// raises the event where it should not, and the two legs it names will
    /// not be joined.
    pub fn apply_th_mapping(
        &mut self,
        event: Result<crate::sip::th_mapping::ThMapping, crate::sip::th_mapping::EventRefusal>,
        now: chrono::DateTime<chrono::Utc>,
    ) {
        use crate::sip::th_mapping::Insert;
        self.generation += 1;
        match event {
            Err(refusal) => {
                self.th_mappings.note_malformed();
                tracing::debug!("E_SIPNAB_TH_MAP datagram refused ({})", refusal.as_str());
            }
            Ok(m) => {
                let (caller, callee) = (m.caller_call_id.clone(), m.callee_call_id.clone());
                match self.th_mappings.insert(m, now) {
                    Insert::Conflict => tracing::warn!(
                        "E_SIPNAB_TH_MAP: {caller} -> {callee} conflicts with a mapping \
                         already held for one of them; neither joins"
                    ),
                    Insert::Full => tracing::warn!(
                        "E_SIPNAB_TH_MAP: the mapping table is full ([sip] \
                         th_mapping_max); {caller} -> {callee} refused"
                    ),
                    Insert::Added | Insert::Duplicate => {}
                }
            }
        }
        self.sweep_th_mappings(now);
    }

    /// Expire mappings neither of whose legs the store has held for the
    /// configured lifetime, at most once a second of capture time.
    fn sweep_th_mappings(&mut self, now: chrono::DateTime<chrono::Utc>) {
        if self.th_mappings.is_empty()
            || self
                .th_mappings_swept
                .is_some_and(|t| now - t < chrono::TimeDelta::seconds(1))
        {
            return;
        }
        let (dialogs, reused) = (&self.dialogs, &self.reused);
        self.th_mappings.sweep(now, |id| {
            dialogs.contains_key(id) || reused.contains_key(id)
        });
        self.th_mappings_swept = Some(now);
    }

    /// Every topology-hiding mapping held, in no particular order. See
    /// [`crate::output::query::th_mappings`] for the listing built on it.
    pub fn th_mapping_entries(
        &self,
    ) -> impl Iterator<Item = crate::sip::th_mapping::HeldMapping<'_>> {
        self.th_mappings.entries()
    }

    /// The mapping table's counts, with `pending` the mappings whose two legs
    /// the store does not both hold.
    #[must_use]
    pub fn th_mapping_counts(&self) -> crate::sip::th_mapping::ThMappingCounts {
        self.th_mappings
            .counts(|id| self.dialogs.contains_key(id) || self.reused.contains_key(id))
    }

    /// Set (or clear, with `None`) the topology-hiding Call-ID decoder,
    /// overriding the process-wide one. Builder-style.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn with_th_callid(
        mut self,
        th: Option<std::sync::Arc<crate::sip::th_callid::ThCallid>>,
    ) -> Self {
        self.th_callid = th;
        self
    }

    /// The prefix that marks a hidden Call-ID: the configured one, else
    /// OpenSIPS's default.
    #[cfg(feature = "tls")]
    fn th_prefix(&self) -> &str {
        self.th_callid
            .as_deref()
            .map_or(crate::sip::th_callid::DEFAULT_PREFIX, |t| t.prefix())
    }

    /// Whether `hidden` (decoded as `decoded`) is the callee side of `caller`.
    #[cfg(feature = "tls")]
    fn th_joins(
        decoded: &crate::sip::th_callid::Decode,
        hidden: &SipDialog,
        caller: &SipDialog,
    ) -> bool {
        fn leg(d: &SipDialog) -> crate::sip::th_callid::Leg<'_> {
            crate::sip::th_callid::Leg {
                call_id: d.sip_call_id(),
                from_tag: d.from_tag.as_deref(),
                to_tag: d.to_tag.as_deref(),
            }
        }
        crate::sip::th_callid::joins(decoded, leg(hidden), leg(caller))
    }

    /// The topology-hiding state of the dialog `call_id`: `None` when it is
    /// not in the store or not a hidden leg.
    ///
    /// A mapping event decides first: a leg OpenSIPS named as the callee side
    /// of a call is `mapped` once its caller leg is captured, or `conflict`
    /// when two events disagree about it. Otherwise a build with `tls`
    /// decodes; one without has nothing more to say.
    #[must_use]
    pub fn th_callid_status(&self, call_id: &str) -> Option<ThCallidStatus> {
        let d = self.get(call_id)?;
        if let Some(status) = self.th_mapping_status(d.sip_call_id()) {
            return Some(status);
        }
        #[cfg(feature = "tls")]
        {
            self.th_status_of(d)
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = d;
            None
        }
    }

    /// The status a mapping event gives `call_id`, when it names it as a
    /// callee-side leg and that settles it.
    fn th_mapping_status(&self, call_id: &str) -> Option<ThCallidStatus> {
        if !self.th_mappings.is_callee(call_id) {
            return None;
        }
        if self.th_mappings.is_conflicted(call_id) {
            return Some(ThCallidStatus::Conflict);
        }
        let caller = self.th_mappings.partner(call_id)?;
        (self.dialogs.contains_key(caller) || self.reused.contains_key(caller))
            .then_some(ThCallidStatus::Mapped)
    }

    /// [`Self::th_callid_status`]'s decode half, for a dialog already looked
    /// up.
    #[cfg(feature = "tls")]
    fn th_status_of(&self, d: &SipDialog) -> Option<ThCallidStatus> {
        use crate::sip::th_callid::{Decode, is_hidden};
        if !is_hidden(d.sip_call_id(), self.th_prefix()) {
            return None;
        }
        let Some(th) = self.th_callid.as_deref() else {
            return Some(ThCallidStatus::NotConfigured);
        };
        let decoded = th.decode(d.sip_call_id());
        Some(match &decoded {
            Decode::NotHidden | Decode::Undecodable => ThCallidStatus::Undecodable,
            Decode::Decoded { call_id, .. } => {
                let joins = |caller: &SipDialog| Self::th_joins(&decoded, d, caller);
                let joined = match self.reused.get(call_id) {
                    Some(reused) => reused
                        .keys
                        .iter()
                        .filter_map(|key| self.dialogs.get(key))
                        .any(joins),
                    None => self.get(call_id).is_some_and(joins),
                };
                if joined {
                    ThCallidStatus::Decoded
                } else {
                    ThCallidStatus::Unmatched
                }
            }
        })
    }

    /// Counts of every hidden dialog in the store by status, and, in a build
    /// that can decode, how many of the undecoded ones share a From tag with
    /// an observed non-hidden leg. Never carries a secret or a decoded value.
    #[must_use]
    pub fn th_callid_summary(&self) -> ThCallidSummary {
        #[cfg(feature = "tls")]
        let peer_tags: std::collections::HashSet<&str> = {
            use crate::sip::th_callid::is_hidden;
            let prefix = self.th_prefix();
            self.dialogs
                .values()
                .filter(|d| !is_hidden(d.sip_call_id(), prefix))
                .filter_map(|d| d.from_tag.as_deref())
                .collect()
        };
        let mut s = ThCallidSummary::default();
        for d in self.dialogs.values() {
            let Some(status) = self.th_callid_status(&d.call_id) else {
                continue;
            };
            match status {
                ThCallidStatus::Decoded => s.decoded += 1,
                ThCallidStatus::NotConfigured => s.not_configured += 1,
                ThCallidStatus::Undecodable => s.undecodable += 1,
                ThCallidStatus::Unmatched => s.unmatched += 1,
                ThCallidStatus::Mapped => s.mapped += 1,
                ThCallidStatus::Conflict => s.conflict += 1,
            }
            #[cfg(feature = "tls")]
            if matches!(
                status,
                ThCallidStatus::Undecodable | ThCallidStatus::Unmatched
            ) && d.from_tag.as_deref().is_some_and(|t| peer_tags.contains(t))
            {
                s.undecoded_with_peer += 1;
            }
        }
        s
    }

    /// Set how far apart two legs may be created and still correlate on
    /// timing alone. Builder-style: returns `self` for chaining after
    /// [`new`](Self::new).
    #[must_use]
    pub fn with_leg_correlation_window_ms(mut self, window_ms: u64) -> Self {
        self.leg_correlation_window_ms = window_ms;
        self
    }

    /// Override the correlation header names (`sip.xcid`). An empty list
    /// means no such header: sipnab follows RFC 7989 `Session-ID` and the
    /// timing heuristic, which is the default (RFC 6648 — sipnab does not
    /// pick an `X-` name for an operator). Builder-style: returns `self` for
    /// chaining after [`new`](Self::new).
    #[must_use]
    pub fn with_xcid_headers(mut self, headers: Vec<String>) -> Self {
        {
            self.xcid_headers = headers;
        }
        self
    }

    /// The correlation header names this store follows (`[sip]
    /// xcid_headers`): what a fleet member reads a call's correlation keys
    /// with, and what tests check an entry point built the store from.
    #[must_use]
    pub fn xcid_headers(&self) -> &[String] {
        &self.xcid_headers
    }

    /// Monotonic mutation counter: bumped by every operation that can
    /// change what an observer would derive from the store (new dialog,
    /// in-place message, merge, clear, retain, idle compaction, and any
    /// `get_mut` hand-out). The TUI keys its per-frame displayed-dialogs
    /// cache on this, so staleness is impossible by construction.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Compact dialogs that have been idle longer than
    /// [`idle_compact_after`] down to at most
    /// [`keep_messages_per_idle_dialog`] messages each, keeping the ones that
    /// say what the dialog DID and compacting the middle. Bounds long-run
    /// memory: an idle dialog can otherwise pin hundreds of full SIP messages
    /// forever.
    ///
    /// # Retention, not truncation
    ///
    /// This kept the last N messages until it was caught reporting a
    /// completed call as having no final response: on an `INVITE` dialog the
    /// `200 OK` arrives early, so position-based eviction took the OUTCOME
    /// first and left the mid-call filler. See `carries_dialog_outcome` for
    /// what survives regardless of where it sits and why.
    ///
    /// Intended to be called from the existing periodic sweep. Idempotent: a
    /// compacted dialog is skipped until it grows past the keep limit again.
    ///
    /// # Arguments
    ///
    /// * `now` — Current time; dialogs whose newest message
    ///   (`latest_message_at`) is more than `idle_compact_after` before `now`
    ///   are considered idle.
    ///
    /// # Returns
    ///
    /// A `CompactStats` with the dialogs touched and messages evicted by
    /// this sweep (all zero when nothing was idle or over the keep limit).
    ///
    /// # Side effects
    ///
    /// Rewrites the message list of each over-limit idle dialog, releases the
    /// Vec's excess capacity, adds to the lifetime `idle_messages_evicted`
    /// counter, and bumps the generation counter (unconditionally, even when
    /// nothing is compacted).
    pub fn compact_idle(&mut self, now: chrono::DateTime<chrono::Utc>) -> CompactStats {
        self.generation += 1;
        let mut stats = CompactStats::default();
        for dialog in self.dialogs.values_mut() {
            let evicted = compact_dialog(dialog, now);
            if evicted == 0 {
                continue;
            }
            stats.dialogs_compacted += 1;
            stats.messages_evicted += evicted;
        }
        self.note_compacted(stats);
        stats
    }

    /// Count what idle compaction shed, and warn the first time it sheds
    /// anything.
    fn note_compacted(&mut self, stats: CompactStats) {
        self.idle_messages_evicted += stats.messages_evicted as u64;
        // Compaction discards messages sipnab successfully captured. Every
        // other limit in the store refuses to take something IN; this is the
        // only one that throws away something already held, so it is the only
        // one an operator can be surprised by after the fact — the ladder they
        // are looking at is short and nothing on screen says why.
        //
        // It logged at debug, which the default level hides. Warned once per
        // process rather than per sweep: a long live capture compacts on every
        // sweep forever, and a line each time is its own noise problem.
        if stats.messages_evicted > 0 {
            static COMPACT_WARNED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !COMPACT_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(
                    "dropped {} captured messages from {} dialogs idle longer than {}s, \
                     keeping {} each. Ladders for those calls are now incomplete. \
                     Raise [limits] idle_compact_after_secs or \
                     keep_messages_per_idle_dialog to keep more.",
                    stats.messages_evicted,
                    stats.dialogs_compacted,
                    idle_compact_after().num_seconds(),
                    keep_messages_per_idle_dialog(),
                );
            }
        }
    }

    /// Lifetime count of messages evicted by [`DialogStore::compact_idle`].
    pub fn total_idle_messages_evicted(&self) -> u64 {
        self.idle_messages_evicted
    }

    /// Lifetime count of dialogs opened, across every method.
    ///
    /// The sum of [`dialogs_opened_by_method`](Self::dialogs_opened_by_method)
    /// rather than a second counter beside it, so the two cannot drift.
    #[must_use]
    pub fn total_dialogs_opened(&self) -> u64 {
        self.dialogs_opened_by_method.values().sum()
    }

    /// Lifetime count of dialogs opened, split by the method that opened them.
    ///
    /// Cumulative, so a method whose dialogs have all completed or been
    /// evicted keeps its row. Built from the dialogs HELD instead, that method
    /// vanishes from the breakdown, and a fall to zero reads as a fall off the
    /// list.
    ///
    /// # Returns
    /// `(method, opened)` pairs, most-opened first then by name — the ordering
    /// [`crate::sip::dialog::method_breakdown`] uses, so a reader comparing
    /// the two sees one order.
    #[must_use]
    pub fn dialogs_opened_by_method(&self) -> Vec<(String, u64)> {
        let mut rows: Vec<(String, u64)> = self
            .dialogs_opened_by_method
            .iter()
            .map(|(m, c)| (m.clone(), *c))
            .collect();
        crate::sort::sort_by_dyn(&mut rows, &mut |a: &(String, u64), b: &(String, u64)| {
            b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))
        });
        rows
    }

    /// Lifetime count of new dialogs REJECTED at capacity in no-rotate mode.
    ///
    /// The counterpart to [`DialogStore::total_idle_messages_evicted`] for
    /// one of the two ways the store sheds dialogs: when `rotate` is disabled
    /// and a message for an unknown Call-ID arrives at capacity, the dialog is
    /// rejected rather than created, so the EARLIEST calls are the ones kept.
    /// Zero in rotate mode — see
    /// [`total_capacity_dialogs_evicted`](Self::total_capacity_dialogs_evicted)
    /// for the default path.
    pub fn total_capacity_dialogs_dropped(&self) -> u64 {
        self.capacity_dialogs_dropped
    }

    /// Lifetime count of dialogs DISCARDED by drop-oldest rotation — the
    /// default disposal policy (`--rotate`, on unless `--no-rotate`).
    ///
    /// The sibling of
    /// [`total_capacity_dialogs_dropped`](Self::total_capacity_dialogs_dropped),
    /// and the one that moves on the path almost every run takes. Both are
    /// capacity loss; they differ in which end of the capture survives, so a
    /// caller reporting either must say which it is.
    pub fn total_capacity_dialogs_evicted(&self) -> u64 {
        self.capacity_dialogs_evicted
    }

    /// What was counted about the dialogs since the process started. Nothing
    /// that leaves the store takes from it, [`Self::clear`] included.
    #[must_use]
    pub fn counts(&self) -> &DialogCounts {
        &self.counts
    }

    /// Count the media findings of each call that is over and was not counted
    /// yet; see [`crate::event_counts::count_ended`].
    ///
    /// A call is over when it reached a state that ends it and no message came
    /// for [`QUIET_SWEEPS`]. One that never does, because its `BYE` was not
    /// captured, is over after [`ABANDONED_SWEEPS`] without a message, once
    /// none of its streams runs.
    pub(crate) fn count_ended(&mut self, streams: &StreamStore, look: Look) {
        let capture = CaptureMedia::of_store(streams);
        for dialog in self.dialogs.values_mut().filter(|d| !d.watched.ended) {
            let quiet = dialog.watched.look(look, dialog.change_seq);
            let needed = if Self::is_active_dialog_state(dialog.state()) {
                ABANDONED_SWEEPS
            } else {
                QUIET_SWEEPS
            };
            if quiet < needed {
                continue;
            }
            let own: Vec<&RtpStream> = streams.streams_for(&dialog.call_id).collect();
            if look == Look::Sweep
                && needed == ABANDONED_SWEEPS
                && own.iter().any(|s| !s.watched.ended)
            {
                continue;
            }
            let media = MediaContext::for_dialog(dialog, capture);
            self.counts.findings_of(&diagnose_media(&own, &media));
            dialog.watched.ended = true;
        }
    }

    /// Drop these methods at ingest (replaces the list the store was built
    /// with): a request whose method is listed, and every reply whose CSeq
    /// method is listed, opens no dialog, takes no dialog number and joins no
    /// dialog; it only bumps [`Self::total_messages_dropped_by_method`].
    pub fn set_drop_methods(&mut self, methods: Vec<String>) {
        self.drop_methods = normalize_methods(methods);
    }

    /// Keep ONLY these methods at ingest (replaces the list the store was
    /// built with): a request is kept when its method is listed, a reply when
    /// its CSeq method is listed; everything else is dropped as
    /// [`Self::set_drop_methods`] drops. Empty = keep every method.
    pub fn set_only_methods(&mut self, methods: Vec<String>) {
        self.only_methods = normalize_methods(methods);
    }

    /// Remember at most `cap` dialogs refused by method (tests only).
    #[cfg(test)]
    pub(crate) fn set_method_refused_cap(&mut self, cap: usize) {
        self.method_refused_cap = cap.max(1);
    }

    /// The methods dropped at ingest, upper case; empty when none.
    pub fn drop_methods(&self) -> &[String] {
        &self.drop_methods
    }

    /// The only methods kept at ingest, upper case; empty = all.
    pub fn only_methods(&self) -> &[String] {
        &self.only_methods
    }

    /// Lifetime count of messages dropped at ingest by method.
    pub fn total_messages_dropped_by_method(&self) -> u64 {
        self.messages_dropped_by_method
    }

    /// Whether a drop or an only list is set (both empty: every message
    /// is kept and the filter costs nothing).
    fn method_filter_on(&self) -> bool {
        !(self.drop_methods.is_empty() && self.only_methods.is_empty())
    }

    /// Whether `msg`, opening a dialog, is dropped by [`Self::drop_methods`] /
    /// [`Self::only_methods`]: kept only when its method (a reply's CSeq
    /// method, for a dialog whose start was never seen) is in `only` (or
    /// `only` is empty) AND not in `drop`.
    fn dropped_by_method(&self, msg: &SipMessage) -> bool {
        if !self.method_filter_on() {
            return false;
        }
        let method: Option<&str> = if msg.is_request {
            msg.method.as_ref().map(|m| m.as_str())
        } else {
            msg.cseq().map(|(_, m)| m)
        };
        let listed = |list: &[String]| {
            method.is_some_and(|m| list.iter().any(|d| d.eq_ignore_ascii_case(m)))
        };
        listed(&self.drop_methods) || (!self.only_methods.is_empty() && !listed(&self.only_methods))
    }

    /// Process an incoming SIP message.
    ///
    /// This is the main entry point. It:
    /// 1. Extracts the Call-ID from the message
    /// 2. Looks up an existing dialog or creates a new one
    /// 3. Detects retransmissions (same CSeq + method already seen)
    /// 4. Updates the dialog state machine
    /// 5. Updates transaction timing
    /// 6. Tracks SDP if present
    /// 7. Evicts the oldest dialog if at capacity and `rotate` is enabled
    ///
    /// Messages without a Call-ID header are silently dropped.
    ///
    /// # Arguments
    ///
    /// * `msg` — The parsed SIP message to route (consumed; moved into the
    ///   dialog's message list when under the per-dialog cap).
    ///
    /// # Side effects
    ///
    /// Bumps the generation counter unconditionally, then either mutates
    /// the matched dialog in place (seen-CSeq set, retransmit counts,
    /// state machine, timing, SDP timeline, REFER target, SIPREC
    /// metadata, message list, `updated_at`) or inserts a new dialog —
    /// possibly evicting the oldest batch first when at capacity with
    /// `rotate` enabled. At capacity without `rotate`, messages for
    /// unknown Call-IDs are dropped (bumping the capacity-drop counter);
    /// updates to existing dialogs still land.
    pub fn process_message(&mut self, msg: SipMessage) {
        self.process_message_read(msg, &SdpRead::Unread);
    }

    /// [`Self::process_message`] for a message whose SDP the caller already
    /// parsed (the packet pipeline does, to link media to streams), so the
    /// dialog's SDP timeline does not parse the body a second time.
    pub(crate) fn process_message_read(&mut self, msg: SipMessage, sdp: &SdpRead) {
        // A message the store does not keep is dropped, as it always was.
        let _ = self.place(msg, sdp, max_messages_per_dialog(), drop, &mut ());
    }

    /// [`Self::process_message_read`] for a caller that reads the message
    /// after the store took it, with the per-dialog message cap `cap` given
    /// rather than read from `MAX_MESSAGES_PER_DIALOG`, so a test can reach
    /// the cap without changing the process-wide value. The answer says where
    /// the message went, and [`Self::placed`] reads it back.
    ///
    /// # Returns
    ///
    /// [`Placed::Stored`] with the dialog's index when the store keeps the
    /// message as that dialog's newest; otherwise [`Placed::Returned`] with
    /// the message, unchanged, in a box (allocated only on that path).
    #[cfg(feature = "native")]
    pub(crate) fn process_message_capped(
        &mut self,
        msg: SipMessage,
        sdp: &SdpRead,
        cap: usize,
    ) -> Placed {
        self.place_answer(msg, sdp, cap, &mut ())
    }

    /// [`Self::place`] with its answer as [`Placed`], telling `watch` what it
    /// saw of the dialog under the message's key.
    #[cfg(feature = "native")]
    fn place_answer(
        &mut self,
        msg: SipMessage,
        sdp: &SdpRead,
        cap: usize,
        watch: &mut impl PlaceWatch,
    ) -> Placed {
        match self.place(msg, sdp, cap, Box::new, watch) {
            Ok(index) => Placed::Stored(index),
            Err(msg) => Placed::Returned(msg),
        }
    }

    /// [`Self::process_message_read`] for the batch runner, which reads the
    /// message after the store took it ([`Self::placed`] reads it back) and
    /// also asks what the dialog of the message's Call-ID was before the
    /// message and where it is after.
    #[cfg(feature = "native")]
    pub(crate) fn process_message_tracked(&mut self, msg: SipMessage, sdp: &SdpRead) -> Tracked {
        self.process_message_tracked_capped(msg, sdp, max_messages_per_dialog())
    }

    /// [`Self::process_message_tracked`] with the per-dialog message cap `cap`
    /// given, as [`Self::process_message_capped`] takes it.
    ///
    /// # Returns
    ///
    /// The [`Tracked`] answer: what [`Self::get`] of the message's Call-ID
    /// gave before the message, the [`Placed`] answer, and what
    /// [`Self::find_dialog`] of that Call-ID gives after it.
    ///
    /// Under `CallId` tracking the key the store looks the message up by is
    /// its Call-ID, so that one lookup answers all three: `get` and
    /// `find_dialog` would look up the same key, and an eviction or an insert
    /// is seen where it happens. Under `Branch` tracking the key is the
    /// unit's, while `get` finds the first unit of the Call-ID, so the three
    /// are asked separately.
    #[cfg(feature = "native")]
    pub(crate) fn process_message_tracked_capped(
        &mut self,
        msg: SipMessage,
        sdp: &SdpRead,
        cap: usize,
    ) -> Tracked {
        if self.tracking == DialogTracking::Branch {
            return self.tracked_by_call_id_lookups(msg, sdp, cap);
        }
        let mut seen = Seen::default();
        let placed = self.place_answer(msg, sdp, cap, &mut seen);
        let found = seen
            .keyed
            .then(|| seen.at.map(|index| DialogAt { index, exact: true }));
        Tracked {
            placed,
            before: seen.before,
            found,
        }
    }

    /// [`Self::process_message_tracked_capped`] by three lookups: [`Self::get`]
    /// before the message, the store's own, [`Self::find_dialog`] after.
    #[cfg(feature = "native")]
    fn tracked_by_call_id_lookups(
        &mut self,
        msg: SipMessage,
        sdp: &SdpRead,
        cap: usize,
    ) -> Tracked {
        let before = msg
            .call_id()
            .and_then(|id| self.get(id))
            .map(|d| d.state().clone());
        let placed = self.process_message_capped(msg, sdp, cap);
        let found = self
            .placed(&placed)
            .and_then(SipMessage::call_id)
            .map(|id| self.find_dialog(id));
        Tracked {
            placed,
            before,
            found,
        }
    }

    /// The message a [`Placed`] answer names: the dialog's newest stored
    /// message for [`Placed::Stored`], the message itself for
    /// [`Placed::Returned`].
    ///
    /// An index into the map, not a hash lookup, so reading a message back
    /// costs the caller nothing it did not pay before. `None` only when the
    /// store changed between the answer and this read (an eviction moved the
    /// dialogs, or the dialog's messages were removed): a `Stored` index is
    /// valid until the store next changes.
    #[cfg(feature = "native")]
    pub(crate) fn placed<'a>(&'a self, placed: &'a Placed) -> Option<&'a SipMessage> {
        match placed {
            Placed::Stored(index) => self
                .dialogs
                .get_index(*index)
                .and_then(|(_, d)| d.messages.last()),
            Placed::Returned(msg) => Some(msg),
        }
    }

    /// Where [`Self::get`] finds the dialog of `call_id`: its index, and
    /// whether the hit was by the exact key (what [`Self::get_mut`] finds)
    /// rather than, under `Branch` tracking, by the Call-ID prefix of the
    /// first unit.
    ///
    /// An index, not a reference, so a caller can find the dialog through a
    /// message the store holds and then change the store.
    pub(crate) fn find_dialog(&self, call_id: &str) -> Option<DialogAt> {
        if let Some(index) = self.key_index(call_id) {
            return Some(DialogAt { index, exact: true });
        }
        if self.tracking == DialogTracking::Branch {
            // The first unit of the Call-ID by the index, one more lookup,
            // where a scan of every key used to find it.
            let found = self
                .first_units
                .get(call_id)
                .and_then(|key| self.key_index(key));
            // Test builds check this in the tests' own oracle instead, so
            // the scan counter counts only a scan that answers.
            #[cfg(not(test))]
            debug_assert_eq!(
                found,
                self.first_unit_by_scan(call_id),
                "the Branch index disagrees with a scan for {call_id:?}"
            );
            return found.map(|index| DialogAt {
                index,
                exact: false,
            });
        }
        None
    }

    /// The first unit of `call_id` under `Branch` tracking, found by scanning
    /// every key: the answer [`Self::first_units`] gives in one lookup, kept
    /// to check it in debug builds and in the tests. Counted in test builds
    /// ([`prefix_scans_on_this_thread`]).
    fn first_unit_by_scan(&self, call_id: &str) -> Option<usize> {
        #[cfg(test)]
        PREFIX_SCANS.with(|n| n.set(n.get() + 1));
        let prefix = format!("{call_id}\n");
        self.dialogs.keys().position(|k| k.starts_with(&prefix))
    }

    /// The dialog at `index` of the store's map.
    pub(crate) fn dialog_at(&self, index: usize) -> Option<&SipDialog> {
        self.dialogs.get_index(index).map(|(_, d)| d)
    }

    /// [`Self::get_mut`] for a dialog already found by [`Self::find_dialog`]:
    /// the dialog when the hit was exact, `None` otherwise (`get_mut` does
    /// not search by prefix).
    ///
    /// # Side effects
    ///
    /// Bumps the generation counter, even when it answers `None`, as
    /// `get_mut` does.
    #[cfg(feature = "native")]
    pub(crate) fn exact_dialog_mut(&mut self, found: Option<DialogAt>) -> Option<&mut SipDialog> {
        self.generation += 1;
        let at = found.filter(|at| at.exact)?;
        self.dialogs.get_index_mut(at.index).map(|(_, d)| d)
    }

    /// The one message path every `process_message*` form takes, with the
    /// per-dialog message cap `cap`.
    ///
    /// # Returns
    ///
    /// `Ok` with the dialog's index when the store keeps the message as that
    /// dialog's newest; otherwise `Err` with what `back` makes of the message,
    /// which it receives unchanged: `drop` for a caller that does not read it
    /// again, `Box::new` for [`Placed::Returned`].
    ///
    /// # Side effects
    ///
    /// Tells `watch` whether the message had a key, the dialog under that key
    /// before the message, and where a dialog it opened was inserted.
    fn place<B>(
        &mut self,
        msg: SipMessage,
        sdp: &SdpRead,
        cap: usize,
        back: impl FnOnce(SipMessage) -> B,
        watch: &mut impl PlaceWatch,
    ) -> Result<usize, B> {
        self.generation += 1;
        self.sweep_th_mappings(msg.timestamp);
        // Look up by the borrowed Call-ID (str is Equivalent<String> for
        // IndexMap); the owned key is allocated only when a new dialog is
        // actually inserted — not once per message on the hot path.
        // CallId mode keeps the original no-allocation lookup: `str` is
        // Equivalent<String> for IndexMap, so the owned key is built only when
        // a dialog is actually inserted. Branch mode has to compose a key, so
        // it allocates — but only when the mode is switched on, leaving the
        // default hot path exactly as it was.
        let composed = match self.tracking {
            DialogTracking::CallId => None,
            DialogTracking::Branch => self.tracking_key(&msg),
        };
        let lookup: &str = match (composed.as_deref(), msg.call_id()) {
            (Some(k), _) => k,
            (None, Some(id)) => id,
            (None, None) => return Err(back(msg)),
        };
        let (dialog_idx, another) = if composed.is_some() {
            (self.key_index(lookup), None)
        } else {
            match self.route(lookup, &msg) {
                Routed::To(index) => (Some(index), None),
                Routed::Unknown => (None, None),
                Routed::Another(key, occurrence) => (None, Some((key, occurrence))),
                Routed::Refused => return Err(back(msg)),
            }
        };
        watch.keyed();
        // The method filter decides ONCE per dialog, on the message that
        // would open it: a message of a dialog already kept is always kept
        // (ACK, BYE, re-INVITE, in-dialog OPTIONS, ... and their replies);
        // a message of a dialog refused by method is always dropped.
        if dialog_idx.is_none() && self.method_filter_on() {
            if self.method_refused.contains(lookup) {
                self.messages_dropped_by_method += 1;
                return Err(back(msg));
            }
            if self.dropped_by_method(&msg) {
                self.messages_dropped_by_method += 1;
                self.method_refused
                    .remember(lookup, self.method_refused_cap);
                return Err(back(msg));
            }
        }
        #[cfg(feature = "native")]
        if dialog_idx.is_none() && self.admission.as_ref().is_some_and(|m| !m.matches(&msg)) {
            return Err(back(msg));
        }

        if let Some(idx) = dialog_idx {
            let Some((_, dialog)) = self.dialogs.get_index_mut(idx) else {
                return Err(back(msg)); // unreachable: idx came from get_index_of
            };
            watch.existing(dialog, idx);
            let before = Before::of(dialog);
            let status_code = msg.status_code;
            let advanced = advance_dialog_read(dialog, msg, cap, sdp);
            self.changes += 1;
            dialog.change_seq = self.changes;
            if !matches!(advanced, Advanced::Copy(_)) {
                self.counts.advanced(&before, dialog, status_code);
            }
            match advanced {
                Advanced::Copy(msg) | Advanced::PastCap(msg) => Err(back(msg)),
                Advanced::Stored => Ok(idx),
            }
        } else {
            // A message that cannot open a dialog changes nothing, and in
            // particular neither evicts a dialog nor counts a refusal: there
            // was no new dialog to make room for.
            let Some(dialog) = open_dialog_read(&msg, sdp) else {
                return Err(back(msg));
            };
            // Insert under the SAME key the lookup used, or the next
            // message for this unit would miss and create a duplicate.
            let (another, occurrence) = match another {
                Some((key, occurrence)) => (Some(key), occurrence),
                None => (None, 1),
            };
            let later = another.is_some();
            let key = match composed.or(another) {
                Some(k) => k,
                None => match msg.call_id() {
                    Some(id) => id.to_string(),
                    // unreachable: checked at function entry
                    None => return Err(back(msg)),
                },
            };
            // New dialog — check capacity
            if self.dialogs.len() >= self.max_dialogs {
                if self.rotate {
                    self.evict_oldest();
                } else {
                    // Full and not rotating: this new Call-ID is dropped.
                    // Counted once per Call-ID, the observability sibling of
                    // idle eviction.
                    if later && let Some(call_id) = msg.call_id() {
                        // So the refused call's next messages are not taken
                        // for the earlier call's.
                        self.note_reuse(call_id, None);
                    }
                    self.refuse(key);
                    return Err(back(msg));
                }
            }
            // Counted here, at the single site where a live message
            // creates a dialog -- not per message, which would turn one
            // call's own 200 OK into a second "call opened".
            *self
                .dialogs_opened_by_method
                .entry(dialog.method.as_str().to_string())
                .or_insert(0) += 1;
            self.counts.opened(&dialog, msg.status_code);
            let mut dialog = dialog;
            if later {
                dialog.call_id.clone_from(&key);
                dialog.occurrence = occurrence;
                if let Some(call_id) = msg.call_id() {
                    self.note_reuse(call_id, Some((&key, occurrence, msg.timestamp)));
                }
            }
            self.changes += 1;
            dialog.change_seq = self.changes;
            self.numbered += 1;
            dialog.number = self.numbered;
            // The dialog keeps its own copy of the opening message
            // (`SipDialog::new`), so `msg` is dropped here and the answer
            // names that copy.
            let (index, _) = self.dialogs.insert_full(key, dialog);
            self.note_unit_at(index);
            watch.inserted(index);
            Ok(index)
        }
    }

    /// Where `msg`, which carries `call_id`, goes: to a call the store holds,
    /// or to a new one ([`crate::sip::call_reuse`]).
    ///
    /// One lookup of the map for a Call-ID one call uses.
    fn route(&self, call_id: &str, msg: &SipMessage) -> Routed {
        if let Some(reused) = self.reused.get(call_id) {
            let calls: Vec<(usize, &SipDialog)> = reused
                .newest()
                .iter()
                .filter_map(|key| self.key_index(key))
                .filter_map(|index| Some((index, self.dialog_at(index)?)))
                .collect();
            let dialogs: Vec<&SipDialog> = calls.iter().map(|(_, d)| *d).collect();
            let Some(Owner { index, named }) = owner(&dialogs, msg) else {
                return Routed::Unknown;
            };
            if starts_new_call(dialogs[index], msg) {
                return self.another(call_id, reused.next);
            }
            if !named && self.refused.contains(&identity(call_id, reused.next)) {
                return Routed::Refused;
            }
            return Routed::To(calls[index].0);
        }
        let Some(index) = self.key_index(call_id) else {
            return Routed::Unknown;
        };
        let Some(dialog) = self.dialog_at(index) else {
            return Routed::Unknown;
        };
        // A Call-ID spelled as the identity of another Call-ID's later call
        // (no RFC 3261 Call-ID holds a `;`) is not that call.
        if dialog.occurrence > 1 || starts_new_call(dialog, msg) {
            return self.another(call_id, 2);
        }
        Routed::To(index)
    }

    /// The key of the next call that uses `call_id`, at place `from` or the
    /// first place after it whose key no dialog holds.
    fn another(&self, call_id: &str, from: u32) -> Routed {
        let mut occurrence = from;
        loop {
            let key = identity(call_id, occurrence);
            if !self.dialogs.contains_key(&key) {
                return Routed::Another(key, occurrence);
            }
            occurrence = occurrence.saturating_add(1);
        }
    }

    /// Record that `call_id` was used again. `opened`: the key, the place and
    /// the first message's time of the call that did; `None` when the store
    /// refused it.
    fn note_reuse(
        &mut self,
        call_id: &str,
        opened: Option<(&str, u32, chrono::DateTime<chrono::Utc>)>,
    ) {
        if !self.reused.contains_key(call_id) {
            let first = self
                .dialogs
                .get(call_id)
                .filter(|d| d.occurrence == 1)
                .map(|d| d.call_id.clone());
            self.reused.insert(
                call_id.to_owned(),
                ReusedCallId {
                    keys: first.into_iter().collect(),
                    next: 2,
                },
            );
        }
        let Some((key, occurrence, at)) = opened else {
            return;
        };
        let dialogs = &self.dialogs;
        if let Some(reused) = self.reused.get_mut(call_id) {
            // In the order the calls began, which is the order they were read
            // in unless a set of files was read in another order than recorded.
            let place = reused
                .keys
                .partition_point(|k| dialogs.get(k).is_none_or(|d| d.earliest_message_at <= at));
            reused.keys.insert(place, key.to_owned());
            reused.next = occurrence.saturating_add(1);
        }
    }

    /// Forget the calls of a reused Call-ID that the store no longer holds.
    fn forget_reused(&mut self) {
        let dialogs = &self.dialogs;
        self.reused.retain(|_, reused| {
            reused.keys.retain(|key| dialogs.contains_key(key));
            !reused.keys.is_empty()
        });
    }

    /// The dialog a message the store took in belongs to. [`Self::get`] of
    /// its Call-ID answers the first call that used the Call-ID; this answers
    /// the one the message is part of.
    #[must_use]
    pub fn dialog_of(&self, msg: &SipMessage) -> Option<&SipDialog> {
        let call_id = msg.call_id()?;
        let Some(reused) = self.reused.get(call_id) else {
            return self.get(call_id);
        };
        let calls: Vec<&SipDialog> = reused
            .newest()
            .iter()
            .filter_map(|key| self.dialogs.get(key))
            .collect();
        owner(&calls, msg).map(|o| calls[o.index])
    }

    /// The key of the call that uses `call_id`'s Call-ID and had begun at `at`,
    /// the newest of them; `None` when one call uses it. `call_id` is a
    /// Call-ID or a later call's key.
    #[must_use]
    pub fn call_at(&self, call_id: &str, at: chrono::DateTime<chrono::Utc>) -> Option<String> {
        if self.reused.is_empty() {
            return None;
        }
        let reused = self.reused.get(call_id).or_else(|| {
            let (wire, _) = call_id.rsplit_once(super::call_reuse::MARK)?;
            self.reused.get(wire)
        })?;
        let begun = reused.keys.iter().rev().find(|key| {
            self.dialogs
                .get(*key)
                .is_some_and(|d| d.earliest_message_at <= at)
        });
        begun.or(reused.keys.first()).cloned()
    }

    /// The newest call that uses the Call-ID `sip_call_id`, when more than
    /// one did: the key a surface that knows the Call-ID alone (a media
    /// relay's control traffic) links to. `None` when one call uses it.
    #[must_use]
    pub fn newest_reuse(&self, sip_call_id: &str) -> Option<&str> {
        self.reused
            .get(sip_call_id)
            .and_then(|reused| reused.keys.last())
            .map(String::as_str)
    }

    /// [`Self::process_message_read`], answering the key of the call the
    /// message went to when its Call-ID was used by more than one call.
    /// `None` otherwise: the key is then the Call-ID.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn process_message_of_call(
        &mut self,
        msg: SipMessage,
        sdp: &SdpRead,
    ) -> Option<String> {
        let mut at = At::default();
        let _ = self.place(msg, sdp, max_messages_per_dialog(), drop, &mut at);
        if self.reused.is_empty() {
            return None;
        }
        let dialog = self.dialog_at(at.0?)?;
        self.reused
            .contains_key(dialog.sip_call_id())
            .then(|| dialog.call_id.clone())
    }

    /// Count `key` as a dialog refused at capacity, unless it already was.
    ///
    /// # Side effects
    ///
    /// Remembers the key, forgetting the oldest ~1% of remembered keys in one
    /// batch past `max_dialogs` (the batching `evict_oldest` uses), and adds
    /// one to the lifetime refusal count when the key is new.
    fn refuse(&mut self, key: String) {
        if self.refused.contains(&key) {
            return;
        }
        if self.refused.len() >= self.max_dialogs.max(1) {
            let batch = (self.max_dialogs / 100).max(1).min(self.refused.len());
            self.refused.drain(0..batch);
        }
        self.refused.insert(key);
        self.capacity_dialogs_dropped += 1;
    }

    /// Keep only dialogs one of whose messages `matcher` admits: a message
    /// for a dialog the store does not hold opens one only when it matches,
    /// and every later message of a held dialog is kept. The TUI sets it from
    /// `-e` and the header patterns, so its call list follows dialogs the way
    /// the headless printout does. `None`, the default, keeps every dialog.
    #[cfg(feature = "native")]
    pub fn set_admission(&mut self, matcher: Option<crate::sip::matcher::SipMatcher>) {
        self.admission = matcher.filter(crate::sip::matcher::SipMatcher::is_active);
    }

    /// Select how messages are grouped. Must be set before any message is
    /// processed; changing it mid-capture would strand already-keyed entries.
    pub fn set_tracking(&mut self, tracking: DialogTracking) {
        self.tracking = tracking;
        self.rebuild_first_units();
    }

    /// Whether [`SipDialog::call_id`] names one tracked unit, so that
    /// [`Self::get_call`] is the whole answer for it. In `Branch` mode each
    /// transaction of a call is a unit of its own with the same Call-ID.
    #[must_use]
    pub fn one_unit_per_call_id(&self) -> bool {
        self.tracking == DialogTracking::CallId
    }

    /// The Call-ID part of a `Branch` unit key `Call-ID` + newline + branch;
    /// `None` for a key without a newline (the bare Call-ID).
    fn unit_call_id(key: &str) -> Option<&str> {
        key.split_once('\n').map(|(call_id, _)| call_id)
    }

    /// Record the unit just inserted at `index`, the end of the map: it is
    /// its Call-ID's first unit only when that Call-ID had none.
    fn note_unit_at(&mut self, index: usize) {
        if self.tracking != DialogTracking::Branch {
            return;
        }
        let Some((key, _)) = self.dialogs.get_index(index) else {
            return;
        };
        if let Some(call_id) = Self::unit_call_id(key)
            && !self.first_units.contains_key(call_id)
        {
            self.first_units.insert(call_id.to_string(), key.clone());
        }
    }

    /// Rebuild [`Self::first_units`] from the map, in its order: after a
    /// removal (eviction, retain, clear) or a reorder (sort, merge), which
    /// can change which unit of a Call-ID comes first.
    fn rebuild_first_units(&mut self) {
        self.forget_reused();
        self.first_units.clear();
        if self.tracking != DialogTracking::Branch {
            return;
        }
        for key in self.dialogs.keys() {
            if let Some(call_id) = Self::unit_call_id(key)
                && !self.first_units.contains_key(call_id)
            {
                self.first_units.insert(call_id.to_string(), key.clone());
            }
        }
    }

    /// The key `msg` groups under, given the configured mode.
    ///
    /// `\n` separates Call-ID from branch because a parsed header value cannot
    /// contain one, so no crafted Call-ID can forge a different unit's key.
    ///
    /// A message with no branch (RFC 2543 peers) falls back to Call-ID alone,
    /// so it groups exactly as it does today rather than collecting in one
    /// empty-branch bucket.
    fn tracking_key(&self, msg: &SipMessage) -> Option<String> {
        let call_id = msg.call_id()?;
        Ok::<String, ()>(match (self.tracking, msg.top_via_branch()) {
            (DialogTracking::Branch, Some(branch)) if !branch.is_empty() => {
                format!("{call_id}\n{branch}")
            }
            _ => call_id.to_string(),
        })
        .ok()
    }

    /// Look up a dialog by Call-ID; returns `None` when no dialog with
    /// that Call-ID is tracked.
    ///
    /// In `Branch` mode a Call-ID can name several tracked units (one per
    /// transaction), and this returns the FIRST in insertion order. That keeps
    /// `--call-report`, the REST API, the MCP tools and the TUI working on a
    /// Call-ID as they always have; `get_by_key` addresses one specific unit.
    ///
    /// A Call-ID several calls used names the oldest one the store holds. Code
    /// that keeps something for each call asks [`Self::get_call`] instead,
    /// which does not answer with another call once its own has left.
    pub fn get(&self, call_id: &str) -> Option<&SipDialog> {
        self.get_call(call_id).or_else(|| {
            let oldest = self.reused.get(call_id)?.keys.first()?;
            self.dialogs.get(oldest)
        })
    }

    /// The dialog whose [`SipDialog::call_id`] is `key`, and never another
    /// call that uses its Call-ID.
    #[must_use]
    pub fn get_call(&self, key: &str) -> Option<&SipDialog> {
        self.find_dialog(key)
            .and_then(|at| self.dialog_at(at.index))
    }

    /// Look up one specific tracked unit by its full tracking key.
    pub fn get_by_key(&self, key: &str) -> Option<&SipDialog> {
        self.dialogs.get(key)
    }

    /// Look up a dialog by Call-ID, returning a mutable reference, or
    /// `None` when the Call-ID is unknown.
    ///
    /// # Side effects
    ///
    /// Bumps the generation counter — even on a miss — because the
    /// handed-out reference may be used to mutate the dialog behind the
    /// store's back.
    pub fn get_mut(&mut self, call_id: &str) -> Option<&mut SipDialog> {
        self.generation += 1;
        let i = self.key_index(call_id)?;
        self.dialogs.get_index_mut(i).map(|(_, d)| d)
    }

    /// The index of the dialog under exactly `key`: the one hash lookup of
    /// the map that [`Self::get`], [`Self::get_mut`] and the message path
    /// make. Counted on this thread in test builds
    /// ([`key_lookups_on_this_thread`]), so a test can pin how many lookups
    /// one message costs.
    fn key_index(&self, key: &str) -> Option<usize> {
        #[cfg(test)]
        KEY_LOOKUPS.with(|n| n.set(n.get() + 1));
        self.dialogs.get_index_of(key)
    }

    /// Iterate over all tracked dialogs in insertion order (the TUI call
    /// list's default sort order).
    pub fn iter(&self) -> impl Iterator<Item = &SipDialog> {
        self.dialogs.values()
    }

    /// Fold other workers' dialogs into this store (multi-core merge,
    /// `--cores N`): [`Self::merge_replaying`] with no idle-compaction sweeps
    /// to replay.
    pub fn merge<K: Ord>(
        &mut self,
        others: impl IntoIterator<Item = DialogStore>,
        read_position: impl Fn(
            Option<&crate::capture::packet::FrameRef>,
            chrono::DateTime<chrono::Utc>,
        ) -> K,
    ) {
        self.merge_replaying(others, read_position, &[]);
    }

    /// Fold other workers' dialogs into this store (multi-core merge,
    /// `--cores N`), giving the store `--cores 1` builds from the same
    /// packets.
    ///
    /// # Same-key collisions are the normal case, not the rare one
    ///
    /// `crate::parallel` shards packets by host pair, which keeps an RTP stream
    /// and both directions of a flow on one worker. It does NOT keep a call's
    /// SIP on one worker: a call through a proxy or SBC is captured on two host
    /// pairs (access side and trunk side), and a Call-ID that two files of an
    /// `-I` set both carry may be on different pairs in each, so either
    /// reconstructs as fragments on several workers. On a carrier capture that
    /// is most of the traffic, not an edge case — measured at 1173 of 2311
    /// dialogs in one 100 MB file.
    ///
    /// The fragments are disjoint observations of one dialog, and the merged
    /// dialog is the one a single store fed all of them builds: their messages
    /// are replayed in READ order through the per-message rule
    /// `process_message` applies (see `rebuild_in_read_order`). Read order is
    /// the order the run read the packets in, which for a set of files is not
    /// timestamp order when the files overlap in time; an earlier version
    /// ordered the fragments by timestamp and combined their state, and its
    /// result depended on which worker owned which host pair.
    ///
    /// # Idle compaction
    ///
    /// `--cores 1` compacts idle dialogs at every sweep of the run
    /// ([`Self::compact_idle`]), and a dialog compacted while idle and then
    /// used again keeps the messages compaction left plus the later ones. The
    /// workers do not compact. `sweeps` are the sweeps `--cores 1` makes, at
    /// their places in the read order, and each dialog with more messages than
    /// compaction keeps is replayed with them: before each message, the last
    /// sweep since the previous message compacts it if it was idle then
    /// (several sweeps with no message between compact as the last one does),
    /// and after its last message, the run's last sweep does. A sweep's
    /// position sorts after every message of the packet that made it due and
    /// before the next packet's.
    ///
    /// # Capacity
    ///
    /// The cap is enforced here as `process_message` enforces it, because each
    /// worker enforces `--limit` only on its own shard: an unconditional insert
    /// let `--cores N` hold up to N × the cap. When the dialogs fit, each is
    /// admitted in the read order of its first message. When they do not,
    /// what the cap keeps depends on the order every message arrived in: under
    /// rotation a dialog evicted and then seen again is opened again with the
    /// messages after its return, and without rotation each refused Call-ID is
    /// counted once. So then every message of every fragment is replayed in
    /// read order through `process_message`, with the sweeps between them,
    /// and the dialogs, the capacity counts and the dialogs-opened counts are
    /// the ones that replay builds.
    ///
    /// That is the store `--cores 1` builds as long as no worker alone held
    /// more than `--limit` dialogs: a worker that did evicted or refused
    /// messages before the merge could see them. Its own evictions and
    /// refusals are then added to the counts the replay makes, and the dialogs
    /// can differ from `--cores 1`'s.
    ///
    /// # Arguments
    ///
    /// * `others` — The worker stores to fold in (consumed). All of them at
    ///   once, because a dialog spread over three workers has to be replayed
    ///   from all three fragments together.
    /// * `read_position` — Where a message or an engine sighting sits in the
    ///   run's read order, from its frame and its timestamp; any total order
    ///   the caller read them in. `crate::parallel` gives (the file's place in
    ///   the set, the frame's ordinal in the file), then the timestamp.
    /// * `sweeps` — The idle-compaction sweeps to replay: each one's position
    ///   in the same order, and its capture-clock "now", in read order.
    ///
    /// # Side effects
    ///
    /// Replaces this store's dialogs with the union of its own and `others'`,
    /// one per key, inserted in the read order of each dialog's first message
    /// and subject to `self`'s capacity; accumulates `others'` lifetime
    /// idle-eviction, capacity-rejection and capacity-eviction counters,
    /// their dialogs-opened counts (a key two workers both opened is counted
    /// once, as `process_message` counts it) and their engine sightings; adds
    /// what the replayed sweeps compacted; and bumps the generation counter.
    pub fn merge_replaying<K: Ord>(
        &mut self,
        others: impl IntoIterator<Item = DialogStore>,
        read_position: impl Fn(
            Option<&crate::capture::packet::FrameRef>,
            chrono::DateTime<chrono::Utc>,
        ) -> K,
        sweeps: &[(K, chrono::DateTime<chrono::Utc>)],
    ) {
        self.generation += 1;
        let message_position = |m: &SipMessage| read_position(m.frame.as_ref(), m.timestamp);
        let mut sightings = Vec::new();
        // Every dialog is numbered again below, in the merged order, from 1.
        self.numbered = 0;
        // This store's dialogs first, then the others' in the order given. The
        // order only breaks ties between positions.
        let mut stores = vec![std::mem::take(&mut self.dialogs)];
        for other in others {
            stores.push(other.dialogs);
            // Summed from the source, exactly like the counters below.
            // Counting the inserts as well would double every dialog that
            // survived the merge; counting nothing would lose every one the
            // target's cap rejected. A key opened on several workers is
            // corrected below.
            for (method, count) in other.dialogs_opened_by_method {
                *self.dialogs_opened_by_method.entry(method).or_insert(0) += count;
            }
            self.idle_messages_evicted += other.idle_messages_evicted;
            self.capacity_dialogs_dropped += other.capacity_dialogs_dropped;
            self.capacity_dialogs_evicted += other.capacity_dialogs_evicted;
            self.messages_dropped_by_method += other.messages_dropped_by_method;
            sightings.push(other.engine_sightings);
        }
        self.engine_sightings
            .merge(sightings, |s| read_position(s.frame.as_ref(), s.at));
        // The map is empty here (its dialogs were taken into `stores`),
        // so the Branch index starts empty too for the replay or the inserts.
        self.rebuild_first_units();
        let keep = keep_messages_per_idle_dialog();
        // For each key, whether its one fragment is the dialog one store
        // builds; and for each dialog, its key's place among the keys.
        let mut keys: IndexMap<&str, bool, ahash::RandomState> = IndexMap::default();
        keys.reserve(stores.iter().map(IndexMap::len).sum());
        let mut places: Vec<Vec<usize>> = Vec::with_capacity(stores.len());
        for store in &stores {
            places.push(
                store
                    .iter()
                    .map(|(key, dialog)| {
                        let entry = keys.entry(unnumbered_key(key, dialog));
                        let place = entry.index();
                        entry.and_modify(|whole| *whole = false).or_insert_with(|| {
                            dialog.occurrence == 1
                                && !compaction_due(dialog, &message_position, sweeps, keep)
                        });
                        place
                    })
                    .collect(),
            );
        }
        let whole: Vec<bool> = keys.into_values().collect();
        // A method filter decides once per dialog on the message read first,
        // and the workers kept every message (see `crate::parallel`): only a
        // replay in read order makes the decision `--cores 1` makes.
        let replay = whole.len() > self.max_dialogs || self.method_filter_on();
        // Every fragment of every key that has to be built again.
        let mut fragments: IndexMap<String, Vec<SipDialog>, ahash::RandomState> =
            IndexMap::default();
        for (store, places) in stores.iter_mut().zip(&mut places) {
            let mut at = places.iter();
            let apart = store.extract_if(.., |_, _| {
                replay || at.next().is_some_and(|&place| !whole[place])
            });
            for (key, dialog) in apart {
                let key = if dialog.occurrence > 1 {
                    dialog.sip_call_id().to_owned()
                } else {
                    key
                };
                fragments.entry(key).or_default().push(dialog);
            }
            places.retain(|&place| whole[place]);
        }
        if replay {
            self.replay_every_message(fragments, &message_position, sweeps);
            return;
        }
        let cap = MAX_MESSAGES_PER_DIALOG.load(std::sync::atomic::Ordering::Relaxed);
        let mut compacted = CompactStats::default();
        let by_calls = self.tracking == DialogTracking::CallId;
        let mut rebuilt: Vec<(MergePlace<K>, (String, SipDialog))> = Vec::new();
        let apart = whole.iter().enumerate().filter(|(_, whole)| !**whole);
        for ((place, _), (key, parts)) in apart.zip(fragments) {
            // Each worker counted its fragment as a dialog opened;
            // `process_message` opens each call once.
            for part in &parts {
                self.forget_opened(part.method.as_str());
            }
            let (calls, evicted) =
                rebuild_in_read_order(parts, &message_position, cap, sweeps, by_calls);
            if evicted > 0 {
                compacted.dialogs_compacted += 1;
                compacted.messages_evicted += evicted;
            }
            for dialog in calls {
                *self
                    .dialogs_opened_by_method
                    .entry(dialog.method.as_str().to_string())
                    .or_insert(0) += 1;
                let key = if dialog.occurrence > 1 {
                    dialog.call_id.clone()
                } else {
                    key.clone()
                };
                let place = MergePlace::of(&dialog, place, &message_position);
                rebuilt.push((place, (key, dialog)));
            }
        }
        self.note_compacted(compacted);
        // Each store lists its dialogs in read order, so they go straight from
        // its map into the merged one: a dialog is large, and a capture holds
        // many.
        let mut lanes = vec![MergeLane::sorting(rebuilt)];
        for (store, places) in stores.into_iter().zip(places) {
            let places: Vec<_> = store
                .values()
                .zip(places)
                .map(|(dialog, place)| MergePlace::of(dialog, place, &message_position))
                .collect();
            lanes.push(if places.is_sorted() {
                MergeLane::new(places, store.into_iter())
            } else {
                MergeLane::sorting(places.into_iter().zip(store).collect())
            });
        }
        self.dialogs.reserve(
            lanes
                .iter()
                .map(MergeLane::len)
                .sum::<usize>()
                .min(self.max_dialogs),
        );
        while let Some((key, mut dialog)) = MergeLane::take_first(&mut lanes) {
            if self.dialogs.len() >= self.max_dialogs {
                if self.rotate {
                    self.evict_oldest();
                } else {
                    self.refuse(key);
                    // Never opened, as `process_message` would never have
                    // opened it.
                    self.forget_opened(dialog.method.as_str());
                    continue;
                }
            }
            // The workers numbered their own changes; the merged store
            // numbers each dialog once, in the merged order. A `--cores` run
            // serves no tail, so no cursor spans the merge.
            self.changes += 1;
            dialog.change_seq = self.changes;
            self.numbered += 1;
            dialog.number = self.numbered;
            self.dialogs.insert(key, dialog);
        }
        self.index_reused();
        self.rebuild_first_units();
    }

    /// Rebuild `reused` from the dialogs a merge inserted.
    fn index_reused(&mut self) {
        self.reused.clear();
        for d in self.dialogs.values().filter(|d| d.occurrence > 1) {
            let reused = self.reused.entry(d.sip_call_id().to_owned()).or_default();
            reused.keys.push(d.call_id.clone());
            reused.next = reused.next.max(d.occurrence.saturating_add(1));
        }
        for (call_id, reused) in &mut self.reused {
            if self.dialogs.get(call_id).is_some_and(|d| d.occurrence == 1) {
                reused.keys.push(call_id.clone());
            }
            reused
                .keys
                .sort_by_key(|key| self.dialogs.get(key).map(|d| d.earliest_message_at));
        }
    }

    /// [`Self::merge_replaying`] when the fragments hold more keys than the
    /// cap: every message of every fragment through `process_message`, in
    /// read order, with `sweeps` compacting the store between them.
    ///
    /// The dialogs-opened and capacity counts are the replay's, plus the
    /// capacity counts the stores had before (zero unless a worker alone
    /// exceeded the cap; see [`Self::merge_replaying`]).
    fn replay_every_message<K: Ord>(
        &mut self,
        fragments: IndexMap<String, Vec<SipDialog>, ahash::RandomState>,
        message_position: &impl Fn(&SipMessage) -> K,
        sweeps: &[(K, chrono::DateTime<chrono::Utc>)],
    ) {
        let (dropped_before, evicted_before) =
            (self.capacity_dialogs_dropped, self.capacity_dialogs_evicted);
        self.capacity_dialogs_dropped = 0;
        self.capacity_dialogs_evicted = 0;
        self.dialogs_opened_by_method.clear();
        self.refused.clear();
        let cap = MAX_MESSAGES_PER_DIALOG.load(std::sync::atomic::Ordering::Relaxed);
        let mut tails: Vec<(String, UnkeptTail)> = Vec::new();
        let lanes = fragments
            .into_iter()
            .flat_map(|(key, parts)| {
                for part in parts.iter().filter(|p| p.messages.len() >= cap) {
                    tails.push((key.clone(), UnkeptTail::of(part)));
                }
                parts.into_iter().map(|p| p.messages)
            })
            .collect::<Vec<_>>();
        let mut next_sweep = 0usize;
        for (position, msg) in in_read_order(lanes, message_position) {
            let mut due = None;
            while let Some((at, now)) = sweeps.get(next_sweep)
                && *at < position
            {
                due = Some(*now);
                next_sweep += 1;
            }
            if let Some(now) = due {
                self.compact_idle(now);
            }
            self.process_message(msg);
        }
        if let Some((_, now)) = sweeps.get(next_sweep..).and_then(<[_]>::last) {
            self.compact_idle(*now);
        }
        for (key, tail) in &tails {
            let key = match self.reused.get(key) {
                Some(reused) => {
                    let calls = reused.keys.iter().filter_map(|k| self.dialogs.get(k));
                    tail.call_among(calls).and_then(|i| reused.keys.get(i))
                }
                None => Some(key),
            };
            if let Some(dialog) = key.and_then(|key| self.dialogs.get_mut(key)) {
                UnkeptTail::fold_all(std::slice::from_ref(tail), dialog);
            }
        }
        self.capacity_dialogs_dropped += dropped_before;
        self.capacity_dialogs_evicted += evicted_before;
    }

    /// Take one dialog opened by `method` back out of the dialogs-opened
    /// counts, removing the method once none is left.
    fn forget_opened(&mut self, method: &str) {
        if let Some(count) = self.dialogs_opened_by_method.get_mut(method) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.dialogs_opened_by_method.remove(method);
            }
        }
    }

    /// Reorder the dialogs by `key`, keeping equal keys in their current order.
    ///
    /// For a merged `--cores` store, whose order is the workers' rather than
    /// the capture's (see `crate::parallel`). Eviction removes the dialog at
    /// the front, so after a sort by capture order the oldest is still the
    /// one evicted.
    pub fn sort_dialogs_by_key<K: Ord>(&mut self, mut key: impl FnMut(&SipDialog) -> K) {
        self.dialogs.sort_by_cached_key(|_, dialog| key(dialog));
        self.rebuild_first_units();
        self.generation += 1;
    }

    /// Return the total number of tracked dialogs.
    /// The cap this store evicts against.
    ///
    /// Published so a surface can report occupancy rather than a bare count:
    /// `dialogs_active` alone is a number, beside its cap it is a decision.
    #[must_use]
    pub fn max_dialogs(&self) -> usize {
        self.max_dialogs
    }

    /// How many dialogs the store holds.
    pub fn len(&self) -> usize {
        self.dialogs.len()
    }

    /// Return `true` if the store contains no dialogs.
    pub fn is_empty(&self) -> bool {
        self.dialogs.is_empty()
    }

    /// Remove all dialogs from the store.
    ///
    /// # Side effects
    ///
    /// Drops every tracked dialog and engine sighting and bumps the
    /// generation counter. The
    /// lifetime counts ([`Self::counts`] among them) are NOT reset.
    pub fn clear(&mut self) {
        self.generation += 1;
        self.dialogs.clear();
        self.rebuild_first_units();
        self.refused.clear();
        self.engine_sightings = crate::relay_vocab::EngineSightings::for_dialogs(self.max_dialogs);
    }

    /// Retain only dialogs for which `predicate` returns `true`.
    ///
    /// # Arguments
    ///
    /// * `predicate` — Keep-function evaluated once per dialog.
    ///
    /// # Side effects
    ///
    /// Removes non-matching dialogs (preserving insertion order of the
    /// rest) and bumps the generation counter, even when nothing is
    /// removed.
    pub fn retain<F>(&mut self, predicate: F)
    where
        F: Fn(&SipDialog) -> bool,
    {
        self.generation += 1;
        self.dialogs.retain(|_, d| predicate(d));
        self.rebuild_first_units();
    }

    /// Whether `state` is one of the six this store calls active.
    ///
    /// Three of the six are calls at some stage (`Trying`, `Ringing`,
    /// `InCall`), one is a call being moved (`Transferring`), and two are
    /// SUBSCRIBE dialogs that carry no media at all (`Pending`, `Active`).
    /// A presence subscription is an active dialog and is not a call, which
    /// is why [`DialogStore::active_call_count`] exists separately.
    pub(crate) fn is_active_dialog_state(state: &DialogState) -> bool {
        matches!(
            state,
            DialogState::Trying
                | DialogState::Ringing
                | DialogState::InCall
                | DialogState::Transferring
                | DialogState::Pending
                | DialogState::Active
        )
    }

    /// Count dialogs in an active state: `Trying`, `Ringing`, `InCall`,
    /// `Transferring`, `Pending`, `Active`.
    ///
    /// Two of those six — `Pending` and `Active` — are SUBSCRIBE dialogs, so
    /// this number is not a count of calls and a box carrying only presence
    /// traffic reports a non-zero value here. For the number an operator
    /// graphs and alerts on, use [`DialogStore::active_call_count`].
    pub fn active_dialog_count(&self) -> usize {
        self.active_dialog_count_at(self.capture_now())
    }

    /// The clock this store measures idleness against: the newest message it
    /// has seen, falling back to the wall clock when it has seen none.
    ///
    /// NOT `Utc::now()`. A capture read from a file is dated by its packets —
    /// a 2024 trace opened today is not two years idle, it is a recording — and
    /// anchoring to the wall clock ages every offline dialog out at once. On a
    /// live capture the newest message IS approximately now, so one rule serves
    /// both without a mode flag.
    pub fn capture_now(&self) -> chrono::DateTime<chrono::Utc> {
        #[cfg(test)]
        CAPTURE_NOW_CALLS.with(|c| c.set(c.get() + 1));
        self.dialogs
            .values()
            .map(|d| d.latest_message_at)
            .max()
            .unwrap_or_else(chrono::Utc::now)
    }

    /// [`Self::active_dialog_count`] as of `now`, so it can be tested.
    pub fn active_dialog_count_at(&self, now: chrono::DateTime<chrono::Utc>) -> usize {
        self.dialogs
            .values()
            .filter(|d| Self::is_active_dialog_state(d.state()) && Self::recently_seen(d, now))
            .count()
    }

    /// Whether a dialog's newest message is inside [`active_idle_window`].
    ///
    /// A capture read from a file is dated by its packets, so `now` must be the
    /// caller's clock rather than the wall clock, or every offline dialog ages
    /// out at once.
    fn recently_seen(dialog: &SipDialog, now: chrono::DateTime<chrono::Utc>) -> bool {
        now.signed_duration_since(dialog.latest_message_at) <= active_idle_window()
    }

    /// Count calls that are up: dialogs in `InCall`, and nothing else.
    ///
    /// A dialog reaches `InCall` on the 200 OK to its INVITE and leaves it on
    /// the BYE, so this is the concurrent-call figure — the one that maps to
    /// channels in use, to a carrier's simultaneous-call limit, and to the
    /// alert an operator actually wants. It is by construction never greater
    /// than [`DialogStore::active_dialog_count`], which also counts calls
    /// still being set up and subscriptions that are not calls at all.
    pub fn active_call_count(&self) -> usize {
        self.active_call_count_at(self.capture_now())
    }

    /// [`Self::active_call_count`] as of `now`.
    ///
    /// A dialog enters `InCall` on the 200 OK and leaves on the BYE — and a BYE
    /// is not guaranteed to arrive. UDP loss, a capture started mid-call or
    /// restarted, a tap that sees one direction, a caller that vanishes: each
    /// leaves a dialog `InCall` forever. Counting those made the figure track
    /// uptime rather than concurrency, so it is bounded by
    /// [`active_idle_window`] and the window is stated wherever the number
    /// is published, because a concurrency figure nobody can interpret is not
    /// better than none.
    pub fn active_call_count_at(&self, now: chrono::DateTime<chrono::Utc>) -> usize {
        self.dialogs
            .values()
            .filter(|d| *d.state() == DialogState::InCall && Self::recently_seen(d, now))
            .count()
    }

    /// Find dialogs correlated to the given Call-ID with confidence scores.
    ///
    /// Checks eight correlation strategies per candidate dialog, in descending
    /// score order, first match wins:
    /// 1. **RFC 7989 `Session-ID`** (100): set intersection over the non-nil
    ///    halves, which is what survives a B2BUA swapping them.
    /// 1. **OpenSIPS topology-hiding Call-ID** (100, `tls` builds with a
    ///    configured secret): one leg's Call-ID decodes to the other's, and
    ///    the From tags agree. See [`crate::sip::th_callid::joins`].
    /// 2. **Correlation header** (100): the B-leg carries a configured header
    ///    (none by default, see `sip.xcid`) pointing at the source Call-ID, or
    ///    vice versa.
    /// 3. **RFC 7315 `related-icid`** (95): one leg's `related-icid` names the
    ///    other's `icid-value` — an intermediary declaring the link.
    /// 4. **RFC 8866 SDP origin tuple** (90): the whole uniqueness tuple, never
    ///    `sess-id` alone, on two legs open at one time, and only when no two
    ///    dialogs carrying it were open at one time on one hop. See
    ///    [`crate::sip::sdp_origin`].
    /// 5. **RFC 7315 `icid-value`** (85): both legs carry the same charging
    ///    identifier.
    /// 6. **Via branch** (80): INVITE messages share a Via branch parameter.
    /// 7. **Timing heuristic** (50): both INVITE dialogs share an endpoint IP
    ///    and started within the configured leg-correlation window of each
    ///    other — two seconds unless `[sip] leg_correlation_window_ms` or
    ///    `--leg-correlation-window` says otherwise. The only one of the eight
    ///    that is a guess rather than an identifier comparison.
    ///
    /// Results are sorted by score descending.
    ///
    /// # Arguments
    ///
    /// * `call_id` — Call-ID of the source dialog to correlate from.
    ///
    /// # Returns
    ///
    /// Borrowed correlation results, one per matching dialog; empty when
    /// the Call-ID is unknown or nothing correlates.
    pub fn find_correlated_scored(&self, call_id: &str) -> Vec<CorrelationResult<'_>> {
        self.find_correlated_scored_many(&[call_id])
            .pop()
            .unwrap_or_default()
    }

    /// [`Self::find_correlated_scored`] for each of `call_ids`, in one pass
    /// over the store.
    ///
    /// Answer `i` is the one `find_correlated_scored(call_ids[i])` gives: the
    /// same legs, scores, reasons and order, and empty for an unknown
    /// Call-ID. What one pass saves is the candidate side: each dialog's SDP
    /// origins are read once for all of `call_ids`, not once per Call-ID, so
    /// a page of N containers no longer reads every SDP body N times.
    pub fn find_correlated_scored_many(
        &self,
        call_ids: &[&str],
    ) -> Vec<Vec<CorrelationResult<'_>>> {
        let sources: Vec<Option<&SipDialog>> = call_ids.iter().map(|id| self.get(id)).collect();
        let origin_joined = self.sdp_origin_joins_many(&sources);
        let probes: Vec<Option<CorrelationSource<'_>>> = sources
            .iter()
            .map(|source| source.map(|d| self.correlation_source(d)))
            .collect();
        let mut results: Vec<Vec<CorrelationResult<'_>>> = vec![Vec::new(); call_ids.len()];
        for candidate in self.dialogs.values() {
            for ((probe, joined), found) in probes.iter().zip(&origin_joined).zip(&mut results) {
                if let Some(probe) = probe
                    && let Some(r) = self.correlate_one(probe, joined, candidate)
                {
                    found.push(r);
                }
            }
        }
        // Sort by score descending
        for found in &mut results {
            crate::sort::sort_by_dyn(found, &mut |a, b| {
                std::cmp::Reverse(a.score).cmp(&std::cmp::Reverse(b.score))
            });
        }
        results
    }

    /// What `find_correlated_scored` reads off the source dialog once, before
    /// it compares the source with every candidate.
    fn correlation_source<'a>(&'a self, dialog: &'a SipDialog) -> CorrelationSource<'a> {
        // Strategy 1 data: correlation-header values from the source dialog,
        // across every configured xcid header name. A set gives O(1)
        // membership per candidate instead of a linear scan.
        let x_call_ids: std::collections::HashSet<&str> = dialog
            .messages
            .iter()
            .flat_map(|m| self.xcid_headers.iter().filter_map(move |h| m.header(h)))
            .collect();

        // Strategy 0 data: every RFC 7989 Session-ID the source dialog carried.
        // Parsed once here rather than per candidate, and kept as a list
        // because a dialog can legitimately show the pair converging — `nil`
        // on the first INVITE, then both halves once the far end answers.
        let src_session_ids: Vec<crate::sip::session_id::SessionId> = dialog
            .messages
            .iter()
            .filter_map(|m| m.header("Session-ID"))
            .filter_map(crate::sip::session_id::SessionId::parse)
            .collect();

        // Charging-vector data: every RFC 7315 `icid-value` and every
        // `related-icid` the source dialog carried, across repeated
        // `P-Charging-Vector` headers and every message. Sets, so the candidate
        // side is O(1) per value.
        //
        // Empty and malformed values never reach here — the parser returns
        // `None` for them — which is what keeps two legs that both lack the
        // header from correlating on a shared nothing. `icid-generated-at`,
        // `orig-ioi`, `term-ioi` and `transit-ioi` are never read: matching on
        // a generating address would correlate every call one proxy touched.
        let src_icids: std::collections::HashSet<std::borrow::Cow<'_, str>> = dialog
            .messages
            .iter()
            .flat_map(crate::sip::charging_vector::message_icids)
            .collect();
        let src_related_icids: std::collections::HashSet<std::borrow::Cow<'_, str>> = dialog
            .messages
            .iter()
            .flat_map(crate::sip::charging_vector::message_related_icids)
            .collect();

        // Strategy 1.5 data, the candidates a shared RFC 8866 origin tuple
        // ties to the source, is `sdp_origin_joins_many`'s: worked out before
        // the pass because the rule reads every dialog that carries the tuple,
        // not only the pair being compared.

        // Strategy 2 data: Via branches from INVITE messages in the source dialog
        let src_branches: std::collections::HashSet<&str> = dialog
            .messages
            .iter()
            .filter(|m| m.is_request && m.method.as_ref() == Some(&SipMethod::Invite))
            .flat_map(|m| m.via_headers())
            .filter_map(|v| extract_via_branch(v))
            .filter(|b| is_unique_branch(b))
            .collect();

        // Strategy 3 data: endpoint IPs and creation time
        let src_ips = [dialog.src_addr, dialog.dst_addr];
        let is_invite = dialog.method == SipMethod::Invite;

        // Strategy 0.5 data: the source decoded once, when it is a hidden leg.
        #[cfg(feature = "tls")]
        let src_th = self
            .th_callid
            .as_deref()
            .map(|th| (th, th.decode(dialog.sip_call_id())));

        CorrelationSource {
            dialog,
            x_call_ids,
            src_session_ids,
            src_icids,
            src_related_icids,
            src_branches,
            src_ips,
            is_invite,
            #[cfg(feature = "tls")]
            src_th,
        }
    }

    /// The strongest strategy that ties `candidate` to the source `src`, first
    /// match wins in descending score order; `None` when none does or the
    /// candidate is the source. `origin_joined` is the source's
    /// [`Self::sdp_origin_joins_many`] answer.
    fn correlate_one<'a>(
        &self,
        src: &CorrelationSource<'_>,
        origin_joined: &std::collections::HashSet<&str>,
        candidate: &'a SipDialog,
    ) -> Option<CorrelationResult<'a>> {
        let dialog: &SipDialog = src.dialog;
        let call_id: &str = dialog.sip_call_id();
        let x_call_ids = &src.x_call_ids;
        let src_session_ids = &src.src_session_ids;
        let src_icids = &src.src_icids;
        let src_related_icids = &src.src_related_icids;
        let src_branches = &src.src_branches;
        let src_ips = src.src_ips;
        let is_invite = src.is_invite;
        #[cfg(feature = "tls")]
        let src_th = &src.src_th;
        // Two calls with one Call-ID are two calls, not two legs of one: the
        // identifiers a reused Call-ID comes with (a load generator's
        // branches, say) are reused as well.
        if candidate.sip_call_id() == call_id {
            return None;
        }

        // Strategy 0: RFC 7989 Session-ID (score=100). Checked first
        // because it is the only strategy that survives a B2BUA, so where
        // it applies it is the answer and the rest are noise.
        //
        // `same_session_as` is set intersection, NOT string equality: the
        // two halves swap perspective across the SBC, so the header VALUES
        // differ on either side of it while describing one call.
        if !src_session_ids.is_empty() {
            let session_match = candidate
                .messages
                .iter()
                .filter_map(|m| m.header("Session-ID"))
                .filter_map(crate::sip::session_id::SessionId::parse)
                .any(|cand| src_session_ids.iter().any(|src| src.same_session_as(&cand)));
            if session_match {
                return Some(CorrelationResult {
                    dialog: candidate,
                    score: CorrelationReason::SessionId.score(),
                    reason: CorrelationReason::SessionId,
                });
            }
        }

        // Strategy 0.4: OpenSIPS named the pair in an E_SIPNAB_TH_MAP event
        // (score=100). Checked before the decode, because it is what
        // OpenSIPS stated rather than what sipnab worked out.
        if self.th_mappings.links(call_id, candidate.sip_call_id()) {
            return Some(CorrelationResult {
                dialog: candidate,
                score: CorrelationReason::TopologyHidingMapping.score(),
                reason: CorrelationReason::TopologyHidingMapping,
            });
        }

        // Strategy 0.5: OpenSIPS topology-hiding Call-ID (score=100). Either
        // the source or the candidate is the hidden leg; the other must be
        // exactly the decoded Call-ID with the same From tag.
        #[cfg(feature = "tls")]
        if let Some((th, src_decoded)) = &src_th {
            use crate::sip::th_callid::Decode;
            let joined = match src_decoded {
                Decode::NotHidden => {
                    let cand = th.decode(candidate.sip_call_id());
                    Self::th_joins(&cand, candidate, dialog)
                }
                decoded => Self::th_joins(decoded, dialog, candidate),
            };
            if joined {
                return Some(CorrelationResult {
                    dialog: candidate,
                    score: CorrelationReason::TopologyHidingCallid.score(),
                    reason: CorrelationReason::TopologyHidingCallid,
                });
            }
        }

        // Strategy 1: correlation-header match (score=100)
        let xcid_match = x_call_ids.contains(candidate.sip_call_id())
            || candidate.messages.iter().any(|m| {
                self.xcid_headers
                    .iter()
                    .any(|h| m.header(h).is_some_and(|v| v == call_id))
            });

        if xcid_match {
            return Some(CorrelationResult {
                dialog: candidate,
                score: CorrelationReason::XCallId.score(),
                reason: CorrelationReason::XCallId,
            });
        }

        // Strategy 1.2: RFC 7315 `related-icid` (score=95). Matched in BOTH
        // directions — this dialog's `related-icid` against the candidate's
        // `icid-value`, and the reverse — because the pointer the RFC
        // describes is one-way (the new leg names the old one) and the
        // caller may ask from either end. What that costs is the record of
        // which leg came first, which nothing downstream reads today.
        //
        // Placed ABOVE the SDP origin tuple, which is a DIVERGENCE from
        // docs/design/icid-correlation.md §4: that section says both new
        // checks sit between `sdp_origin` and `via_branch`, and also that
        // "order of evaluation follows score". Those disagree at 95 > 90.
        // The principle wins: this loop is first-match-wins and the results
        // are then sorted by score, so a 95 check running after a 90 check
        // would report a leg that matched both as the weaker strategy at
        // the weaker score.
        if !src_related_icids.is_empty() || !src_icids.is_empty() {
            let related_match = candidate.messages.iter().any(|m| {
                crate::sip::charging_vector::message_icids(m)
                    .iter()
                    .any(|icid| src_related_icids.contains(icid.as_ref()))
                    || crate::sip::charging_vector::message_related_icids(m)
                        .iter()
                        .any(|rel| src_icids.contains(rel.as_ref()))
            });
            if related_match {
                return Some(CorrelationResult {
                    dialog: candidate,
                    score: CorrelationReason::ChargingVectorRelatedIcid.score(),
                    reason: CorrelationReason::ChargingVectorRelatedIcid,
                });
            }
        }

        // Strategy 1.5: SDP origin tuple (score=90). Between the
        // correlation headers and the Via branch: it is a real identifier
        // that the RFC defines as globally unique, but it names the media
        // session rather than the dialog, and an SBC that re-originates SDP
        // replaces it.
        //
        // A shared tuple counts only when the two legs were open at one
        // time and the tuple is not shown reused anywhere in the store:
        // endpoints and SIPp reuse it, so the tuple alone is not the
        // identifier RFC 8866 section 5.2 says it is. A pair the rule
        // refuses falls through to the weaker strategies below.
        if origin_joined.contains(candidate.call_id.as_str()) {
            return Some(CorrelationResult {
                dialog: candidate,
                score: CorrelationReason::SdpOrigin.score(),
                reason: CorrelationReason::SdpOrigin,
            });
        }

        // Strategy 1.7: plain RFC 7315 `icid-value` equality (score=85),
        // between the SDP origin tuple and the Via branch. Reached only
        // when `related-icid` did not match, so the two reasons stay
        // distinguishable: this one is "an intermediary carried a
        // per-dialog identifier onto a second dialog", which no RFC grants.
        if !src_icids.is_empty() {
            let icid_match = candidate
                .messages
                .iter()
                .flat_map(crate::sip::charging_vector::message_icids)
                .any(|icid| src_icids.contains(icid.as_ref()));
            if icid_match {
                return Some(CorrelationResult {
                    dialog: candidate,
                    score: CorrelationReason::ChargingVectorIcid.score(),
                    reason: CorrelationReason::ChargingVectorIcid,
                });
            }
        }

        // Strategy 2: Via branch overlap (score=80). Scan the candidate's
        // INVITE branches directly, short-circuiting on the first hit —
        // no per-candidate Vec allocation. The source's branches are those
        // `is_unique_branch` accepts, so a candidate's hit is one too.
        if !src_branches.is_empty() {
            let branch_overlap = candidate
                .messages
                .iter()
                .filter(|m| m.is_request && m.method.as_ref() == Some(&SipMethod::Invite))
                .flat_map(|m| m.via_headers())
                .filter_map(|v| extract_via_branch(v))
                .any(|b| src_branches.contains(b));

            if branch_overlap {
                return Some(CorrelationResult {
                    dialog: candidate,
                    score: CorrelationReason::ViaBranch.score(),
                    reason: CorrelationReason::ViaBranch,
                });
            }
        }

        // Strategy 3: Timing heuristic (score=50)
        if is_invite && candidate.method == SipMethod::Invite {
            let candidate_ips = [candidate.src_addr, candidate.dst_addr];
            let ip_overlap = src_ips.iter().any(|ip| candidate_ips.contains(ip));
            if ip_overlap {
                let time_diff = (dialog.created_at - candidate.created_at)
                    .num_milliseconds()
                    .unsigned_abs();
                if time_diff <= self.leg_correlation_window_ms {
                    return Some(CorrelationResult {
                        dialog: candidate,
                        score: CorrelationReason::TimingHeuristic.score(),
                        reason: CorrelationReason::TimingHeuristic,
                    });
                }
            }
        }
        None
    }

    /// The Call-IDs of the dialogs that `source` is one media session with by
    /// a shared RFC 8866 origin tuple, by the rule in
    /// [`crate::sip::sdp_origin`]: the two were open at one time, and no two
    /// dialogs in the store carrying that tuple were open at one time on one
    /// hop.
    ///
    /// One answer per entry of `sources` (empty for `None`), from one pass
    /// over the store that reads each dialog's SDP origins once: a source's
    /// own origins are read before the pass and reused as a candidate's, and
    /// no other dialog's are read when no source carries one.
    fn sdp_origin_joins_many<'a>(
        &'a self,
        sources: &[Option<&SipDialog>],
    ) -> Vec<std::collections::HashSet<&'a str>> {
        use crate::sip::sdp_origin::{OriginCarrier, joins, origin_reused};
        type Carriers<'k, 'a> = std::collections::HashMap<
            &'k crate::sip::sdp::SdpOriginKey,
            Vec<(&'a str, OriginCarrier)>,
        >;
        let src_keys: Vec<std::collections::HashSet<crate::sip::sdp::SdpOriginKey>> = sources
            .iter()
            .map(|s| s.map(dialog_origin_keys).unwrap_or_default())
            .collect();
        let mut joined = vec![std::collections::HashSet::new(); sources.len()];
        if src_keys.iter().all(std::collections::HashSet::is_empty) {
            return joined;
        }
        // A source's keys, by its Call-ID, to reuse when the pass reaches it.
        let mut own: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for (i, s) in sources.iter().enumerate() {
            if let Some(s) = s {
                own.entry(s.call_id.as_str()).or_insert(i);
            }
        }
        // Per source, per source tuple: every other dialog that carries it.
        let mut carriers: Vec<Carriers<'_, 'a>> = vec![Carriers::new(); sources.len()];
        for candidate in self.dialogs.values() {
            let read;
            let keys = match own.get(candidate.call_id.as_str()) {
                Some(&i) => &src_keys[i],
                None => {
                    read = dialog_origin_keys(candidate);
                    &read
                }
            };
            for ((source, keys_of_source), by_key) in
                sources.iter().zip(&src_keys).zip(&mut carriers)
            {
                let Some(source) = source else { continue };
                if candidate.call_id == source.call_id {
                    continue;
                }
                for k in keys_of_source.iter().filter(|k| keys.contains(*k)) {
                    by_key
                        .entry(k)
                        .or_default()
                        .push((candidate.call_id.as_str(), OriginCarrier::of(candidate)));
                }
            }
        }
        for ((source, by_key), out) in sources.iter().zip(&carriers).zip(&mut joined) {
            let Some(source) = source else { continue };
            let src = OriginCarrier::of(source);
            for list in by_key.values() {
                let mut all: Vec<OriginCarrier> = list.iter().map(|(_, c)| *c).collect();
                all.push(src);
                let reused = origin_reused(&all);
                for (call_id, c) in list {
                    if joins(&src, c, reused) {
                        out.insert(*call_id);
                    }
                }
            }
        }
        joined
    }

    /// Walk the correlation graph from `call_id`, breadth-first, following only
    /// identifier matches -- a timing guess is a leaf, its subtree unsearched --
    /// up to `limit` legs including the root. `None` when the Call-ID is unknown.
    ///
    /// The one walk both `get_call_tree` and the REST `/v1/dialogs/{id}/tree`
    /// route render, so they cannot disagree about the shape of a call. The walk
    /// is symmetric: naming any leg returns the same tree, rooted differently.
    pub fn correlation_tree(&self, call_id: &str, limit: usize) -> Option<CorrelationTree> {
        let root = self.get(call_id)?;

        let mut legs = vec![TreeLeg {
            call_id: root.call_id.clone(),
            depth: 0,
            parent_call_id: None,
            score: None,
            strategy: None,
            method: None,
            identifier_match: None,
            // Overwritten below from `walked`; the root is always walked.
            followed: false,
            // Filled in below, once per leg, from the one status rule.
            th_callid: None,
        }];
        let mut total_messages = root.messages.len();
        let mut first_activity = root.earliest_message_at;
        let mut last_activity = root.latest_message_at;

        // Seeded with the root so a leg correlating back to it -- which most
        // strategies do, being symmetric -- is not re-added as its own child.
        let mut seen: std::collections::HashSet<String> =
            std::collections::HashSet::from([root.call_id.clone()]);
        let mut walked: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut queue: std::collections::VecDeque<(String, u32)> =
            std::collections::VecDeque::from([(root.call_id.clone(), 0)]);
        let mut truncated = false;
        let mut heuristic_edges = 0usize;
        let mut max_depth = 0u32;

        while let Some((parent, depth)) = queue.pop_front() {
            walked.insert(parent.clone());
            let mut found = self.find_correlated_scored(&parent);
            // `find_correlated_scored` sorts by score alone, so ties fall in
            // store order and two runs can emit legs in different orders. A tree
            // a caller diffs across polls must be stable, so the Call-ID breaks
            // the tie.
            crate::sort::sort_by_dyn(&mut found, &mut |a, b| {
                b.score
                    .cmp(&a.score)
                    .then_with(|| a.dialog.call_id.cmp(&b.dialog.call_id))
            });

            for r in found {
                if !seen.insert(r.dialog.call_id.clone()) {
                    continue;
                }
                if legs.len() >= limit {
                    truncated = true;
                    break;
                }
                let (strategy, identifier_match) = r.reason.strategy();
                if !identifier_match {
                    heuristic_edges += 1;
                }
                let child_depth = depth + 1;
                max_depth = max_depth.max(child_depth);
                total_messages += r.dialog.messages.len();
                first_activity = first_activity.min(r.dialog.earliest_message_at);
                last_activity = last_activity.max(r.dialog.latest_message_at);
                legs.push(TreeLeg {
                    call_id: r.dialog.call_id.clone(),
                    depth: child_depth,
                    parent_call_id: Some(parent.clone()),
                    score: Some(r.score),
                    strategy: Some(strategy),
                    method: Some(r.reason.method()),
                    identifier_match: Some(identifier_match),
                    followed: false,
                    th_callid: None,
                });
                if identifier_match {
                    queue.push_back((r.dialog.call_id.clone(), child_depth));
                }
            }
            if truncated {
                break;
            }
        }

        // Set from what the walk ACTUALLY visited, not from the decision to
        // enqueue: a leg still in the queue when the cap ended the walk is a leaf
        // in this answer whatever its strategy, and reporting it as followed
        // would claim its subtree was searched.
        for leg in &mut legs {
            leg.followed = walked.contains(&leg.call_id);
            leg.th_callid = self.th_callid_status(&leg.call_id);
        }
        crate::sort::sort_by_dyn(&mut legs, &mut |a, b| {
            let a_created = self.get(&a.call_id).map(|d| d.created_at);
            let b_created = self.get(&b.call_id).map(|d| d.created_at);
            a.depth
                .cmp(&b.depth)
                .then_with(|| a_created.cmp(&b_created))
                .then_with(|| a.call_id.cmp(&b.call_id))
        });

        Some(CorrelationTree {
            legs,
            max_depth,
            truncated,
            heuristic_edges,
            total_messages,
            first_activity: Some(first_activity),
            last_activity: Some(last_activity),
        })
    }

    /// Dialogs bucketed by their first message's instant into fixed-width
    /// intervals aligned to the epoch, oldest first, gaps included. Each entry
    /// is the interval's start and how many dialogs opened in it.
    ///
    /// The one bucketing rule the MCP `timeline` tool and the REST `/v1/timeline`
    /// route share, so a histogram is bucketed one way. Aligned to the epoch,
    /// not to the first call, so two captures line up. `width_seconds` must be
    /// non-zero -- callers reject a zero width, which would put every dialog in
    /// every bucket.
    ///
    /// # Errors
    ///
    /// [`TimelineTooWide`] when the dialogs span more than
    /// [`MAX_TIMELINE_BUCKETS`] intervals of this width. The instants come
    /// from the capture (a pcap record's timestamp, a HEP sender's clock), so
    /// two dialogs decades apart are one forged packet away, and every
    /// interval between them would be built and serialized.
    pub fn timeline_buckets(
        &self,
        width_seconds: u64,
    ) -> Result<Vec<(chrono::DateTime<chrono::Utc>, u64)>, TimelineTooWide> {
        bucket_by_start(self.iter().map(|d| d.created_at), width_seconds)
    }

    /// A page of dialogs for change-tracking pollers: those changed after
    /// `cursor` (all of them when `cursor` is `None`), in the order they last
    /// changed, truncated to `limit`, plus the cursor to resume from.
    ///
    /// A change is a message processed for the dialog, numbered by the
    /// store's change sequence ([`SipDialog::change_seq`]), which only rises.
    /// The cursor names a change, so a dialog that changes after a cursor was
    /// handed out comes back after it whatever the message's timestamp. It
    /// used to name a position on `updated_at`, which moves back when sipnab
    /// reads a message stamped older than one it already read; the dialog
    /// then fell behind a cursor already returned and never came back. A
    /// version-1 cursor (`<RFC 3339>[|<Call-ID>]`) is still read, with its old
    /// `updated_at` meaning, and the page hands back a version-2 one.
    ///
    /// The order and the truncation are one rule, shared by the MCP
    /// `tail_dialogs` tool and the REST `/v1/dialogs/tail` route. Sorting
    /// BEFORE truncating is the point: the store's own order is insertion
    /// order, and truncating that first would let `next_cursor` name a row
    /// past dialogs the page never returned, so the next poll would skip them.
    /// `next_cursor` is `None` when nothing matched.
    pub fn tail_page(
        &self,
        cursor: Option<&crate::cursor::TailCursor>,
        limit: usize,
    ) -> (Vec<&SipDialog>, Option<String>) {
        use crate::cursor::TailCursor;
        let mut changed: Vec<&SipDialog> = self
            .iter()
            .filter(|d| match cursor {
                None => true,
                Some(TailCursor::Change(after)) => d.change_seq > *after,
                Some(TailCursor::Legacy(c)) => c.precedes(d.updated_at, &d.call_id),
            })
            .collect();
        // Change order: unique per dialog, so there is no tie to break.
        crate::sort::sort_by_dyn(&mut changed, &mut |a, b| a.change_seq.cmp(&b.change_seq));
        changed.truncate(limit);
        let next_cursor = changed.last().map(|d| Self::tail_cursor_of(d));
        (changed, next_cursor)
    }

    /// The tail cursor that resumes after `dialog`: the one rule for
    /// `next_cursor` and for the cursor after each row of a page.
    #[must_use]
    pub fn tail_cursor_of(dialog: &SipDialog) -> String {
        crate::cursor::format_tail_cursor(dialog.change_seq)
    }

    /// Find dialogs correlated to the given Call-ID, discarding the reason.
    ///
    /// Returns every correlated dialog, regardless of score. All seven
    /// strategies [`find_correlated_scored`](Self::find_correlated_scored)
    /// evaluates emit a score of at least 50, so there is no sub-threshold tier
    /// to discard here; empty when the Call-ID is unknown or nothing
    /// correlates.
    ///
    /// Callers that will report the answer should prefer
    /// [`find_correlated_scored`](Self::find_correlated_scored): dropping the
    /// reason makes an identifier match and a timing guess indistinguishable,
    /// which is how a hypothesis gets presented as a finding.
    pub fn find_correlated(&self, call_id: &str) -> Vec<&SipDialog> {
        self.find_correlated_scored(call_id)
            .into_iter()
            .map(|r| r.dialog)
            .collect()
    }

    /// Evict the oldest dialogs (front of insertion order) in a batch.
    ///
    /// `shift_remove_index(0)` is O(n) — under cap pressure (a unique
    /// Call-ID flood) that made EVERY insert pay a full-store shift,
    /// a CPU-DoS ceiling of a few thousand inserts/sec at the 10k cap.
    /// Draining ~1% of capacity at once pays one O(n) shift per batch:
    /// amortized O(100) per insert, insertion-order iteration preserved
    /// (the TUI call list's default sort is store order). The store may
    /// briefly sit up to cap/100 below the cap; the cap remains a hard
    /// upper bound.
    ///
    /// # Side effects
    ///
    /// Removes up to `max_dialogs / 100` (at least 1) dialogs from the
    /// front of the map, dropping their messages, and adds them to the
    /// lifetime `capacity_dialogs_evicted` counter. Callers bump the
    /// generation counter; this helper does not.
    ///
    /// The counting lives HERE rather than at the call sites so every path
    /// that rotates is instrumented by construction. It previously lived in
    /// the `--no-rotate` branch of `process_message` alone, which meant the
    /// default policy — this one — discarded the oldest calls and counted
    /// nothing at all.
    fn evict_oldest(&mut self) {
        let batch = (self.max_dialogs / 100).max(1).min(self.dialogs.len());
        self.dialogs.drain(0..batch);
        self.rebuild_first_units();
        self.capacity_dialogs_evicted += batch as u64;
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread asked [`quiet_past_idle_window`]. Tests read
    /// it to check which dialogs a sweep asks; per thread, so parallel tests
    /// do not count each other's sweeps.
    static IDLE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// How many hash lookups of the dialog map [`DialogStore::key_index`]
    /// made on this thread. Per thread, so parallel tests do not count each
    /// other's lookups.
    static KEY_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
thread_local! {
    /// How many scans of every key [`DialogStore::first_unit_by_scan`] made
    /// on this thread to find a `Branch` unit by its Call-ID prefix.
    static PREFIX_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The value of [`PREFIX_SCANS`] on this thread.
#[cfg(test)]
fn prefix_scans_on_this_thread() -> usize {
    PREFIX_SCANS.with(std::cell::Cell::get)
}

/// The value of [`KEY_LOOKUPS`] on this thread.
#[cfg(all(test, feature = "native"))]
pub(crate) fn key_lookups_on_this_thread() -> usize {
    KEY_LOOKUPS.with(std::cell::Cell::get)
}

/// The value of [`IDLE_CHECKS`] on this thread.
#[cfg(test)]
fn idle_checks_on_this_thread() -> usize {
    IDLE_CHECKS.with(std::cell::Cell::get)
}

/// Whether `dialog` has been quiet longer than [`idle_compact_after`] at
/// `now`.
///
/// From the newest message, not the last one read: an older-stamped message
/// read late does not make a dialog that is still talking idle.
fn quiet_past_idle_window(dialog: &SipDialog, now: chrono::DateTime<chrono::Utc>) -> bool {
    #[cfg(test)]
    IDLE_CHECKS.with(|n| n.set(n.get() + 1));
    now - dialog.latest_message_at > idle_compact_after()
}

/// Compact one dialog as [`DialogStore::compact_idle`] does at `now`: when it
/// has been idle longer than [`idle_compact_after`], down to the messages
/// [`retained_indices`] keeps. Returns how many messages it dropped.
///
/// The one rule both the periodic sweep and a `--cores` merge apply, which
/// replays the sweeps of `--cores 1` between a dialog's messages
/// ([`DialogStore::merge_replaying`]).
fn compact_dialog(dialog: &mut SipDialog, now: chrono::DateTime<chrono::Utc>) -> usize {
    let budget = keep_messages_per_idle_dialog();
    // Length first: a dialog within the budget has nothing to remove
    // (`retained_indices` answers `None` for it), and nearly every dialog is
    // one, so the sweep skips the date arithmetic of the idle test for it.
    if dialog.messages.len() <= budget || !quiet_past_idle_window(dialog, now) {
        return 0;
    }
    let Some(keep) = retained_indices(&dialog.messages, &dialog.method, budget) else {
        return 0;
    };
    let before = dialog.messages.len();
    // Ascending indices, consumed in order: retain_mut walks the Vec once and
    // moves survivors down in place, so a long dialog costs one pass rather
    // than a removal per evicted message.
    let mut next = keep.iter().copied().peekable();
    let mut idx = 0usize;
    dialog.messages.retain_mut(|_| {
        let keep_this = next.peek() == Some(&idx);
        if keep_this {
            next.next();
        }
        idx += 1;
        keep_this
    });
    dialog.messages.shrink_to_fit();
    let dropped = before - dialog.messages.len();
    dialog.messages_compacted += dropped;
    dropped
}

/// Open a dialog from the first message seen for its key: the rule both
/// [`DialogStore::process_message`] and [`DialogStore::merge`] apply, so a
/// merged dialog is opened exactly as the single-threaded path opens it.
///
/// `None` when the message cannot open one (no Call-ID, or a response with no
/// CSeq to take the method from); see [`SipDialog::new`].
fn open_dialog(msg: &SipMessage) -> Option<SipDialog> {
    open_dialog_read(msg, &SdpRead::Unread)
}

/// [`open_dialog`] with the message's SDP as the caller already parsed it.
fn open_dialog_read(msg: &SipMessage, sdp: &SdpRead) -> Option<SipDialog> {
    let mut dialog = SipDialog::new(msg)?;
    // Apply the creating message's own state transition. Dropping it is
    // invisible in timestamp order -- the first message is the INVITE, whose
    // effect is the `Trying` that `SipDialog::new` already set -- but a
    // capture that begins mid-dialog leads with whatever came next, and its
    // outcome was being thrown away: a call whose first seen message is a 486
    // or a CANCEL stayed `Trying`, reported as still in progress, forever.
    update_state(&mut dialog, msg);

    // Update timing for the initial message
    update_timing(&mut dialog.timing, msg, &dialog.method);

    // The creating message's own derived state. A SIPREC INVITE carries its
    // metadata here and nowhere else, so an arm that only tracked SDP dropped
    // it for the whole dialog.
    apply_message_derived(&mut dialog, msg, sdp);
    Some(dialog)
}

/// How far apart in time two sources' copies of one message may be. A HEP
/// sender stamps a message with its own clock and the capture with another;
/// two seconds covers clocks that NTP keeps in step and a HEP batch delay,
/// and stays under the 4 s a UDP request takes to be retransmitted for the
/// third time (RFC 3261 timer A: T1, 2·T1, 4·T1).
pub(crate) const COPY_WINDOW: chrono::TimeDelta = chrono::TimeDelta::seconds(2);

/// How many of a dialog's newest stored messages are searched for the one a
/// copy copies. Two sources deliver a message close together, so the
/// original is among the last few; the bound keeps a long dialog's search
/// from growing with it.
pub(crate) const COPY_LOOKBACK: usize = 64;

/// The index of the stored message `msg` is a copy of, if it is one.
///
/// A copy is the same message delivered by another source: its bytes are
/// identical (so it is also the same message of the same transaction: the
/// status, method, CSeq and top-Via branch are read from those bytes), it
/// came within
/// [`COPY_WINDOW`] of the original, and no source that delivered `msg`
/// already delivered the original. The last rule is what keeps a
/// retransmission one: the wire's second INVITE finds only messages the wire
/// already gave. Of several candidates, the nearest in time is the original.
/// A message that names no source is never a copy, and never copied.
///
/// # Arguments
///
/// * `stored` — the dialog's stored messages, oldest first.
/// * `msg` — the message arriving.
///
/// # Returns
///
/// The index in `stored` of the message `msg` copies, or `None`.
pub(crate) fn copy_of(stored: &[SipMessage], msg: &SipMessage) -> Option<usize> {
    let sources = msg.sources();
    if sources == 0 {
        return None;
    }
    let start = stored.len().saturating_sub(COPY_LOOKBACK);
    stored
        .iter()
        .enumerate()
        .skip(start)
        .filter(|(_, m)| {
            let theirs = m.sources();
            theirs != 0
                && theirs & sources == 0
                && m.raw == msg.raw
                && (m.timestamp - msg.timestamp).abs() <= COPY_WINDOW
        })
        .min_by_key(|(_, m)| (m.timestamp - msg.timestamp).abs())
        .map(|(i, _)| i)
}

/// [`copy_of`] among the messages of `dialog`, which looks at none of them
/// when every one came from a source that delivered `msg` too.
fn copy_in(dialog: &SipDialog, msg: &SipMessage) -> Option<usize> {
    let another_source = dialog.message_sources & !msg.sources() != 0;
    // A debug build searches anyway, so that every test finds a message that
    // was stored without its source.
    if !another_source && !cfg!(debug_assertions) {
        return None;
    }
    let copied = copy_of(&dialog.messages, msg);
    debug_assert!(
        another_source || copied.is_none(),
        "a stored message's source is missing from message_sources"
    );
    copied
}

/// Fold one more message into a dialog the store already holds: the rule both
/// [`DialogStore::process_message`] and [`DialogStore::merge`] apply.
///
/// A message whose CSeq identity (`seen_cseq_key`) the dialog has already seen
/// is a retransmission: it is counted, marked, stored for the ladder while
/// there is room, and changes nothing else but the two times. Any other
/// message advances the state machine, the timing milestones and the SDP,
/// REFER and SIPREC state, and is stored while there is room. Either way
/// `updated_at` becomes the message's timestamp, and `latest_message_at` the
/// later of itself and that timestamp. Everything here depends on the ORDER the
/// messages arrive in, which is why a merge replays them through this function
/// in read order rather than combining the fragments' results.
///
/// `cap` is the most messages the dialog stores, `MAX_MESSAGES_PER_DIALOG`
/// for every caller but a test.
fn advance_dialog(dialog: &mut SipDialog, msg: SipMessage, cap: usize) {
    // A message the dialog did not keep is dropped: a merge replays messages
    // it owns and reads none of them after.
    drop(advance_dialog_read(dialog, msg, cap, &SdpRead::Unread));
}

/// What [`advance_dialog_read`] did with a message.
enum Advanced {
    /// Stored it as the dialog's newest.
    Stored,
    /// Applied it, and hands it back unchanged: the dialog stores no more.
    PastCap(SipMessage),
    /// Took it for a copy of a stored message from another source, which
    /// counts as no message, and hands it back unchanged.
    Copy(SipMessage),
}

/// [`advance_dialog`] with the message's SDP as the caller already parsed it.
fn advance_dialog_read(
    dialog: &mut SipDialog,
    mut msg: SipMessage,
    cap: usize,
    sdp: &SdpRead,
) -> Advanced {
    // A copy of a stored message from another source (DEDUP-1): the wire and
    // a HEP feed of one proxy deliver every message twice. It changes nothing
    // but the sources of the message it copies and the two times; above all
    // it is not a retransmission, which is what the CSeq probe below would
    // call it.
    let copied = copy_in(dialog, &msg);
    dialog.message_sources |= msg.sources();
    if let Some(i) = copied {
        let ts = msg.timestamp;
        if let Some(original) = dialog.messages.get_mut(i) {
            original.also_seen_by |= msg.sources();
        }
        dialog.updated_at = ts;
        dialog.latest_message_at = dialog.latest_message_at.max(ts);
        dialog.earliest_message_at = dialog.earliest_message_at.min(ts);
        return Advanced::Copy(msg);
    }

    // Retransmission detection: same CSeq identity already seen. O(1) set
    // probe that survives message capping and compaction (the old
    // stored-message scan went amnesiac past the cap). First sighting is
    // remembered, capped against CSeq cycling.
    let seen_key = crate::sip::dialog::seen_cseq_key(&msg);
    let retransmission = seen_key.is_some_and(|k| dialog.seen_cseq.contains(&k));
    if !retransmission
        && dialog.seen_cseq.len() < crate::sip::dialog::MAX_SEEN_CSEQ_PER_DIALOG
        && let Some(key) = seen_key
    {
        dialog.seen_cseq.insert(key);
    }
    if retransmission {
        let cseq_key = cseq_key(&msg);
        if let Some(key) = cseq_key {
            *dialog.timing.retransmit_counts.entry(key).or_insert(0) += 1;
        }
        // Store it for ladder display (capped), marked as a retransmission.
        // Only a stored copy is marked: one past the cap goes back to the
        // caller as it came.
        let ts = msg.timestamp;
        let unkept = if dialog.messages.len() < cap {
            msg.is_retransmission = true;
            keep_under_cap(&mut dialog.messages, msg, cap)
        } else {
            Advanced::PastCap(msg)
        };
        // Even a dropped (at-cap) retransmission is activity: use the arriving
        // message's timestamp, not the stored tail's, so a retransmission flood
        // keeps the dialog out of compact_idle.
        dialog.updated_at = ts;
        dialog.latest_message_at = dialog.latest_message_at.max(ts);
        dialog.earliest_message_at = dialog.earliest_message_at.min(ts);
        return unkept;
    }

    // Update state machine
    update_state(dialog, &msg);
    dialog.opening_invite_seen |= super::call_reuse::is_opening_invite(&msg);

    // Update timing
    update_timing(&mut dialog.timing, &msg, &dialog.method);

    // SDP, REFER and SIPREC, in the one place all three arms use.
    apply_message_derived(dialog, &msg, sdp);

    // Record the message (move instead of clone, capped per D17)
    let ts = msg.timestamp;
    let unkept = keep_under_cap(&mut dialog.messages, msg, cap);
    dialog.updated_at = ts;
    dialog.latest_message_at = dialog.latest_message_at.max(ts);
    dialog.earliest_message_at = dialog.earliest_message_at.min(ts);
    unkept
}

/// Store `msg` at the end of `messages` while they number fewer than `cap`;
/// otherwise hand it back.
fn keep_under_cap(messages: &mut Vec<SipMessage>, msg: SipMessage, cap: usize) -> Advanced {
    if messages.len() < cap {
        messages.push(msg);
        Advanced::Stored
    } else {
        Advanced::PastCap(msg)
    }
}

/// The derived state one message contributes to the dialog it belongs to.
///
/// Called from both places a message reaches a dialog: [`open_dialog`] and
/// [`advance_dialog`], which a merge replays through as well. One rule in one place, because this is what happens otherwise --
/// the update arm parsed SIPREC metadata and the creation arm did not, and an
/// SRC puts that metadata on the INVITE that creates the dialog. The parser
/// worked, its unit tests passed, and on a live capture the field was never
/// filled.
///
/// `update_state` and `update_timing` are deliberately NOT here: the creating
/// arm runs them against a dialog `SipDialog::new` has already partly
/// initialized, and folding them in would change that order.
fn apply_message_derived(dialog: &mut SipDialog, msg: &SipMessage, sdp: &SdpRead) {
    let (timeline, senders) = (&mut dialog.sdp_timeline, &mut dialog.sdp_senders);
    track_sdp_read(timeline, senders, msg, sdp);

    if msg.is_request && msg.method.as_ref() == Some(&SipMethod::Refer) {
        if let Some(refer_to) = msg.header("Refer-To") {
            dialog.refer_to = Some(refer_to.to_string());
        }
        track_transfer_indexed(&mut dialog.sdp_timeline, &mut dialog.sdp_senders, msg);
    }

    if let Some(metadata) = crate::sip::siprec::metadata_of(msg) {
        dialog.siprec_metadata = Some(metadata);
    }
}

/// Rebuild one key's dialog from its fragments, as the single-threaded path
/// builds it: every fragment's messages in read order, the first through
/// [`open_dialog`] and the rest through [`advance_dialog`].
///
/// # Why replay, and why read order
///
/// A fragment's state is the result of ITS messages in ITS order, and most of
/// that state cannot be combined after the fact. Which message is a
/// retransmission depends on what was seen before it; the timing milestones
/// keep the first sighting in processing order; `updated_at` is the last
/// message processed (`latest_message_at`, the newest, is a maximum that a
/// merge could combine, but it is replayed with the rest); the SDP timeline
/// lists offers and answers in processing order; the dialog's identity (From,
/// To, method, first frame) comes from the first message. `--cores 1`
/// processes a set file by file, in the order of each file's first packet, so
/// when the files overlap in time that order is not timestamp order. The merge
/// this replaced concatenated fragments in timestamp order and combined their
/// state by rules (earliest milestone, latest `updated_at`, summed
/// retransmits, SDP from every message, the earliest fragment as base): each
/// was right for one shape of input, and the sum depended on which worker
/// owned which host pair.
///
/// Replaying through the same two functions [`DialogStore::process_message`]
/// uses makes the rebuilt dialog the single-threaded one by construction, for
/// every rule those functions hold now or later.
///
/// # Ordering
///
/// `read_position` must place messages in the order the run read them. Each
/// fragment's own list is already in that order: one worker processed it, and
/// a worker receives its packets in read order. The fragments are merged
/// rather than sorted, so a list whose positions are not monotonic (a TCP
/// message released after a later frame) keeps its own order. Ties, which
/// only messages without a frame can produce, go to the fragment whose first
/// message comes first.
///
/// # What a full fragment could not keep
///
/// A fragment that reached `cap` (`MAX_MESSAGES_PER_DIALOG` outside tests)
/// stopped storing messages
/// but kept counting them, and the single-threaded path would have kept
/// counting them too. Those messages cannot be replayed. Their effect is
/// folded in afterwards by rules that do not depend on the order of the
/// fragments ([`UnkeptTail`]), so the result is still independent of how the
/// run was sharded; it is the single-threaded answer for every message the
/// workers kept.
fn rebuild_in_read_order<K: Ord>(
    mut fragments: Vec<SipDialog>,
    read_position: &impl Fn(&SipMessage) -> K,
    cap: usize,
    sweeps: &[(K, chrono::DateTime<chrono::Utc>)],
    by_calls: bool,
) -> (Vec<SipDialog>, usize) {
    let tails: Vec<UnkeptTail> = fragments
        .iter()
        .filter(|f| f.messages.len() >= cap)
        .map(UnkeptTail::of)
        .collect();
    // A message its worker marked a retransmission is one here too: the
    // worker saw the earlier copy, which comes earlier in read order. So the
    // marks stand, and the replay adds the ones only the whole sequence shows.
    let lanes: Vec<Vec<SipMessage>> = fragments
        .iter_mut()
        .map(|f| std::mem::take(&mut f.messages))
        .collect();
    let mut messages = in_read_order(lanes, read_position).into_iter();
    let Some((first_at, first)) = messages.next() else {
        fragments.truncate(1);
        return (fragments, 0);
    };
    let Some(dialog) = open_dialog(&first) else {
        // No fragment kept a message that opens a dialog. Nothing can be
        // replayed, so the first fragment stands for the key.
        fragments.truncate(1);
        return (fragments, 0);
    };
    // By when each began, as `ReusedCallId::keys` holds them.
    let mut calls = vec![dialog];
    let mut next_sweep = sweeps.partition_point(|(at, _)| *at < first_at);
    let mut evicted = 0usize;
    for (position, msg) in messages {
        let mut due = None;
        while let Some((at, now)) = sweeps.get(next_sweep)
            && *at < position
        {
            due = Some(*now);
            next_sweep += 1;
        }
        if let Some(now) = due {
            for dialog in &mut calls {
                evicted += compact_dialog(dialog, now);
            }
        }
        match call_of(&calls, &msg, by_calls) {
            Some(index) => advance_dialog(&mut calls[index], msg, cap),
            None => {
                if let Some(mut dialog) = open_dialog(&msg) {
                    let place = u32::try_from(calls.len()).unwrap_or(u32::MAX - 1) + 1;
                    dialog.call_id = identity(&dialog.call_id, place);
                    dialog.occurrence = place;
                    let began = dialog.earliest_message_at;
                    let at = calls.partition_point(|d| d.earliest_message_at <= began);
                    calls.insert(at, dialog);
                }
            }
        }
    }
    if let Some((_, now)) = sweeps.get(next_sweep..).and_then(<[_]>::last) {
        for dialog in &mut calls {
            evicted += compact_dialog(dialog, *now);
        }
    }
    if calls.len() == 1 {
        UnkeptTail::fold_all(&tails, &mut calls[0]);
    } else {
        for tail in &tails {
            if let Some(index) = tail.call_among(calls.iter()) {
                UnkeptTail::fold_all(std::slice::from_ref(tail), &mut calls[index]);
            }
        }
    }
    (calls, evicted)
}

/// The index of the call `msg` belongs to among `calls`, the ones rebuilt so
/// far for one key; `None` when it opens another. With `by_calls` false (under
/// `Branch` tracking) a key is one unit whatever is sent in it.
fn call_of(calls: &[SipDialog], msg: &SipMessage, by_calls: bool) -> Option<usize> {
    if !by_calls {
        return Some(0);
    }
    if let [only] = calls {
        return (!starts_new_call(only, msg)).then_some(0);
    }
    let older = calls.len().saturating_sub(NEWEST_CALLS);
    let dialogs: Vec<&SipDialog> = calls[older..].iter().collect();
    let index = owner(&dialogs, msg)?.index;
    (!starts_new_call(dialogs[index], msg)).then_some(older + index)
}

/// The key `dialog`, stored under `key`, shares with the other calls of its
/// Call-ID.
///
/// A worker that read one side of two calls with one Call-ID may have seen
/// another number of them than a worker that read the other side, so a merge
/// tells the calls of one Call-ID apart again, from all of its fragments
/// together.
fn unnumbered_key<'a>(key: &'a str, dialog: &'a SipDialog) -> &'a str {
    match dialog.occurrence {
        0 | 1 => key,
        _ => dialog.sip_call_id(),
    }
}

/// Where a dialog stands in a merged store: by the read position of its first
/// message, one with no message last, and by the place of its key on a tie.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct MergePlace<K> {
    /// Whether the dialog holds no message.
    empty: bool,
    /// The read position of its first message.
    first: Option<K>,
    /// The place of its key among the keys of all stores.
    key: usize,
}

impl<K> MergePlace<K> {
    /// The place of `dialog`, whose key is number `key`.
    fn of(dialog: &SipDialog, key: usize, read_position: &impl Fn(&SipMessage) -> K) -> Self {
        let first = dialog.messages.first().map(read_position);
        Self {
            empty: first.is_none(),
            first,
            key,
        }
    }
}

/// Dialogs in the order a merged store takes them in, each with its place.
///
/// The places are apart from the dialogs, so that looking for the next dialog
/// moves none.
struct MergeLane<K> {
    /// The places still to come.
    places: std::iter::Peekable<std::vec::IntoIter<MergePlace<K>>>,
    /// The dialogs at these places, with their keys.
    dialogs: Box<dyn Iterator<Item = (String, SipDialog)>>,
}

impl<K: Ord> MergeLane<K> {
    /// `dialogs`, which stand at `places`, in order.
    fn new(
        places: Vec<MergePlace<K>>,
        dialogs: impl Iterator<Item = (String, SipDialog)> + 'static,
    ) -> Self {
        Self {
            places: places.into_iter().peekable(),
            dialogs: Box::new(dialogs),
        }
    }

    /// `dialogs` in any order.
    fn sorting(mut dialogs: Vec<(MergePlace<K>, (String, SipDialog))>) -> Self {
        // Stable: the calls of one Call-ID keep the order they were told
        // apart in.
        dialogs.sort_by(|(a, _), (b, _)| a.cmp(b));
        let (places, dialogs): (Vec<_>, Vec<_>) = dialogs.into_iter().unzip();
        Self::new(places, dialogs.into_iter())
    }

    /// How many dialogs are still to come.
    fn len(&self) -> usize {
        self.places.len()
    }

    /// Take the dialog that stands first in any of `lanes`.
    fn take_first(lanes: &mut [Self]) -> Option<(String, SipDialog)> {
        let (_, first) = lanes
            .iter_mut()
            .enumerate()
            .filter_map(|(at, lane)| lane.places.peek().map(|place| (place, at)))
            .min()?;
        lanes[first].places.next();
        lanes[first].dialogs.next()
    }
}

/// Whether replaying `sweeps` between the messages of `dialog`, a single
/// fragment, compacts it: some sweep falls after a message when the dialog has
/// more than `keep` messages and has been idle past [`idle_compact_after`].
/// When none does, the fragment already is the dialog one store builds, and
/// the merge keeps it as it is rather than replaying it.
///
/// Answered first from the timestamps alone, which settles every dialog of a
/// capture shorter than the idle limit: a sweep can only find the dialog idle
/// when its "now" is past the earliest message by the limit.
fn compaction_due<K: Ord>(
    dialog: &SipDialog,
    read_position: &impl Fn(&SipMessage) -> K,
    sweeps: &[(K, chrono::DateTime<chrono::Utc>)],
    keep: usize,
) -> bool {
    let Some((_, last_now)) = sweeps.last() else {
        return false;
    };
    if dialog.messages.len() <= keep {
        return false;
    }
    let idle = idle_compact_after();
    let Some(earliest) = dialog.messages.iter().map(|m| m.timestamp).min() else {
        return false;
    };
    if *last_now - earliest <= idle {
        return false;
    }
    // Walk the messages as the replay would, without replaying them.
    let mut next_sweep = 0usize;
    let mut quiet_since: Option<chrono::DateTime<chrono::Utc>> = None;
    for (held, msg) in dialog.messages.iter().enumerate() {
        let position = read_position(msg);
        let mut due = None;
        while let Some((at, now)) = sweeps.get(next_sweep)
            && *at < position
        {
            due = Some(*now);
            next_sweep += 1;
        }
        if let (Some(now), Some(since)) = (due, quiet_since)
            && held > keep
            && now - since > idle
        {
            return true;
        }
        // Quiet since the newest message so far, as compact_dialog measures.
        quiet_since = Some(quiet_since.map_or(msg.timestamp, |q| q.max(msg.timestamp)));
    }
    match (sweeps.get(next_sweep..).and_then(<[_]>::last), quiet_since) {
        (Some((_, now)), Some(since)) => *now - since > idle,
        _ => false,
    }
}

/// Every message of `lanes`, each with its read position, in read order: a
/// k-way merge that keeps each lane's own order, so a lane whose positions
/// are not monotonic (a TCP message released after a later frame) is not
/// reordered, and that breaks ties toward the earlier lane.
fn in_read_order<K: Ord>(
    lanes: Vec<Vec<SipMessage>>,
    read_position: &impl Fn(&SipMessage) -> K,
) -> Vec<(K, SipMessage)> {
    let mut lanes: Vec<std::collections::VecDeque<(K, SipMessage)>> = lanes
        .into_iter()
        .map(|lane| lane.into_iter().map(|m| (read_position(&m), m)).collect())
        .filter(|lane: &std::collections::VecDeque<_>| !lane.is_empty())
        .collect();
    // Stable, so lanes whose first messages tie keep their order.
    lanes.sort_by(|a, b| a.front().map(|(k, _)| k).cmp(&b.front().map(|(k, _)| k)));
    let mut ordered = Vec::with_capacity(lanes.iter().map(std::collections::VecDeque::len).sum());
    loop {
        let mut next: Option<usize> = None;
        for (i, lane) in lanes.iter().enumerate() {
            let Some((key, _)) = lane.front() else {
                continue;
            };
            let earlier = match next.and_then(|n| lanes[n].front()) {
                Some((best, _)) => key < best,
                None => true,
            };
            if earlier {
                next = Some(i);
            }
        }
        let Some(item) = next.and_then(|n| lanes[n].pop_front()) else {
            break;
        };
        ordered.push(item);
    }
    ordered
}

/// What a fragment that filled its message list counted about the messages it
/// no longer stored, for [`rebuild_in_read_order`].
///
/// Every fold is a union, a sum, a minimum or a maximum, so two full fragments
/// fold to the same dialog in either order.
struct UnkeptTail {
    /// Retransmissions the fragment counted but did not store, per
    /// `"CSeq METHOD"`: its counts less the retransmissions among the
    /// messages it kept.
    retransmits: std::collections::HashMap<String, u32>,
    /// The fragment's milestones; a tail message can be the first sighting of
    /// one the kept messages never reached.
    timing: crate::sip::timing::DialogTiming,
    /// The fragment's last activity, which a tail message set.
    updated_at: chrono::DateTime<chrono::Utc>,
    /// The fragment's newest message, which can be a tail message.
    latest_message_at: chrono::DateTime<chrono::Utc>,
    /// The fragment's oldest message, which can be a tail message.
    earliest_message_at: chrono::DateTime<chrono::Utc>,
    /// The CSeq identities the fragment saw, kept or not.
    seen_cseq: std::collections::HashSet<u64>,
}

impl UnkeptTail {
    /// The tail of `fragment`, read before its messages are replayed.
    fn of(fragment: &SipDialog) -> Self {
        let mut retransmits = fragment.timing.retransmit_counts.clone();
        for msg in fragment.messages.iter().filter(|m| m.is_retransmission) {
            if let Some(count) = cseq_key(msg).and_then(|k| retransmits.get_mut(&k)) {
                *count = count.saturating_sub(1);
            }
        }
        retransmits.retain(|_, count| *count > 0);
        Self {
            retransmits,
            timing: fragment.timing.clone(),
            updated_at: fragment.updated_at,
            latest_message_at: fragment.latest_message_at,
            earliest_message_at: fragment.earliest_message_at,
            seen_cseq: fragment.seen_cseq.clone(),
        }
    }

    /// The index of the call this tail belongs to among `calls`, in the order
    /// they began: the newest that had begun by the tail's last message.
    fn call_among<'a>(&self, calls: impl Iterator<Item = &'a SipDialog>) -> Option<usize> {
        calls
            .enumerate()
            .filter(|(i, d)| *i == 0 || d.earliest_message_at <= self.updated_at)
            .last()
            .map(|(i, _)| i)
    }

    /// Fold every full fragment's tail into the rebuilt `dialog`.
    fn fold_all(tails: &[Self], dialog: &mut SipDialog) {
        if tails.is_empty() {
            return;
        }
        for tail in tails {
            for (key, count) in &tail.retransmits {
                *dialog
                    .timing
                    .retransmit_counts
                    .entry(key.clone())
                    .or_insert(0) += count;
            }
            dialog.updated_at = dialog.updated_at.max(tail.updated_at);
            dialog.latest_message_at = dialog.latest_message_at.max(tail.latest_message_at);
            dialog.earliest_message_at = dialog.earliest_message_at.min(tail.earliest_message_at);
            for key in &tail.seen_cseq {
                if dialog.seen_cseq.len() >= crate::sip::dialog::MAX_SEEN_CSEQ_PER_DIALOG {
                    break;
                }
                dialog.seen_cseq.insert(*key);
            }
        }
        // Only a milestone the replay never reached, and then the earliest
        // any tail saw: a milestone the replay reached was reached by a kept
        // message, which comes before every unkept one of its own fragment.
        let earliest = |pick: fn(
            &crate::sip::timing::DialogTiming,
        ) -> Option<chrono::DateTime<chrono::Utc>>| {
            tails.iter().filter_map(|t| pick(&t.timing)).min()
        };
        let t = &mut dialog.timing;
        t.invite_sent = t.invite_sent.or_else(|| earliest(|x| x.invite_sent));
        t.trying_at = t.trying_at.or_else(|| earliest(|x| x.trying_at));
        t.ringing_at = t.ringing_at.or_else(|| earliest(|x| x.ringing_at));
        t.answered_at = t.answered_at.or_else(|| earliest(|x| x.answered_at));
        t.bye_sent = t.bye_sent.or_else(|| earliest(|x| x.bye_sent));
        t.bye_answered = t.bye_answered.or_else(|| earliest(|x| x.bye_answered));
        t.refer_sent_at = t.refer_sent_at.or_else(|| earliest(|x| x.refer_sent_at));
        t.transfer_completed_at = t
            .transfer_completed_at
            .or_else(|| earliest(|x| x.transfer_completed_at));
        t.invite_cseq = t
            .invite_cseq
            .or_else(|| tails.iter().filter_map(|x| x.timing.invite_cseq).min());
    }
}

// Per-thread count of `dialog_origin_keys` calls, test-only: pins that a
// correlation over many sources reads each dialog's SDP origins once rather
// than once per source (thread-local so parallel tests cannot cross-talk).
#[cfg(test)]
thread_local! {
    /// Test-only per-thread count of `dialog_origin_keys` calls.
    pub(crate) static ORIGIN_KEY_READS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Every RFC 8866 origin tuple `dialog` carried, read from each message's SDP
/// by `SipMessage::sdp`, so a multipart body's SDP part counts and a body of
/// another type does not. A malformed origin line contributes nothing.
pub(crate) fn dialog_origin_keys(
    dialog: &SipDialog,
) -> std::collections::HashSet<crate::sip::sdp::SdpOriginKey> {
    #[cfg(test)]
    ORIGIN_KEY_READS.with(|c| c.set(c.get() + 1));
    dialog
        .messages
        .iter()
        .filter_map(SipMessage::sdp)
        .filter_map(|s| s.origin)
        .filter_map(|o| crate::sip::sdp::SdpOriginKey::parse(&o))
        .collect()
}

/// Extract the `branch=` parameter value from a Via header value
/// `via_header`; returns `None` when no `branch=` parameter is present.
pub(crate) fn extract_via_branch(via_header: &str) -> Option<&str> {
    via_header
        .split(';')
        .find_map(|param| param.trim().strip_prefix("branch="))
}

/// The RFC 3261 magic cookie that starts every branch an RFC 3261 element
/// writes ([section 8.1.1.7](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.7)).
pub const BRANCH_COOKIE: &str = "z9hG4bK";

/// The fewest characters after [`BRANCH_COOKIE`] that a branch needs to
/// tie two dialogs together.
pub const MIN_BRANCH_TAIL: usize = 8;

/// Whether `branch` can identify one transaction: it starts with
/// [`BRANCH_COOKIE`], which RFC 3261 requires of a branch that is unique
/// across space and time, and has at least [`MIN_BRANCH_TAIL`] characters
/// after it. A branch of an RFC 2543 element, or a short constant one
/// that a broken user agent repeats, ties nothing.
#[must_use]
pub fn is_unique_branch(branch: &str) -> bool {
    branch
        .strip_prefix(BRANCH_COOKIE)
        .is_some_and(|tail| tail.chars().count() >= MIN_BRANCH_TAIL)
}

/// The most intervals one call-volume histogram holds: 100,000, which is
/// 69 days of one-minute intervals or a day of one-second ones, and about
/// 7 MB of JSON. [`DialogStore::timeline_buckets`] refuses a span that
/// needs more, for every surface that draws one.
pub const MAX_TIMELINE_BUCKETS: u64 = 100_000;

/// A call-volume histogram refused because its dialogs span more intervals
/// of the asked width than [`MAX_TIMELINE_BUCKETS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineTooWide {
    /// The width asked for, in seconds.
    pub bucket_seconds: u64,
    /// How many intervals of that width the dialogs span, first to last.
    pub intervals: u64,
    /// A width, in seconds, that this span always fits in: it and every wider
    /// width answer.
    pub fitting_seconds: u64,
}

impl std::fmt::Display for TimelineTooWide {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the dialogs span {} intervals of {} s, and one histogram holds at \
             most {MAX_TIMELINE_BUCKETS}; a width of {} s or more fits",
            self.intervals, self.bucket_seconds, self.fitting_seconds
        )
    }
}

impl std::error::Error for TimelineTooWide {}

/// Build a CSeq key string (`"<num> <method>"`) from a SIP message, used
/// as the map key for per-transaction retransmit counting in
/// `DialogTiming::retransmit_counts`.
///
/// Retransmission *detection* itself is keyed on `seen_cseq_key` in the
/// dialog module, which additionally includes the direction, status code,
/// top-Via branch and, for a response, the `To` tag.
///
/// # Returns
///
/// The key string, or `None` when the message has no parseable CSeq
/// header.
fn cseq_key(msg: &SipMessage) -> Option<String> {
    let (num, method) = msg.cseq()?;
    Some(format!("{num} {method}"))
}

/// The bucketing rule [`DialogStore::timeline_buckets`] applies, over any set
/// of dialog start instants: the whole store there, the dialogs a filter
/// admitted for `--timeline`.
///
/// Each instant falls in the `width_seconds`-wide interval that holds it,
/// aligned to the epoch rather than to the first instant, so two captures line
/// up. Every interval from the first occupied one to the last is returned,
/// oldest first, empty ones with a count of zero: an empty interval is what an
/// outage looks like. No instants is no intervals. `width_seconds` must be
/// non-zero -- callers reject a zero width, which would put every dialog in
/// every bucket.
///
/// # Errors
///
/// [`TimelineTooWide`] when the instants span more than
/// [`MAX_TIMELINE_BUCKETS`] intervals of this width. The instants come from
/// the capture (a pcap record's timestamp, a HEP sender's clock), so two
/// dialogs decades apart are one forged packet away, and every interval
/// between them would be built and serialized.
pub fn bucket_by_start(
    instants: impl IntoIterator<Item = chrono::DateTime<chrono::Utc>>,
    width_seconds: u64,
) -> Result<Vec<(chrono::DateTime<chrono::Utc>, u64)>, TimelineTooWide> {
    debug_assert!(width_seconds > 0, "callers reject zero before calling");
    let width = i64::try_from(width_seconds).unwrap_or(i64::MAX).max(1);

    let mut counts: std::collections::BTreeMap<i64, u64> = std::collections::BTreeMap::new();
    let (mut earliest, mut latest) = (i64::MAX, i64::MIN);
    for instant in instants {
        let at = instant.timestamp();
        (earliest, latest) = (earliest.min(at), latest.max(at));
        *counts.entry(at.div_euclid(width)).or_insert(0) += 1;
    }
    let (Some(&first), Some(&last)) = (counts.keys().next(), counts.keys().next_back()) else {
        return Ok(Vec::new());
    };
    // Counted in i128: two bucket indexes far apart do not fit an i64
    // difference.
    let intervals = u64::try_from(i128::from(last) - i128::from(first) + 1).unwrap_or(u64::MAX);
    if intervals > MAX_TIMELINE_BUCKETS {
        // A width w with w * (MAX - 1) >= span splits the span into at most
        // MAX - 1 steps, so at most MAX intervals wherever the epoch
        // alignment falls; every wider width fits too.
        let span = u64::try_from(i128::from(latest) - i128::from(earliest)).unwrap_or(u64::MAX);
        return Err(TimelineTooWide {
            bucket_seconds: width_seconds,
            intervals,
            fitting_seconds: span.div_ceil(MAX_TIMELINE_BUCKETS - 1).max(1),
        });
    }

    Ok((first..=last)
        .map(|b| {
            (
                chrono::DateTime::from_timestamp(b.saturating_mul(width), 0).unwrap_or_default(),
                counts.get(&b).copied().unwrap_or(0),
            )
        })
        .collect())
}

/// Where [`DialogStore::process_message_read`] left the message it was given.
///
/// The batch runner still reads a message after the store took it (the DSL
/// filter, the detectors and the per-message output run after the dialog
/// update). It used to clone every message for the store; with this answer it
/// moves the message in and reads it back with [`DialogStore::placed`].
#[cfg(feature = "native")]
#[derive(Debug)]
pub(crate) enum Placed {
    /// The store holds the message as the newest stored message of the dialog
    /// at this index of its map. Valid until the store next changes.
    Stored(usize),
    /// The store did not keep the message: no Call-ID, refused by the method
    /// filter, the admission matcher or capacity, unable to open a dialog, a
    /// copy from another source, or past the dialog's message cap. Handed back
    /// unchanged, boxed so the answer stays small on the path that keeps it.
    Returned(Box<SipMessage>),
}

/// What [`DialogStore::place`] tells a caller about the dialog under the
/// message's key as it finds it, so that caller needs no lookup of its own.
/// Every method does nothing unless the watcher overrides it; `()` overrides
/// none, so a caller that does not ask pays nothing.
trait PlaceWatch {
    /// The message had a key, and the store looked it up.
    fn keyed(&mut self) {}
    /// The message goes to `dialog`, at `index`, which held it before; called
    /// before the message changes it.
    fn existing(&mut self, dialog: &SipDialog, index: usize) {
        let _ = (dialog, index);
    }
    /// The message opened a dialog, inserted at `index`.
    fn inserted(&mut self, index: usize) {
        let _ = index;
    }
}

impl PlaceWatch for () {}

/// The index of the dialog [`DialogStore::place`] put a message in.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
struct At(Option<usize>);

#[cfg(not(target_arch = "wasm32"))]
impl PlaceWatch for At {
    fn existing(&mut self, _: &SipDialog, index: usize) {
        self.0 = Some(index);
    }
    fn inserted(&mut self, index: usize) {
        self.0 = Some(index);
    }
}

/// What [`DialogStore::place`] saw of the dialog under the message's key.
#[cfg(feature = "native")]
#[derive(Debug, Default)]
struct Seen {
    /// The message had a key (under `CallId` tracking: a Call-ID), so the
    /// store looked it up.
    keyed: bool,
    /// The state of the dialog under the key before the message; `None` when
    /// there was none.
    before: Option<DialogState>,
    /// The index of the dialog under the key after the message; `None` when
    /// there is none.
    at: Option<usize>,
}

#[cfg(feature = "native")]
impl PlaceWatch for Seen {
    fn keyed(&mut self) {
        self.keyed = true;
    }
    fn existing(&mut self, dialog: &SipDialog, index: usize) {
        self.before = Some(dialog.state().clone());
        self.at = Some(index);
    }
    fn inserted(&mut self, index: usize) {
        self.at = Some(index);
    }
}

/// What [`DialogStore::process_message_tracked`] tells the batch runner about
/// one message.
#[cfg(feature = "native")]
#[derive(Debug)]
pub(crate) struct Tracked {
    /// Where the message went.
    pub(crate) placed: Placed,
    /// The state of the dialog [`DialogStore::get`] found for the message's
    /// Call-ID before the message; `None` when there was none.
    pub(crate) before: Option<DialogState>,
    /// What [`DialogStore::find_dialog`] finds for the message's Call-ID after
    /// it; `None` when the message has no Call-ID.
    pub(crate) found: Option<Option<DialogAt>>,
}

/// A dialog [`DialogStore::find_dialog`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DialogAt {
    /// Its index in the store's map.
    pub(crate) index: usize,
    /// Found by the exact key, as [`DialogStore::get_mut`] finds it; `false`
    /// for a `Branch` tracking unit found by its Call-ID prefix.
    pub(crate) exact: bool,
}

#[cfg(test)]
mod branch_index_tests;
#[cfg(test)]
mod compact_walk_tests;
// The forms that hand a message back exist for the batch runner, which is
// native-only.
#[cfg(all(test, feature = "native"))]
mod placed_tests;
#[cfg(test)]
mod reuse_tests;
#[cfg(test)]
mod sdp_origin_tests;

// ── Tests ────────────────────────────────────────────────────────────

/// Unit tests for `DialogStore`: dialog creation and lookup, branch-aware
/// retransmission detection, capacity eviction (single and batched), idle
/// compaction, multi-core merge, correlation scoring, REFER/SIPREC
/// tracking, and the generation counter.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::TransportProto;
    use crate::sip::parser::parse_sip;
    use chrono::{DateTime, TimeDelta, Utc};
    use std::net::{IpAddr, Ipv4Addr};
    type TestError = Box<dyn std::error::Error>;

    /// Fixed 127.0.0.1 address used as both source and destination of
    /// every test message.
    fn localhost() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// Fixed base timestamp (2024-06-15 12:00:00 UTC) so tests are
    /// deterministic.
    fn base_ts() -> Result<DateTime<Utc>, TestError> {
        Ok(
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("a valid UTC time")?,
        )
    }

    use crate::test_utils::build_sip_message as build_sip;

    /// An IPv4 `IpAddr` from four octets, for building proxy legs.
    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// Re-observe `msg` on a different host pair at `ts` — the second copy a
    /// capture takes of one message when it crosses a proxy.
    ///
    /// The bytes are reused verbatim. A real proxy also rewrites Via and
    /// Max-Forwards, so identical bytes is the *harder* case: only the
    /// capture 5-tuple distinguishes the two observations, which is exactly
    /// the distinction the merge de-duplication must respect.
    fn observed_on_leg(
        msg: &SipMessage,
        src: IpAddr,
        dst: IpAddr,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        Ok(
            parse_sip(&msg.raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("re-parse on another leg: {e:?}"))?,
        )
    }

    // Multi-core (--cores): each worker reconstructs the calls sharded to it; the
    // merge unions distinct Call-IDs and CONCATENATES the message lists of a
    // same-Call-ID collision, because a proxied call is sharded across workers.
    /// Merging two stores unions distinct Call-IDs; a same-Call-ID collision
    /// concatenates both fragments' messages in timestamp order.
    /// One `offer` sighting of `call_id` at homer-id `id`, `secs` in.
    fn engine_offer(id: u32, secs: i64) -> Result<crate::relay_vocab::EngineSighting, TestError> {
        Ok(crate::relay_vocab::EngineSighting {
            at: chrono::TimeZone::timestamp_opt(&Utc, 1_793_800_000 + secs, 0)
                .single()
                .ok_or("a fixed instant")?,
            engine: crate::relay_vocab::EngineIdentity::HomerId(id),
            verb: crate::relay_vocab::EngineVerb::Offer,
            reported_listen_ng: None,
            frame: None,
        })
    }

    /// `offer` sighting `ordinal` of a run's read order, at homer-id `id`,
    /// `secs` in.
    fn engine_offer_read(
        ordinal: u64,
        id: u32,
        secs: i64,
    ) -> Result<crate::relay_vocab::EngineSighting, TestError> {
        let mut offer = engine_offer(id, secs)?;
        offer.frame = Some(
            crate::capture::packet::FrameLocator {
                source: "engine-offers.pcap",
                origin: crate::capture::packet::FrameOrigin {
                    ordinal,
                    digest: None,
                    verifiable: true,
                },
            }
            .to_frame_ref(),
        );
        Ok(offer)
    }

    /// A `--cores` merge carries each worker's engine sightings, so a call
    /// whose offers two workers saw keeps both, in the order the run read
    /// them, which the merge reads from each sighting's frame; clearing the
    /// store forgets them with the dialogs.
    #[test]
    fn merge_carries_engine_sightings_and_clear_forgets_them() -> Result<(), TestError> {
        let mut a = DialogStore::new(16, false);
        a.record_engine_sighting("e1@example.invalid", engine_offer_read(2, 2001, 0)?);
        let mut b = DialogStore::new(16, false);
        b.record_engine_sighting("e1@example.invalid", engine_offer_read(1, 2002, 60)?);
        b.record_engine_sighting("e2@example.invalid", engine_offer_read(3, 2002, 61)?);
        a.merge([b], |frame, _| frame.map(|f| f.origin.ordinal));
        assert_eq!(
            a.engine_sightings("e1@example.invalid"),
            [
                engine_offer_read(1, 2002, 60)?,
                engine_offer_read(2, 2001, 0)?
            ],
            "both workers' offers of one call, in read order, not time order"
        );
        assert_eq!(
            a.engine_sightings("e2@example.invalid").len(),
            1,
            "a call only the other worker saw"
        );
        a.clear();
        assert!(
            a.engine_sightings("e1@example.invalid").is_empty()
                && a.engine_sightings("e2@example.invalid").is_empty(),
            "clear forgets the engine sightings"
        );
        Ok(())
    }

    #[test]
    fn merge_unions_dialogs_and_concatenates_colliding_message_lists() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let mut a = DialogStore::new(1000, true);
        a.process_message(make_invite_msg("call-a@h", t0)?);
        let mut b = DialogStore::new(1000, true);
        b.process_message(make_invite_msg("call-b@h", t0)?);
        a.merge([b], |_, at| at);
        assert_eq!(a.len(), 2, "distinct Call-IDs unioned");
        assert!(a.get("call-a@h").is_some() && a.get("call-b@h").is_some());

        // Collision: the other fragment's messages are ADDED, not weighed
        // against the base's and thrown away.
        let mut c = DialogStore::new(1000, true);
        c.process_message(make_200_ok("call-a@h", t0 + TimeDelta::seconds(1))?);
        c.process_message(make_bye_msg("call-a@h", t0 + TimeDelta::seconds(2))?);
        a.merge([c], |_, at| at);
        assert_eq!(a.len(), 2, "collision is not double-counted");
        let d = a.get("call-a@h").ok_or("collided dialog")?;
        assert_eq!(
            d.messages.len(),
            3,
            "both fragments' messages survive the merge (1 + 2), rather than \
             the shorter list being discarded"
        );
        let ts: Vec<_> = d.messages.iter().map(|m| m.timestamp).collect();
        assert!(
            ts.windows(2).all(|w| w[0] <= w[1]),
            "merged messages are ordered by capture timestamp: {ts:?}"
        );
        Ok(())
    }

    /// A proxied call is sharded across workers by host pair, and the merge
    /// must reconstruct it from EVERY leg.
    ///
    /// `src/parallel.rs` shards on the direction-independent host pair, which
    /// keeps an RTP stream whole but says nothing about SIP: a call through a
    /// proxy is captured on two host pairs and lands on two workers. The merge
    /// used to keep whichever fragment had more messages, so the other leg's
    /// signaling was discarded — on a 100 MB carrier capture that halved the
    /// message count of 1173 of 2311 dialogs, with the Call-ID set unchanged.
    #[test]
    fn merge_reconstructs_a_proxied_call_from_both_legs() -> Result<(), TestError> {
        let (t0, t1) = (base_ts()?, base_ts()? + TimeDelta::seconds(1));
        let (uac, proxy, uas) = (ip(10, 33, 6, 100), ip(10, 33, 6, 101), ip(10, 33, 6, 102));

        // Leg 1 (uac ↔ proxy): the INVITE and its 200 OK as the capture saw
        // them on the access side.
        let invite = make_invite_msg("proxied@h", t0)?;
        let ok = make_200_ok("proxied@h", t1)?;
        let mut near = DialogStore::new(1000, true);
        near.process_message(observed_on_leg(&invite, uac, proxy, t0)?);
        near.process_message(observed_on_leg(&ok, proxy, uac, t1)?);

        // Leg 2 (proxy ↔ uas): the same two messages forwarded — a different
        // host pair, so a different worker.
        let mut far = DialogStore::new(1000, true);
        far.process_message(observed_on_leg(&invite, proxy, uas, t0)?);
        far.process_message(observed_on_leg(&ok, uas, proxy, t1)?);

        near.merge([far], |_, at| at);
        assert_eq!(near.len(), 1, "one Call-ID, one dialog");
        assert_eq!(
            near.get("proxied@h").ok_or("dialog")?.messages.len(),
            4,
            "all four captured observations survive: a proxy leg's copy of a \
             message is a distinct observation, not a duplicate to discard"
        );
        Ok(())
    }

    /// A captured observation that two fragments both hold is kept twice, as
    /// one store fed it twice keeps it.
    ///
    /// Sharding sends each packet to exactly one worker, so this cannot happen
    /// on the `--cores` path. The merge used to fold such a pair to one, as a
    /// guard for callers merging overlapping inputs; no caller does, and a
    /// guard that made the merge disagree with `process_message` (which
    /// stores a SPAN port's mirrored duplicate twice) is a second rule for one
    /// question.
    #[test]
    fn merge_keeps_an_identical_observation_as_one_store_does() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let (uac, proxy) = (ip(10, 33, 6, 100), ip(10, 33, 6, 101));
        let invite = observed_on_leg(&make_invite_msg("dup@h", t0)?, uac, proxy, t0)?;

        let mut serial = DialogStore::new(1000, true);
        serial.process_message(invite.clone());
        serial.process_message(invite.clone());

        let mut a = DialogStore::new(1000, true);
        a.process_message(invite.clone());
        let mut same = DialogStore::new(1000, true);
        same.process_message(invite);
        a.merge([same], |_, at| at);
        let (merged, one) = (
            a.get("dup@h").ok_or("merged dialog")?,
            serial.get("dup@h").ok_or("serial dialog")?,
        );
        assert_eq!(merged.messages.len(), 2, "both observations are kept");
        assert_eq!(
            observable(merged),
            observable(one),
            "the merge differs from one store fed both"
        );
        Ok(())
    }

    /// The merged dialog's STATE is recomputed over the merged message list,
    /// not inherited from whichever fragment happened to be the base.
    ///
    /// The base here is the fragment that saw the call first AND holds more
    /// messages — the old merge kept it outright, reporting a call that was
    /// still ringing when the other worker had watched it answer and hang up.
    /// Measured on the carrier capture: 20 of 2311 dialogs reported the wrong
    /// state for exactly this reason.
    #[test]
    fn merge_recomputes_state_over_the_merged_messages() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let (uac, proxy, uas) = (ip(10, 33, 6, 100), ip(10, 33, 6, 101), ip(10, 33, 6, 102));

        // Base leg: INVITE + two retransmissions. Three messages, still Trying.
        let invite = make_invite_msg("state@h", t0)?;
        let mut near = DialogStore::new(1000, true);
        for i in 0..3 {
            let ts = t0 + TimeDelta::milliseconds(i * 10);
            near.process_message(observed_on_leg(&invite, uac, proxy, ts)?);
        }
        assert_eq!(
            near.get("state@h").ok_or("dialog")?.state(),
            &DialogState::Trying
        );
        assert_eq!(near.get("state@h").ok_or("dialog")?.messages.len(), 3);

        // Other leg: the answer and the hang-up. Fewer messages, later start.
        let mut far = DialogStore::new(1000, true);
        far.process_message(observed_on_leg(
            &make_200_ok("state@h", t0)?,
            uas,
            proxy,
            t0 + TimeDelta::seconds(1),
        )?);
        far.process_message(observed_on_leg(
            &make_bye_msg("state@h", t0)?,
            uac,
            proxy,
            t0 + TimeDelta::seconds(2),
        )?);

        near.merge([far], |_, at| at);
        let d = near.get("state@h").ok_or("dialog")?;
        assert_eq!(d.messages.len(), 5, "every leg's messages are kept");
        assert_eq!(
            d.state(),
            &DialogState::Completed,
            "the state machine is re-run over the merged messages, so the \
             answer and BYE the other worker saw take effect"
        );
        Ok(())
    }

    /// `merge` must respect the store's capacity, in both disposal modes.
    ///
    /// Each `--cores` worker enforces `--limit` on its own shard, and the merge
    /// target enforces it once more on what the shards hand over, so a run
    /// with `--cores N` keeps to the same cap. The limit an operator sets to
    /// bound memory must not be multiplied by the core count.
    #[test]
    fn merge_enforces_capacity_in_both_disposal_modes() -> Result<(), TestError> {
        let t0 = base_ts()?;
        // Drop-oldest (the default): the cap holds and the newest survive.
        let mut rotating = DialogStore::new(2, true);
        rotating.process_message(make_invite_msg("keep-1", t0)?);
        rotating.process_message(make_invite_msg("keep-2", t0)?);
        let mut incoming = DialogStore::new(2, true);
        incoming.process_message(make_invite_msg("new-1", t0)?);
        incoming.process_message(make_invite_msg("new-2", t0)?);
        rotating.merge([incoming], |_, at| at);
        assert!(
            rotating.len() <= 2,
            "merge must not exceed the store capacity: got {}",
            rotating.len()
        );
        assert!(
            rotating.total_capacity_dialogs_evicted() > 0,
            "the dialogs the merge displaced are counted as drop-oldest evictions"
        );

        // Reject-newest (--no-rotate): the merged-in Call-ID is refused.
        let mut fixed = DialogStore::new(2, false);
        fixed.process_message(make_invite_msg("first-1", t0)?);
        fixed.process_message(make_invite_msg("first-2", t0)?);
        let mut late = DialogStore::new(2, false);
        late.process_message(make_invite_msg("late-1", t0)?);
        fixed.merge([late], |_, at| at);
        assert_eq!(fixed.len(), 2, "a full no-rotate store stays at capacity");
        assert!(
            fixed.get("late-1").is_none(),
            "the newest Call-ID is the one rejected"
        );
        assert_eq!(
            fixed.total_capacity_dialogs_dropped(),
            1,
            "the rejected merge insert is counted"
        );
        Ok(())
    }

    /// The DEFAULT disposal path — drop-oldest rotation — counts what it
    /// discards.
    ///
    /// `capacity_dialogs_dropped` was incremented only in the `--no-rotate`
    /// branch, so the policy nobody uses had a counter and the policy everybody
    /// uses had none: the store discarded the earliest calls and reported
    /// nothing. `evict_oldest` drains a batch of `max_dialogs / 100` (at least
    /// one), so the count is of dialogs actually discarded, not of inserts.
    #[test]
    fn drop_oldest_evictions_are_counted_separately_from_rejections() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let mut store = DialogStore::new(3, true);
        for i in 0..3 {
            store.process_message(make_invite_msg(&format!("rot-{i}"), t0)?);
        }
        assert_eq!(
            store.total_capacity_dialogs_evicted(),
            0,
            "nothing evicted yet"
        );

        for i in 3..6 {
            store.process_message(make_invite_msg(&format!("rot-{i}"), t0)?);
        }
        assert!(store.len() <= 3, "the cap is a hard upper bound");
        assert_eq!(
            store.total_capacity_dialogs_evicted(),
            3,
            "each of the three oldest dialogs discarded to make room is counted"
        );
        assert_eq!(
            store.total_capacity_dialogs_dropped(),
            0,
            "drop-oldest is not a rejection; the two counters stay distinct"
        );

        // The counter accumulates across a merge, like its siblings.
        let mut other = DialogStore::new(1, true);
        other.process_message(make_invite_msg("o-1", t0)?);
        other.process_message(make_invite_msg("o-2", t0)?);
        assert_eq!(other.total_capacity_dialogs_evicted(), 1);
        let before = store.total_capacity_dialogs_evicted();
        store.merge([other], |_, at| at);
        assert!(
            store.total_capacity_dialogs_evicted() > before,
            "merge folds in the other store's eviction count"
        );
        Ok(())
    }

    /// `msg` as the `index`-th message the run read: a frame pointer whose
    /// ordinal is the read position [`read_index`] gives back.
    fn read_as(mut msg: SipMessage, index: u64) -> SipMessage {
        msg.frame = Some(crate::capture::packet::FrameRef {
            source: std::sync::Arc::from("set"),
            origin: crate::capture::packet::FrameOrigin {
                ordinal: index,
                digest: None,
                verifiable: true,
            },
            kind: crate::capture::packet::FrameSource::Wire,
            bytes: None,
        });
        msg
    }

    /// The read position [`read_as`] stamped on `msg`.
    fn read_index(msg: &SipMessage) -> Option<u64> {
        msg.frame.as_ref().map(|f| f.origin.ordinal)
    }

    /// Everything the reports read from one dialog, with its hashed sets in
    /// sorted order, so that two dialogs compare by value.
    fn observable(d: &SipDialog) -> String {
        let mut seen: Vec<&u64> = d.seen_cseq.iter().collect();
        seen.sort();
        let mut retransmits: Vec<(&String, &u32)> = d.timing.retransmit_counts.iter().collect();
        retransmits.sort();
        let messages: Vec<_> = d
            .messages
            .iter()
            .map(|m| (read_index(m), m.timestamp, m.src_addr, m.is_retransmission))
            .collect();
        let t = &d.timing;
        format!(
            "{:?}",
            (
                (d.state(), &d.method, &d.from_user, &d.to_user, &d.to_tag),
                (
                    d.created_at,
                    d.updated_at,
                    d.latest_message_at,
                    d.earliest_message_at,
                    d.first_frame.as_ref().map(|f| f.origin.ordinal)
                ),
                (d.src_addr, d.dst_addr, messages, seen, retransmits),
                (t.invite_sent, t.trying_at, t.ringing_at, t.answered_at),
                (t.bye_sent, t.bye_answered, t.invite_cseq),
                &d.sdp_timeline,
            )
        )
    }

    /// One SIP message of a test call, before it is put on a leg: its first
    /// line, Call-ID, top-Via branch, CSeq, whether the To carries the
    /// callee's tag, and the address an SDP body names (no body when `None`).
    struct Line<'a> {
        first: &'a str,
        call_id: &'a str,
        branch: &'a str,
        cseq: &'a str,
        to_tag: bool,
        sdp_addr: Option<&'a str>,
    }

    /// `line` as captured from `src` to `dst` at `ms` milliseconds.
    fn leg_message(
        line: Line<'_>,
        (src, dst): (IpAddr, IpAddr),
        ms: i64,
    ) -> Result<SipMessage, TestError> {
        let Line {
            first,
            call_id,
            branch,
            cseq,
            to_tag,
            sdp_addr,
        } = line;
        let body = sdp_addr.map_or_else(String::new, |a| {
            format!(
                "v=0\r\no=- 1 1 IN IP4 {a}\r\ns=-\r\nc=IN IP4 {a}\r\nt=0 0\r\n\
                 m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
            )
        });
        // Without the RFC 3261 cookie, so one branch from two clients is
        // the retransmission this fixture needs, not two transactions.
        let via = format!("Via: SIP/2.0/UDP {src}:5060;branch={branch}");
        let call = format!("Call-ID: {call_id}");
        let cseq = format!("CSeq: {cseq}");
        let to = if to_tag {
            "To: <sip:bob@example.com>;tag=callee"
        } else {
            "To: <sip:bob@example.com>"
        };
        let length = format!("Content-Length: {}", body.len());
        let mut headers = vec![
            via.as_str(),
            "From: <sip:alice@example.com>;tag=caller",
            to,
            call.as_str(),
            cseq.as_str(),
        ];
        if !body.is_empty() {
            headers.push("Content-Type: application/sdp");
        }
        headers.push(length.as_str());
        let raw = build_sip(first, &headers, body.as_bytes());
        let ts = base_ts()? + TimeDelta::milliseconds(ms);
        Ok(
            parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("should parse {first}: {e:?}"))?,
        )
    }

    /// Three legs and the messages a run read on them, in read order, with
    /// the leg each one was read on.
    ///
    /// Read order is not timestamp order: the run read one file, then a
    /// second whose packets are mostly OLDER than the first file's last ones,
    /// which is how `-I` reads a set of files that overlap in time. Call
    /// `two-use@h` is used twice in the first file (a 486, then an answered
    /// call on another leg) and appears again in the second, where its INVITE
    /// reuses the first use's branch, so `process_message` reads it as a
    /// retransmission. Call `ring@h` rings in the first file and again,
    /// earlier, in the second, so its ringing milestone depends on the order.
    /// Call `alone@h` is on one leg only.
    fn read_sequence() -> Result<Vec<(usize, SipMessage)>, TestError> {
        let legs = [
            (ip(192, 0, 2, 1), ip(198, 51, 100, 1)),
            (ip(192, 0, 2, 2), ip(198, 51, 100, 2)),
            (ip(203, 0, 113, 1), ip(198, 51, 100, 3)),
        ];
        let rev = |(a, b): (IpAddr, IpAddr)| (b, a);
        let inv = "INVITE sip:bob@example.com SIP/2.0";
        let ack = "ACK sip:bob@example.com SIP/2.0";
        let bye = "BYE sip:bob@example.com SIP/2.0";
        let two = "two-use@h";
        let mut seq = vec![
            // First file.
            (
                0,
                leg_message(
                    Line {
                        first: inv,
                        call_id: two,
                        branch: "a1",
                        cseq: "1 INVITE",
                        to_tag: false,
                        sdp_addr: Some("192.0.2.1"),
                    },
                    legs[0],
                    0,
                )?,
            ),
            (
                0,
                leg_message(
                    Line {
                        first: inv,
                        call_id: "ring@h",
                        branch: "r1",
                        cseq: "1 INVITE",
                        to_tag: false,
                        sdp_addr: None,
                    },
                    legs[0],
                    50,
                )?,
            ),
            (
                0,
                leg_message(
                    Line {
                        first: "SIP/2.0 180 Ringing",
                        call_id: two,
                        branch: "a1",
                        cseq: "1 INVITE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    rev(legs[0]),
                    100,
                )?,
            ),
            (
                0,
                leg_message(
                    Line {
                        first: "SIP/2.0 486 Busy Here",
                        call_id: two,
                        branch: "a1",
                        cseq: "1 INVITE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    rev(legs[0]),
                    300,
                )?,
            ),
            (
                0,
                leg_message(
                    Line {
                        first: ack,
                        call_id: two,
                        branch: "a1",
                        cseq: "1 ACK",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    legs[0],
                    310,
                )?,
            ),
            (
                1,
                leg_message(
                    Line {
                        first: inv,
                        call_id: "alone@h",
                        branch: "x1",
                        cseq: "1 INVITE",
                        to_tag: false,
                        sdp_addr: None,
                    },
                    legs[1],
                    900,
                )?,
            ),
            (
                0,
                leg_message(
                    Line {
                        first: "SIP/2.0 180 Ringing",
                        call_id: "ring@h",
                        branch: "r1",
                        cseq: "1 INVITE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    rev(legs[0]),
                    1600,
                )?,
            ),
            (
                1,
                leg_message(
                    Line {
                        first: inv,
                        call_id: two,
                        branch: "a2",
                        cseq: "1 INVITE",
                        to_tag: false,
                        sdp_addr: Some("192.0.2.2"),
                    },
                    legs[1],
                    2000,
                )?,
            ),
            (
                1,
                leg_message(
                    Line {
                        first: "SIP/2.0 200 OK",
                        call_id: two,
                        branch: "a2",
                        cseq: "1 INVITE",
                        to_tag: true,
                        sdp_addr: Some("198.51.100.2"),
                    },
                    rev(legs[1]),
                    2300,
                )?,
            ),
            (
                1,
                leg_message(
                    Line {
                        first: ack,
                        call_id: two,
                        branch: "a2-ack",
                        cseq: "1 ACK",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    legs[1],
                    2310,
                )?,
            ),
            (
                1,
                leg_message(
                    Line {
                        first: bye,
                        call_id: two,
                        branch: "a2-bye",
                        cseq: "2 BYE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    legs[1],
                    2500,
                )?,
            ),
            (
                1,
                leg_message(
                    Line {
                        first: "SIP/2.0 200 OK",
                        call_id: two,
                        branch: "a2-bye",
                        cseq: "2 BYE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    rev(legs[1]),
                    2505,
                )?,
            ),
            // Second file: older packets, read later.
            (
                2,
                leg_message(
                    Line {
                        first: inv,
                        call_id: two,
                        branch: "a1",
                        cseq: "1 INVITE",
                        to_tag: false,
                        sdp_addr: Some("203.0.113.1"),
                    },
                    legs[2],
                    400,
                )?,
            ),
            (
                2,
                leg_message(
                    Line {
                        first: inv,
                        call_id: "ring@h",
                        branch: "r1",
                        cseq: "1 INVITE",
                        to_tag: false,
                        sdp_addr: None,
                    },
                    legs[2],
                    450,
                )?,
            ),
            (
                2,
                leg_message(
                    Line {
                        first: "SIP/2.0 180 Ringing",
                        call_id: "ring@h",
                        branch: "r1",
                        cseq: "1 INVITE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    rev(legs[2]),
                    500,
                )?,
            ),
            (
                2,
                leg_message(
                    Line {
                        first: "SIP/2.0 200 OK",
                        call_id: two,
                        branch: "a1",
                        cseq: "1 INVITE",
                        to_tag: true,
                        sdp_addr: Some("198.51.100.3"),
                    },
                    rev(legs[2]),
                    700,
                )?,
            ),
            (
                2,
                leg_message(
                    Line {
                        first: bye,
                        call_id: two,
                        branch: "a3-bye",
                        cseq: "2 BYE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    legs[2],
                    1000,
                )?,
            ),
        ];
        for (i, (_, msg)) in seq.iter_mut().enumerate() {
            *msg = read_as(msg.clone(), u64::try_from(i)?);
        }
        Ok(seq)
    }

    /// One store fed `seq` in order: what `--cores 1` builds.
    fn serial_store(seq: &[(usize, SipMessage)]) -> DialogStore {
        let mut store = DialogStore::new(1000, true);
        for (_, msg) in seq {
            store.process_message(msg.clone());
        }
        store
    }

    /// A merge gives the store one store fed every message in read order
    /// gives, whichever worker each leg was on and whatever order the
    /// workers are merged in.
    ///
    /// This is the rule `--cores N` depends on to match `--cores 1`. Every
    /// assignment of the three legs to one, two or three workers is tried,
    /// with the workers merged first to last and last to first. The merge
    /// this replaced ordered a dialog's fragments by timestamp and combined
    /// their state (earliest milestone, latest activity, summed
    /// retransmits), and failed here on the duration, the retransmissions,
    /// the ringing time and the SDP timeline.
    #[test]
    fn merge_equals_one_store_fed_every_fragment_in_read_order() -> Result<(), TestError> {
        let seq = read_sequence()?;
        let serial = serial_store(&seq);
        let keys = |s: &DialogStore| s.iter().map(|d| d.call_id.clone()).collect::<Vec<_>>();
        let mut tried = 0;
        for workers in 1..=3usize {
            for assignment in 0..workers.pow(3) {
                // Leg l goes to worker digit l of `assignment` in base `workers`.
                let worker_of = |leg: usize| (assignment / workers.pow(leg as u32)) % workers;
                for reversed in [false, true] {
                    let mut stores: Vec<DialogStore> =
                        (0..workers).map(|_| DialogStore::new(1000, true)).collect();
                    for (leg, msg) in &seq {
                        stores[worker_of(*leg)].process_message(msg.clone());
                    }
                    if reversed {
                        stores.reverse();
                    }
                    let mut merged = DialogStore::new(1000, true);
                    merged.merge(stores, |frame, _| frame.map(|f| f.origin.ordinal));
                    let what =
                        format!("{workers} workers, assignment {assignment}, reversed {reversed}");
                    assert_eq!(keys(&merged), keys(&serial), "{what}: dialog order");
                    for d in serial.iter() {
                        let m = merged
                            .get(&d.call_id)
                            .ok_or(format!("{what}: {} missing", d.call_id))?;
                        assert_eq!(observable(m), observable(d), "{what}: {}", d.call_id);
                    }
                    assert_eq!(
                        merged.total_dialogs_opened(),
                        serial.total_dialogs_opened(),
                        "{what}: a key two workers opened is one dialog opened"
                    );
                    tried += 1;
                }
            }
        }
        assert_eq!(tried, 2 * (1 + 8 + 27), "every assignment was tried");
        Ok(())
    }

    /// The fixture's calls really do differ between read order and timestamp
    /// order, so the test above cannot pass on a merge that orders by time.
    #[test]
    fn the_read_sequence_is_not_in_timestamp_order() -> Result<(), TestError> {
        let seq = read_sequence()?;
        let serial = serial_store(&seq);
        let two = serial.get("two-use@h").ok_or("two-use@h")?;
        assert_eq!(
            two.updated_at,
            base_ts()? + TimeDelta::milliseconds(1000),
            "the last message READ is the second file's BYE, older than the first file's last"
        );
        assert_eq!(
            two.timing.total_retransmits(),
            1,
            "the second file's INVITE reuses the first use's branch"
        );
        let ring = serial.get("ring@h").ok_or("ring@h")?;
        assert_eq!(
            ring.timing.ringing_at,
            Some(base_ts()? + TimeDelta::milliseconds(1600)),
            "the first 180 READ, not the earliest"
        );
        Ok(())
    }

    /// When two fragments' messages tie on read position, which only
    /// messages without a frame can, the fragment whose first message comes
    /// first goes first, whatever order the fragments are merged in.
    #[test]
    fn a_tie_in_read_position_does_not_depend_on_fragment_order() -> Result<(), TestError> {
        let legs = [
            (ip(192, 0, 2, 1), ip(198, 51, 100, 1)),
            (ip(203, 0, 113, 1), ip(198, 51, 100, 3)),
        ];
        let rev = |(a, b): (IpAddr, IpAddr)| (b, a);
        let fragments = || -> Result<[DialogStore; 2], TestError> {
            let mut near = DialogStore::new(1000, true);
            near.process_message(leg_message(
                Line {
                    first: "INVITE sip:bob@example.com SIP/2.0",
                    call_id: "tie@h",
                    branch: "t1",
                    cseq: "1 INVITE",
                    to_tag: false,
                    sdp_addr: None,
                },
                legs[0],
                0,
            )?);
            near.process_message(leg_message(
                Line {
                    first: "SIP/2.0 180 Ringing",
                    call_id: "tie@h",
                    branch: "t1",
                    cseq: "1 INVITE",
                    to_tag: true,
                    sdp_addr: None,
                },
                rev(legs[0]),
                5,
            )?);
            let mut far = DialogStore::new(1000, true);
            far.process_message(leg_message(
                Line {
                    first: "SIP/2.0 200 OK",
                    call_id: "tie@h",
                    branch: "t2",
                    cseq: "1 INVITE",
                    to_tag: true,
                    sdp_addr: None,
                },
                rev(legs[1]),
                5,
            )?);
            Ok([near, far])
        };
        let [near, far] = fragments()?;
        let mut forward = DialogStore::new(1000, true);
        forward.merge([near, far], |_, at| at);
        let [near, far] = fragments()?;
        let mut backward = DialogStore::new(1000, true);
        backward.merge([far, near], |_, at| at);
        let (f, b) = (
            forward.get("tie@h").ok_or("forward")?,
            backward.get("tie@h").ok_or("backward")?,
        );
        assert_eq!(
            observable(f),
            observable(b),
            "the order of the fragments decided a tie"
        );
        assert_eq!(
            f.messages.iter().map(|m| m.src_addr).collect::<Vec<_>>(),
            [legs[0].0, legs[0].1, legs[1].1],
            "the 180 of the fragment that began first, then the tied 200"
        );
        Ok(())
    }

    /// A fragment that filled its message list folds in what it counted but
    /// could not keep, the same whichever order the fragments come in.
    ///
    /// The full fragment is built as a worker at a cap of two builds it: one
    /// store fed every message, its list then cut to the two it would have
    /// kept. Its counts still cover all five.
    #[test]
    fn a_full_fragment_folds_its_unkept_tail_in_either_order() -> Result<(), TestError> {
        const CAP: usize = 2;
        let legs = [
            (ip(192, 0, 2, 1), ip(198, 51, 100, 1)),
            (ip(203, 0, 113, 1), ip(198, 51, 100, 3)),
        ];
        let inv = "INVITE sip:bob@example.com SIP/2.0";
        let bye = "BYE sip:bob@example.com SIP/2.0";
        let full = || -> Result<SipDialog, TestError> {
            let mut store = DialogStore::new(1000, true);
            // An INVITE and three retransmissions, then a BYE.
            for (i, ms) in [0, 10, 20, 30].into_iter().enumerate() {
                store.process_message(read_as(
                    leg_message(
                        Line {
                            first: inv,
                            call_id: "tail@h",
                            branch: "t1",
                            cseq: "1 INVITE",
                            to_tag: false,
                            sdp_addr: None,
                        },
                        legs[0],
                        ms,
                    )?,
                    u64::try_from(i)?,
                ));
            }
            store.process_message(read_as(
                leg_message(
                    Line {
                        first: bye,
                        call_id: "tail@h",
                        branch: "t1-bye",
                        cseq: "2 BYE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    legs[0],
                    5000,
                )?,
                4,
            ));
            let mut d = store.dialogs.swap_remove("tail@h").ok_or("full fragment")?;
            d.messages.truncate(CAP);
            Ok(d)
        };
        let other = || -> Result<SipDialog, TestError> {
            let mut store = DialogStore::new(1000, true);
            store.process_message(read_as(
                leg_message(
                    Line {
                        first: "SIP/2.0 200 OK",
                        call_id: "tail@h",
                        branch: "t9",
                        cseq: "1 INVITE",
                        to_tag: true,
                        sdp_addr: None,
                    },
                    legs[1],
                    100,
                )?,
                5,
            ));
            Ok(store
                .dialogs
                .swap_remove("tail@h")
                .ok_or("other fragment")?)
        };
        let (mut forward, _) =
            rebuild_in_read_order(vec![full()?, other()?], &read_index, CAP, &[], true);
        let (mut backward, _) =
            rebuild_in_read_order(vec![other()?, full()?], &read_index, CAP, &[], true);
        let forward = forward.pop().ok_or("one call")?;
        let backward = backward.pop().ok_or("one call")?;
        assert_eq!(
            observable(&forward),
            observable(&backward),
            "fragment order changed the result"
        );
        assert_eq!(
            forward.messages.len(),
            CAP,
            "the cap still bounds the merged list"
        );
        assert_eq!(
            forward.timing.total_retransmits(),
            3,
            "the retransmissions the full fragment counted but did not keep are kept"
        );
        assert_eq!(
            forward.timing.bye_sent,
            Some(base_ts()? + TimeDelta::milliseconds(5000)),
            "a milestone only an unkept message reached is folded in"
        );
        assert_eq!(
            forward.updated_at,
            base_ts()? + TimeDelta::milliseconds(5000),
            "the unkept tail's last activity"
        );
        assert_eq!(
            forward.latest_message_at,
            base_ts()? + TimeDelta::milliseconds(5000),
            "the unkept tail's newest message"
        );
        Ok(())
    }

    /// Build and parse a minimal INVITE (CSeq 1) for `call_id` at `ts`.
    fn make_invite_msg(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse INVITE: {e:?}"))?)
    }

    /// A message for an EXISTING dialog must be processed even when the
    /// store is at capacity — capacity only gates NEW dialogs. Guards the
    /// lookup-before-capacity-check ordering in process_message.
    #[test]
    fn existing_dialog_updated_at_capacity() -> Result<(), TestError> {
        let mut store = DialogStore::new(2, false);
        store.process_message(make_invite_msg("at-cap-1", base_ts()?)?);
        store.process_message(make_invite_msg("at-cap-2", base_ts()?)?);
        assert_eq!(store.len(), 2);

        // Store is full; an update to dialog 1 must still land.
        store.process_message(make_200_ok("at-cap-1", base_ts()?)?);
        let d = store.get("at-cap-1").ok_or("dialog must exist")?;
        assert_eq!(
            d.messages.len(),
            2,
            "200 OK for an existing dialog must be stored even at capacity"
        );
        Ok(())
    }

    /// In no-rotate mode, new Call-IDs arriving at capacity are dropped;
    /// each drop is counted (the observability sibling of idle eviction).
    /// Updates to existing dialogs are not drops, and the counter is
    /// accumulated across a merge.
    #[test]
    fn capacity_drops_counted_in_no_rotate_mode() -> Result<(), TestError> {
        let mut store = DialogStore::new(2, false);
        store.process_message(make_invite_msg("cap-1", base_ts()?)?);
        store.process_message(make_invite_msg("cap-2", base_ts()?)?);
        assert_eq!(store.len(), 2);
        assert_eq!(store.total_capacity_dialogs_dropped(), 0);

        // New Call-IDs at capacity are dropped and counted.
        store.process_message(make_invite_msg("cap-3", base_ts()?)?);
        store.process_message(make_invite_msg("cap-4", base_ts()?)?);
        assert_eq!(store.len(), 2, "no-rotate store stays at cap");
        assert_eq!(
            store.total_capacity_dialogs_dropped(),
            2,
            "each dropped new Call-ID is counted"
        );

        // Updates to existing dialogs are not capacity drops.
        store.process_message(make_200_ok("cap-1", base_ts()?)?);
        assert_eq!(store.total_capacity_dialogs_dropped(), 2);

        // Merge accumulates the counter, mirroring idle-eviction plumbing —
        // and enforces the cap itself, so the surviving Call-ID it tries to
        // bring in is rejected by the full store and counted as well.
        let mut other = DialogStore::new(1, false);
        other.process_message(make_invite_msg("m-1", base_ts()?)?);
        other.process_message(make_invite_msg("m-2", base_ts()?)?); // dropped
        assert_eq!(other.total_capacity_dialogs_dropped(), 1);
        store.merge([other], |_, at| at);
        assert_eq!(store.len(), 2, "merge respects the capacity of its target");
        assert_eq!(
            store.total_capacity_dialogs_dropped(),
            4,
            "merge folds in the other store's capacity-drop count (2 + 1) and \
             counts the Call-ID its own capacity check rejected (+1)"
        );
        Ok(())
    }

    // ── --cores parity under the store limits ────────────────────────

    /// Message `n` of call `call`, `secs` into the capture, read as frame
    /// `ordinal`: the INVITE for `n == 0`, an in-dialog OPTIONS with CSeq `n`
    /// otherwise.
    fn parity_msg(call: &str, n: u32, secs: i64, ordinal: u64) -> Result<SipMessage, TestError> {
        let ts = base_ts()? + TimeDelta::seconds(secs);
        let msg = if n == 0 {
            make_invite_msg(call, ts)?
        } else {
            make_in_dialog_filler(call, n, ts)?
        };
        Ok(read_as(msg, ordinal))
    }

    /// One store with `max` dialogs fed `seq` in read order, compacting at
    /// each sweep: (the ordinal it follows, its now). What `--cores 1` builds.
    fn serial_with_sweeps(
        seq: &[(usize, SipMessage)],
        sweeps: &[(u64, DateTime<Utc>)],
        max: usize,
        rotate: bool,
    ) -> DialogStore {
        let mut store = DialogStore::new(max, rotate);
        let mut next = 0;
        for (_, msg) in seq {
            let at = read_index(msg).unwrap_or(u64::MAX);
            while let Some((after, now)) = sweeps.get(next)
                && *after < at
            {
                store.compact_idle(*now);
                next += 1;
            }
            store.process_message(msg.clone());
        }
        for (_, now) in &sweeps[next..] {
            store.compact_idle(*now);
        }
        store
    }

    /// `seq` split over `workers` stores of `max` dialogs by `worker_of`
    /// (leg to worker), merged with the sweeps replayed.
    fn merged_with_sweeps(
        seq: &[(usize, SipMessage)],
        sweeps: &[(u64, DateTime<Utc>)],
        workers: usize,
        worker_of: impl Fn(usize) -> usize,
        max: usize,
        rotate: bool,
    ) -> DialogStore {
        let mut stores: Vec<DialogStore> = (0..workers)
            .map(|_| DialogStore::new(max, rotate))
            .collect();
        for (leg, msg) in seq {
            stores[worker_of(*leg)].process_message(msg.clone());
        }
        let positioned: Vec<_> = sweeps
            .iter()
            .map(|&(after, now)| ((Some(after), DateTime::<Utc>::MAX_UTC), now))
            .collect();
        let mut merged = DialogStore::new(max, rotate);
        merged.merge_replaying(
            stores,
            |frame, at| (frame.map(|f| f.origin.ordinal), at),
            &positioned,
        );
        merged
    }

    /// Everything a report reads from a store: its dialogs in order and its
    /// lifetime counts.
    fn store_observable(store: &DialogStore) -> String {
        let dialogs: Vec<String> = store
            .iter()
            .map(|d| format!("{}={}", d.call_id, observable(d)))
            .collect();
        format!(
            "{dialogs:?} opened={:?} refused={} rotated={} compacted={}",
            store.dialogs_opened_by_method(),
            store.total_capacity_dialogs_dropped(),
            store.total_capacity_dialogs_evicted(),
            store.total_idle_messages_evicted(),
        )
    }

    /// Assert that every assignment of `legs` legs to one, two or three
    /// workers merges to the serial store, with each worker capped at `max`.
    fn assert_every_assignment_merges_to_serial(
        seq: &[(usize, SipMessage)],
        sweeps: &[(u64, DateTime<Utc>)],
        legs: u32,
        max: usize,
        rotate: bool,
    ) -> Result<DialogStore, TestError> {
        let serial = serial_with_sweeps(seq, sweeps, max, rotate);
        for workers in 1..=3usize {
            for assignment in 0..workers.pow(legs) {
                let worker_of = |leg: usize| (assignment / workers.pow(leg as u32)) % workers;
                let merged = merged_with_sweeps(seq, sweeps, workers, worker_of, max, rotate);
                assert_eq!(
                    store_observable(&merged),
                    store_observable(&serial),
                    "{workers} workers, assignment {assignment}"
                );
            }
        }
        Ok(serial)
    }

    /// A dialog compacted while idle and then used again keeps, after the
    /// merge, the messages one store keeps: the sweep is replayed between
    /// its messages, whichever workers its legs were on.
    #[test]
    fn a_merge_replays_the_sweeps_between_a_dialogs_messages() -> Result<(), TestError> {
        let mut seq = Vec::new();
        let mut ordinal = 0u64;
        let mut push = |leg: usize, call: &str, n: u32, secs: i64| -> Result<(), TestError> {
            seq.push((leg, parity_msg(call, n, secs, ordinal)?));
            ordinal += 1;
            Ok(())
        };
        for n in 0..=30 {
            push(0, "long@h", n, i64::from(n))?;
        }
        push(1, "other@h", 0, 700)?;
        for n in 31..=33 {
            push(usize::try_from(n % 2)?, "long@h", n, 670 + i64::from(n))?;
        }
        // A sweep after the other call's INVITE (ordinal 31), 670 s after
        // long@h went quiet, and one at the end.
        let sweeps = [
            (31, base_ts()? + TimeDelta::seconds(700)),
            (34, base_ts()? + TimeDelta::seconds(705)),
        ];
        let serial = assert_every_assignment_merges_to_serial(&seq, &sweeps, 2, 1000, true)?;
        let long = serial.get("long@h").ok_or("long@h")?;
        assert_eq!(
            long.messages.len(),
            keep_messages_per_idle_dialog() + 3,
            "compacted while idle, then three more"
        );
        Ok(())
    }

    /// A sweep that follows a packet comes after that packet's message: the
    /// dialog it would compact is not idle any more once the message lands.
    #[test]
    fn a_sweep_after_a_dialogs_own_message_does_not_compact_it() -> Result<(), TestError> {
        let mut seq = Vec::new();
        for n in 0..=30u32 {
            seq.push((0, parity_msg("long@h", n, i64::from(n), u64::from(n))?));
        }
        seq.push((1, parity_msg("long@h", 31, 900, 31)?));
        // Due after ordinal 31, the reuse's own packet, at its own time.
        let sweeps = [(31, base_ts()? + TimeDelta::seconds(900))];
        let serial = assert_every_assignment_merges_to_serial(&seq, &sweeps, 2, 1000, true)?;
        assert_eq!(
            serial.get("long@h").ok_or("long@h")?.messages.len(),
            32,
            "the reuse lands before the sweep, so nothing is idle"
        );
        assert_eq!(serial.total_idle_messages_evicted(), 0, "nothing compacted");
        Ok(())
    }

    /// The calls of the capacity oracles: `a`, `b`, `c`, `d` opened one per
    /// leg, then `a` seen again on its own leg.
    fn calls_then_a_again() -> Result<Vec<(usize, SipMessage)>, TestError> {
        let mut seq = Vec::new();
        for (i, call) in ["a@h", "b@h", "c@h", "d@h"].into_iter().enumerate() {
            seq.push((
                i,
                parity_msg(call, 0, i64::try_from(i)?, u64::try_from(i)?)?,
            ));
        }
        seq.push((0, parity_msg("a@h", 5, 10, 4)?));
        seq.push((0, parity_msg("a@h", 6, 11, 5)?));
        Ok(seq)
    }

    /// Under rotation, a dialog evicted and then seen again is opened again
    /// after the merge as it is in one store, whichever workers the calls
    /// were on.
    #[test]
    fn a_rotating_merge_over_the_cap_equals_one_store() -> Result<(), TestError> {
        let serial =
            assert_every_assignment_merges_to_serial(&calls_then_a_again()?, &[], 4, 3, true)?;
        let a = serial.get("a@h").ok_or("a@h was opened again")?;
        assert_eq!(a.messages.len(), 2, "only the messages after its return");
        assert_eq!(
            serial.total_capacity_dialogs_evicted(),
            2,
            "a@h for d@h, then b@h for a@h's return"
        );
        Ok(())
    }

    /// Without rotation, the merge refuses and counts what one store
    /// refuses: each refused Call-ID once.
    #[test]
    fn a_refusing_merge_over_the_cap_equals_one_store() -> Result<(), TestError> {
        let serial =
            assert_every_assignment_merges_to_serial(&calls_then_a_again()?, &[], 4, 3, false)?;
        assert_eq!(serial.total_capacity_dialogs_dropped(), 1, "d@h, once");
        assert_eq!(
            serial.get("a@h").ok_or("a@h")?.messages.len(),
            3,
            "a@h kept, with its two later messages"
        );
        Ok(())
    }

    /// Several sweeps between two messages of a dialog compact it as the last
    /// of them does: the merge replays one, one store makes them all.
    #[test]
    fn several_sweeps_between_two_messages_compact_as_the_last() -> Result<(), TestError> {
        let mut seq = Vec::new();
        for n in 0..=30u32 {
            seq.push((0, parity_msg("long@h", n, i64::from(n), u64::from(n))?));
        }
        seq.push((1, parity_msg("long@h", 31, 1000, 31)?));
        let at = |secs: i64| -> Result<DateTime<Utc>, TestError> {
            Ok(base_ts()? + TimeDelta::seconds(secs))
        };
        // Not idle at the first, idle at the second and third.
        let sweeps = [(30, at(600)?), (30, at(700)?), (30, at(800)?)];
        let serial = assert_every_assignment_merges_to_serial(&seq, &sweeps, 2, 1000, true)?;
        assert_eq!(
            serial.get("long@h").ok_or("long@h")?.messages.len(),
            keep_messages_per_idle_dialog() + 1,
            "compacted once, then the reuse"
        );
        Ok(())
    }

    /// The documented limit of the capacity replay: a worker that alone held
    /// more than the cap lost messages before the merge, and its own
    /// refusals are added to the ones the replay makes.
    #[test]
    fn a_worker_over_the_cap_adds_its_own_refusals_to_the_replays() -> Result<(), TestError> {
        let mut alone = DialogStore::new(2, false);
        for call in ["a@h", "b@h", "c@h"] {
            alone.process_message(make_invite_msg(call, base_ts()?)?);
        }
        assert_eq!(
            alone.total_capacity_dialogs_dropped(),
            1,
            "the worker refused c@h"
        );
        let mut other = DialogStore::new(2, false);
        other.process_message(make_invite_msg("d@h", base_ts()?)?);
        let mut merged = DialogStore::new(2, false);
        merged.merge([alone, other], |_, at| at);
        assert_eq!(merged.len(), 2, "the cap holds after the merge");
        assert_eq!(
            merged.total_capacity_dialogs_dropped(),
            2,
            "d@h refused by the replay, plus the worker's own refusal of c@h"
        );
        Ok(())
    }

    /// Over the cap, where every message is replayed through one store, the
    /// sweeps are replayed between them too.
    #[test]
    fn a_merge_over_the_cap_replays_the_sweeps_too() -> Result<(), TestError> {
        let mut seq = Vec::new();
        for n in 0..=30u32 {
            seq.push((0, parity_msg("long@h", n, i64::from(n), u64::from(n))?));
        }
        for (i, call) in ["b@h", "c@h", "d@h"].into_iter().enumerate() {
            let i = u32::try_from(i)?;
            seq.push((
                usize::try_from(i + 1)?,
                parity_msg(call, 0, 700 + i64::from(i), u64::from(31 + i))?,
            ));
        }
        for n in 31..=33u32 {
            seq.push((
                0,
                parity_msg("long@h", n, 680 + i64::from(n), u64::from(n + 3))?,
            ));
        }
        // After b@h's INVITE, 670 s after long@h went quiet.
        let sweeps = [(31, base_ts()? + TimeDelta::seconds(700))];
        let serial = assert_every_assignment_merges_to_serial(&seq, &sweeps, 4, 3, false)?;
        assert_eq!(serial.total_capacity_dialogs_dropped(), 1, "d@h");
        assert_eq!(
            serial.get("long@h").ok_or("long@h")?.messages.len(),
            keep_messages_per_idle_dialog() + 3,
            "compacted at the sweep, then three more"
        );
        Ok(())
    }

    /// A refused Call-ID's later messages are the same refused dialog: the
    /// count is one per Call-ID, not one per message.
    #[test]
    fn a_refused_call_id_is_counted_once_however_many_messages_it_sends() -> Result<(), TestError> {
        let mut store = DialogStore::new(1, false);
        store.process_message(make_invite_msg("kept@h", base_ts()?)?);
        store.process_message(make_invite_msg("refused@h", base_ts()?)?);
        store.process_message(make_200_ok("refused@h", base_ts()?)?);
        store.process_message(make_bye_msg("refused@h", base_ts()?)?);
        assert_eq!(
            store.total_capacity_dialogs_dropped(),
            1,
            "refused@h's INVITE, 200 OK and BYE are one refusal"
        );
        store.process_message(make_invite_msg("second@h", base_ts()?)?);
        assert_eq!(
            store.total_capacity_dialogs_dropped(),
            2,
            "another Call-ID is another refusal"
        );
        Ok(())
    }

    /// The refused Call-IDs are remembered up to the cap, oldest forgotten
    /// first: one forgotten behind that many newer refusals counts again.
    #[test]
    fn the_refused_call_ids_are_remembered_up_to_the_cap() -> Result<(), TestError> {
        let mut store = DialogStore::new(2, false);
        for call in ["a@h", "b@h", "c@h", "d@h"] {
            store.process_message(make_invite_msg(call, base_ts()?)?);
        }
        store.process_message(make_invite_msg("c@h", base_ts()?)?);
        assert_eq!(
            store.total_capacity_dialogs_dropped(),
            2,
            "c@h is still remembered"
        );
        store.process_message(make_invite_msg("e@h", base_ts()?)?);
        store.process_message(make_invite_msg("c@h", base_ts()?)?);
        assert_eq!(
            store.total_capacity_dialogs_dropped(),
            4,
            "e@h pushed c@h out, so c@h counts again"
        );
        Ok(())
    }

    /// A message that cannot open a dialog changes nothing at capacity: it
    /// neither evicts a dialog under rotation nor counts as a refusal.
    #[test]
    fn a_message_that_opens_nothing_neither_evicts_nor_is_refused() -> Result<(), TestError> {
        // A response with no CSeq names no method, so it opens no dialog.
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                "Call-ID: nothing@h",
                "Content-Length: 0",
            ],
            b"",
        );
        let orphan = parse_sip(
            &raw,
            base_ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        for rotate in [true, false] {
            let mut store = DialogStore::new(1, rotate);
            store.process_message(make_invite_msg("kept@h", base_ts()?)?);
            store.process_message(orphan.clone());
            assert!(
                store.get("kept@h").is_some(),
                "rotate {rotate}: nothing evicted"
            );
            assert_eq!(store.total_capacity_dialogs_evicted(), 0, "rotate {rotate}");
            assert_eq!(store.total_capacity_dialogs_dropped(), 0, "rotate {rotate}");
        }
        Ok(())
    }

    // ── compact_idle: long-run memory bound for idle dialogs ─────────

    /// The INVITE number `cseq` of a caller that sends it again after each
    /// challenge, at `ts`.
    fn make_challenged_invite(
        call_id: &str,
        cseq: u32,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: {cseq} INVITE"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Build a dialog with `n` stored messages by feeding distinct CSeqs.
    fn store_with_messages(call_id: &str, n: usize) -> Result<DialogStore, TestError> {
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_msg(call_id, base_ts()?)?);
        for i in 2..=n {
            store.process_message(make_challenged_invite(
                call_id,
                u32::try_from(i)?,
                base_ts()?,
            )?);
        }
        Ok(store)
    }

    /// A timestamp just past the idle-compaction window after `base_ts`,
    /// so any dialog last updated at `base_ts` counts as idle.
    fn idle_now() -> Result<DateTime<Utc>, TestError> {
        Ok(base_ts()? + idle_compact_after() + TimeDelta::seconds(1))
    }

    /// An idle dialog over the keep limit is compacted to
    /// `keep_messages_per_idle_dialog` messages.
    ///
    /// The fixture is 30 `INVITE`s and nothing else, so exactly one of them —
    /// the first, which opened the dialog — is load-bearing. It survives at
    /// index 0 and the remaining 19 slots go to the most recent messages, so
    /// the middle (CSeq 2..11) is what disappears. This assertion used to read
    /// `Some(11)`: that was "keep the last N" stated as a contract, and it is
    /// the contract that cost answered calls their `200 OK`.
    #[test]
    fn compact_idle_truncates_idle_dialog_to_keep_limit() -> Result<(), TestError> {
        let n = keep_messages_per_idle_dialog() + 10;
        let mut store = store_with_messages("idle-1", n)?;
        assert_eq!(
            store
                .get("idle-1")
                .ok_or("idle-1 is in the store")?
                .messages
                .len(),
            n
        );

        let stats = store.compact_idle(idle_now()?);
        assert_eq!(stats.dialogs_compacted, 1);
        assert_eq!(stats.messages_evicted, 10);

        let d = store.get("idle-1").ok_or("idle-1 is in the store")?;
        assert_eq!(d.messages.len(), keep_messages_per_idle_dialog());
        assert_eq!(
            d.messages[0].cseq().map(|(seq, _)| seq),
            Some(1),
            "the request that opened the dialog survives wherever it sits"
        );
        assert_eq!(
            d.messages[1].cseq().map(|(seq, _)| seq),
            Some(12),
            "the middle is what gets compacted"
        );
        assert_eq!(
            d.messages
                .last()
                .ok_or("a last element")?
                .cseq()
                .map(|(seq, _)| seq),
            Some(n as u32)
        );
        Ok(())
    }

    /// A dialog updated within the idle window is not compacted at all.
    #[test]
    fn compact_idle_leaves_active_dialogs_alone() -> Result<(), TestError> {
        let n = keep_messages_per_idle_dialog() + 10;
        let mut store = store_with_messages("active-1", n)?;
        // "now" is within the idle window — dialog is still active.
        let stats = store.compact_idle(base_ts()? + TimeDelta::seconds(30));
        assert_eq!(stats.dialogs_compacted, 0);
        assert_eq!(stats.messages_evicted, 0);
        assert_eq!(
            store
                .get("active-1")
                .ok_or("active-1 is in the store")?
                .messages
                .len(),
            n
        );
        Ok(())
    }

    /// A second compaction sweep over an already-compacted dialog is a
    /// no-op (stats stay zero).
    #[test]
    fn compact_idle_is_idempotent() -> Result<(), TestError> {
        let mut store = store_with_messages("idle-2", keep_messages_per_idle_dialog() + 5)?;
        let first = store.compact_idle(idle_now()?);
        assert_eq!(first.messages_evicted, 5);
        let second = store.compact_idle(idle_now()?);
        assert_eq!(second.dialogs_compacted, 0, "second pass must be a no-op");
        assert_eq!(second.messages_evicted, 0);
        Ok(())
    }

    /// An idle dialog already under the keep limit evicts nothing and is
    /// not counted as compacted.
    #[test]
    fn compact_idle_skips_small_idle_dialogs() -> Result<(), TestError> {
        // Idle but already under the keep limit: nothing to evict, and it
        // must not be counted as compacted.
        let mut store = store_with_messages("small-idle", 3)?;
        let stats = store.compact_idle(idle_now()?);
        assert_eq!(stats.dialogs_compacted, 0);
        assert_eq!(stats.messages_evicted, 0);
        assert_eq!(
            store
                .get("small-idle")
                .ok_or("small-idle is in the store")?
                .messages
                .len(),
            3
        );
        Ok(())
    }

    /// Retransmission detection must survive message compaction: the old
    /// implementation scanned the STORED messages, so once compact_idle
    /// dropped a message, a retransmission of it was misclassified as new
    /// (wrong flag, state churn, memory regrowth). Detection is keyed on
    /// a per-dialog seen-CSeq set, independent of message retention.
    #[test]
    fn retransmission_detected_after_compaction() -> Result<(), TestError> {
        let n = u32::try_from(keep_messages_per_idle_dialog())? + 10;
        let mut store = store_with_messages("retx-c", 1)?;
        for cseq in 2..=n {
            store.process_message(make_in_dialog_filler("retx-c", cseq, base_ts()?)?);
        }
        store.compact_idle(idle_now()?);
        // CSeq 2 was compacted away; retransmit it.
        store.process_message(make_in_dialog_filler("retx-c", 2, idle_now()?)?);
        let d = store.get("retx-c").ok_or("retx-c is in the store")?;
        let last = d.messages.last().ok_or("a last element")?;
        assert!(
            last.is_retransmission,
            "retransmission of a compacted-away message must still be flagged"
        );
        Ok(())
    }

    /// A dialog at its per-dialog message cap that keeps receiving
    /// retransmissions is still ACTIVE: even a dropped retransmission
    /// must advance `updated_at`, or compact_idle would wrongly treat a
    /// retransmission-flooded dialog as idle and compact it.
    #[test]
    fn capped_retransmission_flood_still_counts_as_active() -> Result<(), TestError> {
        let cap = DEFAULT_MAX_MESSAGES_PER_DIALOG;
        let mut store = store_with_messages("retx-cap", cap)?;
        assert_eq!(
            store
                .get("retx-cap")
                .ok_or("retx-cap is in the store")?
                .messages
                .len(),
            cap,
            "dialog must start at the message cap"
        );

        // Retransmit until the idle cutoff, as a client does without an
        // answer; at the cap the message itself is dropped, but it is still
        // traffic.
        let retx_ts = base_ts()? + idle_compact_after();
        let mut at = base_ts()?;
        while at < retx_ts {
            at = (at + TimeDelta::seconds(30)).min(retx_ts);
            store.process_message(make_invite_msg("retx-cap", at)?);
        }
        let d = store.get("retx-cap").ok_or("retx-cap is in the store")?;
        assert_eq!(d.messages.len(), cap, "capped retransmission is not stored");
        assert_eq!(
            d.updated_at, retx_ts,
            "a dropped retransmission must still advance updated_at"
        );

        // One second past the ORIGINAL traffic's idle cutoff: the dialog
        // saw a retransmission 1s ago, so it must not be compacted.
        let stats = store.compact_idle(idle_now()?);
        assert_eq!(
            stats.dialogs_compacted, 0,
            "retransmission-flooded dialog is not idle"
        );
        assert_eq!(
            store
                .get("retx-cap")
                .ok_or("retx-cap is in the store")?
                .messages
                .len(),
            cap
        );
        Ok(())
    }

    /// Evictions from compaction sweeps accumulate into the lifetime
    /// `total_idle_messages_evicted` counter.
    #[test]
    fn compact_idle_accumulates_lifetime_counter() -> Result<(), TestError> {
        let mut store = store_with_messages("idle-3", keep_messages_per_idle_dialog() + 4)?;
        assert_eq!(store.total_idle_messages_evicted(), 0);
        store.compact_idle(idle_now()?);
        assert_eq!(store.total_idle_messages_evicted(), 4);
        Ok(())
    }

    // ── compact_idle: the outcome survives ───────────────────────────

    /// A timestamp past the idle window measured from the dialog's OWN last
    /// message, so a fixture whose messages are spaced realistically still
    /// counts as idle. `idle_now` is measured from `base_ts` and would
    /// silently fail to make a spread-out fixture idle at all.
    fn idle_after(store: &DialogStore, call_id: &str) -> Result<DateTime<Utc>, TestError> {
        Ok(store.get(call_id).ok_or("dialog exists")?.updated_at
            + idle_compact_after()
            + TimeDelta::seconds(1))
    }

    /// An in-dialog request (`OPTIONS`, CSeq `cseq`) for `call_id` at `ts` —
    /// the mid-call filler that pushes an answered call past the keep limit
    /// without carrying any outcome of its own.
    fn make_in_dialog_filler(
        call_id: &str,
        cseq: u32,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "OPTIONS sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: {cseq} OPTIONS"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse OPTIONS: {e:?}"))?)
    }

    /// A `CANCEL` of the initial `INVITE` (CSeq 1) for `call_id` at `ts`.
    fn make_cancel_msg(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "CANCEL sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 CANCEL",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse CANCEL: {e:?}"))?)
    }

    /// An arbitrary response for `call_id` carrying `cseq` (e.g. `"1 INVITE"`).
    fn make_response(
        call_id: &str,
        code: u16,
        phrase: &str,
        cseq: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            &format!("SIP/2.0 {code} {phrase}"),
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: {cseq}"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse response: {e:?}"))?)
    }

    /// A call that was offered, answered, filled with `filler` mid-dialog
    /// requests, then hung up — the ordinary shape of a long call, and the
    /// one where "keep the last N" throws away the answer.
    fn store_with_answered_call(call_id: &str, filler: u32) -> Result<DialogStore, TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg(call_id, t0)?);
        store.process_message(make_200_ok(call_id, t0 + TimeDelta::seconds(1))?);
        for i in 0..filler {
            store.process_message(make_in_dialog_filler(
                call_id,
                10 + i,
                t0 + TimeDelta::seconds(2 + i64::from(i)),
            )?);
        }
        store.process_message(make_bye_msg(
            call_id,
            t0 + TimeDelta::seconds(2 + i64::from(filler)),
        )?);
        Ok(store)
    }

    /// The defect: the `200 OK` arrives second, so "keep the last N" evicts it
    /// first and the call's OUTCOME disappears while the mid-call filler
    /// survives. A completed call then reports no final response — which is
    /// itself a diagnosis sipnab emits (`NoFinalResponse`, Timer C), so
    /// compaction manufactures the appearance of a specific fault.
    #[test]
    fn compact_idle_keeps_the_final_response() -> Result<(), TestError> {
        let mut store = store_with_answered_call("answered-1", 40)?;
        assert_eq!(
            store
                .get("answered-1")
                .ok_or("answered-1 is in the store")?
                .final_status_code(),
            Some(200),
            "precondition: the call answered"
        );

        let now = idle_after(&store, "answered-1")?;
        let stats = store.compact_idle(now);
        assert!(stats.messages_evicted > 0, "the dialog is over the limit");

        let d = store
            .get("answered-1")
            .ok_or("answered-1 is in the store")?;
        assert_eq!(
            d.final_status_code(),
            Some(200),
            "a call that completed normally must not read as having no final response \
             after compaction"
        );
        Ok(())
    }

    /// The request that opened the dialog is the other end of the ladder that
    /// position-based eviction always takes first.
    #[test]
    fn compact_idle_keeps_the_opening_request() -> Result<(), TestError> {
        let mut store = store_with_answered_call("answered-2", 40)?;
        let now = idle_after(&store, "answered-2")?;
        store.compact_idle(now);
        let d = store
            .get("answered-2")
            .ok_or("answered-2 is in the store")?;
        assert!(
            d.messages
                .iter()
                .any(|m| m.is_request && m.method == Some(SipMethod::Invite)),
            "the INVITE the call was made with must survive"
        );
        Ok(())
    }

    /// A `BYE` says the call was torn down deliberately.
    #[test]
    fn compact_idle_keeps_the_teardown() -> Result<(), TestError> {
        let mut store = store_with_answered_call("answered-3", 40)?;
        let now = idle_after(&store, "answered-3")?;
        store.compact_idle(now);
        let d = store
            .get("answered-3")
            .ok_or("answered-3 is in the store")?;
        assert!(
            d.messages
                .iter()
                .any(|m| m.is_request && m.method == Some(SipMethod::Bye)),
            "the BYE must survive"
        );
        Ok(())
    }

    /// A `CANCEL`ed call that then goes quiet: the `CANCEL` and the `487` both
    /// sit early in a long ladder, and both are the outcome. Unlike the `BYE`
    /// case they cannot survive by being recent, so this is the test that
    /// tells retention-by-meaning from retention-by-position.
    #[test]
    fn compact_idle_keeps_a_canceled_calls_outcome() -> Result<(), TestError> {
        let call_id = "canceled-1";
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg(call_id, t0)?);
        store.process_message(make_cancel_msg(call_id, t0 + TimeDelta::seconds(1))?);
        store.process_message(make_response(
            call_id,
            487,
            "Request Terminated",
            "1 INVITE",
            t0 + TimeDelta::seconds(2),
        )?);
        for i in 0..40 {
            store.process_message(make_in_dialog_filler(
                call_id,
                10 + i,
                t0 + TimeDelta::seconds(3 + i64::from(i)),
            )?);
        }

        let now = idle_after(&store, call_id)?;
        store.compact_idle(now);
        let d = store.get(call_id).ok_or("the entry is in the store")?;
        assert_eq!(
            d.final_status_code(),
            Some(487),
            "a canceled call must still report 487"
        );
        assert!(
            d.messages
                .iter()
                .any(|m| m.is_request && m.method == Some(SipMethod::Cancel)),
            "the CANCEL must survive"
        );
        Ok(())
    }

    /// A call that FAILED must keep its failure: the `486` sits early in the
    /// ladder exactly as a `200` does.
    #[test]
    fn compact_idle_keeps_a_failure_code() -> Result<(), TestError> {
        let call_id = "busy-1";
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg(call_id, t0)?);
        store.process_message(make_response(
            call_id,
            486,
            "Busy Here",
            "1 INVITE",
            t0 + TimeDelta::seconds(1),
        )?);
        for i in 0..40 {
            store.process_message(make_in_dialog_filler(
                call_id,
                10 + i,
                t0 + TimeDelta::seconds(2 + i64::from(i)),
            )?);
        }
        let now = idle_after(&store, call_id)?;
        store.compact_idle(now);
        assert_eq!(
            store
                .get(call_id)
                .ok_or("the entry is in the store")?
                .final_status_code(),
            Some(486)
        );
        Ok(())
    }

    /// Compaction is a memory bound, so retention must not exceed it: the
    /// surviving set is still capped at `keep_messages_per_idle_dialog`.
    #[test]
    fn compact_idle_still_bounds_the_message_count() -> Result<(), TestError> {
        let mut store = store_with_answered_call("answered-4", 200)?;
        let now = idle_after(&store, "answered-4")?;
        store.compact_idle(now);
        assert!(
            store
                .get("answered-4")
                .ok_or("answered-4 is in the store")?
                .messages
                .len()
                <= keep_messages_per_idle_dialog(),
            "compaction must still bound memory"
        );
        Ok(())
    }

    /// Messages are kept in capture order whatever the retention rule: an
    /// evidence index is only readable if the ladder still runs forwards.
    #[test]
    fn compact_idle_preserves_capture_order() -> Result<(), TestError> {
        let mut store = store_with_answered_call("answered-5", 60)?;
        let now = idle_after(&store, "answered-5")?;
        store.compact_idle(now);
        let d = store
            .get("answered-5")
            .ok_or("answered-5 is in the store")?;
        let ts: Vec<_> = d.messages.iter().map(|m| m.timestamp).collect();
        assert!(
            ts.windows(2).all(|w| w[0] <= w[1]),
            "retained messages must stay in capture order"
        );
        Ok(())
    }

    /// Selective retention must still be idempotent — a second sweep over an
    /// already-compacted dialog evicts nothing, or a long-running capture
    /// would re-count the same loss on every sweep.
    #[test]
    fn compact_idle_selective_retention_is_idempotent() -> Result<(), TestError> {
        let mut store = store_with_answered_call("answered-6", 60)?;
        let now = idle_after(&store, "answered-6")?;
        let first = store.compact_idle(now);
        assert!(first.messages_evicted > 0);
        let second = store.compact_idle(now);
        assert_eq!(second.dialogs_compacted, 0, "second pass must be a no-op");
        assert_eq!(second.messages_evicted, 0);
        Ok(())
    }

    /// A budget smaller than the anchor set is still a hard bound, and a
    /// budget of zero does not panic. Neither is reachable from
    /// `keep_messages_per_idle_dialog`, but both are reachable from the
    /// function signature.
    #[test]
    fn retained_indices_honors_a_budget_below_the_anchor_count() -> Result<(), TestError> {
        let store = store_with_answered_call("degenerate-1", 40)?;
        let d = store.get("degenerate-1").ok_or("dialog exists")?;
        for budget in [0usize, 1, 2, 3] {
            let keep = retained_indices(&d.messages, &d.method, budget)
                .ok_or("the dialog is over every one of these budgets")?;
            assert!(
                keep.len() <= budget,
                "budget {budget} exceeded: kept {}",
                keep.len()
            );
            assert!(
                keep.windows(2).all(|w| w[0] < w[1]),
                "indices must stay ascending: {keep:?}"
            );
        }
        Ok(())
    }

    /// The most recent messages are still the tie-break for everything that
    /// carries no outcome: the newest filler survives and the oldest does not.
    #[test]
    fn compact_idle_fills_the_remaining_budget_with_the_newest_messages() -> Result<(), TestError> {
        let mut store = store_with_answered_call("answered-7", 60)?;
        let now = idle_after(&store, "answered-7")?;
        store.compact_idle(now);
        let d = store
            .get("answered-7")
            .ok_or("answered-7 is in the store")?;
        let fillers: Vec<u32> = d
            .messages
            .iter()
            .filter(|m| m.method == Some(SipMethod::Options))
            .filter_map(|m| m.cseq().map(|(n, _)| n))
            .collect();
        assert!(!fillers.is_empty(), "some filler must survive");
        assert!(
            fillers.contains(&69),
            "the newest filler (CSeq 69) must survive: {fillers:?}"
        );
        assert!(
            !fillers.contains(&10),
            "the oldest filler (CSeq 10) must not: {fillers:?}"
        );
        Ok(())
    }

    /// Build and parse a 200 OK to the initial INVITE (CSeq 1) for
    /// `call_id` at `ts`.
    fn make_200_ok(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse 200 OK: {e:?}"))?)
    }

    /// Build and parse an in-dialog BYE (CSeq 2) for `call_id` at `ts`.
    fn make_bye_msg(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "BYE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 2 BYE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse BYE: {e:?}"))?)
    }

    /// Build and parse an RFC 6665 presence SUBSCRIBE for `call_id` at `ts`.
    fn make_subscribe_msg(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "SUBSCRIBE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 SUBSCRIBE",
                "Event: presence",
                "Expires: 3600",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse SUBSCRIBE: {e:?}"))?)
    }

    /// Build and parse the 200 OK accepting that SUBSCRIBE.
    ///
    /// Separate from `make_200_ok`, whose CSeq names INVITE: a 200 OK whose
    /// CSeq method disagrees with the request it answers is not traffic any
    /// stack emits, and a fixture built from it would not be evidence.
    fn make_subscribe_200_ok(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 SUBSCRIBE",
                "Event: presence",
                "Expires: 3600",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse SUBSCRIBE 200 OK: {e:?}"))?)
    }

    /// An admission matcher (the TUI's `-e` and header patterns) keeps a
    /// dialog only once one of its messages matches, and then keeps every
    /// later message of it, as the headless run's dialog-following does.
    #[cfg(feature = "native")]
    #[test]
    fn an_admission_matcher_keeps_only_dialogs_one_of_whose_messages_matched()
    -> Result<(), TestError> {
        let cli = crate::cli::Cli::parse_from_args(["sipnab", "-e", "^INV"]);
        let matcher =
            crate::sip::matcher::SipMatcher::new(&cli, cli.matching_args.match_expr.as_deref())
                .map_err(|e| format!("matcher: {e:?}"))?;
        let mut store = DialogStore::new(100, false);
        store.set_admission(Some(matcher));
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);
        store.process_message(make_options_with_branch("opt-1@test", 1, "z9hG4bK-o1", t0)?);
        store.process_message(make_options_200_with_branch(
            "opt-1@test",
            1,
            "z9hG4bK-o1",
            t1,
        )?);
        store.process_message(make_invite_msg("call-1@test", t0)?);
        store.process_message(make_200_ok("call-1@test", t1)?);

        assert!(
            store.get("opt-1@test").is_none(),
            "OPTIONS never matched ^INV"
        );
        let call = store
            .get("call-1@test")
            .ok_or("the INVITE dialog is kept")?;
        assert_eq!(call.messages.len(), 2, "its 200 OK is kept too");
        assert_eq!(store.len(), 1);
        Ok(())
    }

    /// A dropped method's request AND its reply (matched by the CSeq method)
    /// open no dialog, take no dialog number and count only as dropped.
    #[test]
    fn a_dropped_method_request_and_reply_open_no_dialog_and_take_no_number()
    -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        store.set_drop_methods(vec![" options".into()]);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);
        store.process_message(make_invite_msg("call-1@test", t0)?);
        store.process_message(make_options_with_branch("opt-1@test", 1, "z9hG4bK-o1", t0)?);
        store.process_message(make_options_200_with_branch(
            "opt-1@test",
            1,
            "z9hG4bK-o1",
            t1,
        )?);
        store.process_message(make_invite_msg("call-2@test", t1)?);
        store.process_message(make_200_ok("call-2@test", t1)?);
        // An OPTIONS inside the call (same Call-ID) belongs to an accepted
        // dialog: kept, with its reply.
        store.process_message(make_options_with_branch(
            "call-2@test",
            5,
            "z9hG4bK-o2",
            t1,
        )?);
        store.process_message(make_options_200_with_branch(
            "call-2@test",
            5,
            "z9hG4bK-o2",
            t1,
        )?);

        assert!(store.get("opt-1@test").is_none(), "no OPTIONS dialog");
        assert_eq!(store.len(), 2, "the two INVITE dialogs are kept");
        assert_eq!(
            store.total_messages_dropped_by_method(),
            2,
            "request + reply"
        );
        let n1 = store.get("call-1@test").ok_or("call-1")?.number;
        let n2 = store.get("call-2@test").ok_or("call-2")?.number;
        assert_eq!(n2, n1 + 1, "numbers stay consecutive across the drop");
        assert_eq!(
            store.get("call-2@test").ok_or("call-2")?.messages.len(),
            4,
            "the in-dialog OPTIONS and its 200 are kept"
        );

        // Without the list the old behavior: the OPTIONS is a dialog.
        let mut plain = DialogStore::new(100, false);
        plain.process_message(make_options_with_branch("opt-1@test", 1, "z9hG4bK-o1", t0)?);
        plain.process_message(make_options_200_with_branch(
            "opt-1@test",
            1,
            "z9hG4bK-o1",
            t1,
        )?);
        assert_eq!(
            plain.len(),
            1,
            "without a drop list the OPTIONS is a dialog"
        );
        assert_eq!(
            plain.total_messages_dropped_by_method(),
            0,
            "without a drop list nothing is dropped"
        );
        Ok(())
    }

    /// `only = INVITE`: the INVITE dialog keeps EVERY message (its BYE and
    /// in-dialog OPTIONS too); the stand-alone OPTIONS dialog is dropped
    /// whole, even a later INVITE on its Call-ID. With `drop = INVITE` as
    /// well, nothing is kept.
    #[test]
    fn only_methods_decide_per_dialog_on_the_starting_request() -> Result<(), TestError> {
        only_methods_decide_per_dialog_body()
    }

    /// The memory of refused dialogs is a window of the most recent ones:
    /// at the cap, refusing one more forgets only the OLDEST. A later
    /// message of a forgotten dialog is decided again by its own method;
    /// one of a remembered dialog is still dropped.
    #[test]
    fn refused_dialogs_are_forgotten_oldest_first_one_at_a_time() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        store.set_drop_methods(vec!["INVITE".into()]);
        store.set_method_refused_cap(4);
        let t0 = base_ts()?;
        for cid in ["r1@test", "r2@test", "r3@test", "r4@test", "r5@test"] {
            store.process_message(make_invite_msg(cid, t0)?);
        }
        assert_eq!(store.len(), 0, "every INVITE dialog is refused");
        let t1 = t0 + TimeDelta::seconds(1);
        store.process_message(make_bye_msg("r2@test", t1)?);
        assert!(
            store.get("r2@test").is_none(),
            "the second refusal is still remembered: its BYE is dropped"
        );
        store.process_message(make_bye_msg("r1@test", t1)?);
        assert!(
            store.get("r1@test").is_some(),
            "the oldest refusal is forgotten: its BYE is decided by its own method"
        );
        Ok(())
    }

    /// Edge: a cap of one remembers only the newest refusal.
    #[test]
    fn a_refused_cap_of_one_remembers_the_newest_refusal() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        store.set_drop_methods(vec!["INVITE".into()]);
        store.set_method_refused_cap(1);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg("s1@test", t0)?);
        store.process_message(make_invite_msg("s2@test", t0)?);
        let t1 = t0 + TimeDelta::seconds(1);
        store.process_message(make_bye_msg("s2@test", t1)?);
        assert!(
            store.get("s2@test").is_none(),
            "the newest refusal is remembered"
        );
        store.process_message(make_bye_msg("s1@test", t1)?);
        assert!(
            store.get("s1@test").is_some(),
            "the older refusal is forgotten"
        );
        Ok(())
    }

    /// `only_methods_decide_per_dialog_on_the_starting_request`'s body.
    fn only_methods_decide_per_dialog_body() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        store.set_only_methods(vec!["invite".into()]);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);
        store.process_message(make_options_with_branch("opt-1@test", 1, "z9hG4bK-o1", t0)?);
        store.process_message(make_options_200_with_branch(
            "opt-1@test",
            1,
            "z9hG4bK-o1",
            t1,
        )?);
        store.process_message(make_invite_msg("call-1@test", t0)?);
        store.process_message(make_200_ok("call-1@test", t1)?);
        store.process_message(make_options_with_branch(
            "call-1@test",
            3,
            "z9hG4bK-o3",
            t1,
        )?);
        store.process_message(make_bye_msg("call-1@test", t1)?);
        // A message of the refused OPTIONS dialog, whatever its method.
        store.process_message(make_invite_msg("opt-1@test", t1)?);
        store.process_message(make_invite_msg("call-2@test", t1)?);
        assert!(store.get("opt-1@test").is_none(), "no OPTIONS dialog");
        assert_eq!(store.len(), 2, "only the INVITE dialogs are kept");
        assert_eq!(
            store.get("call-1@test").ok_or("call-1")?.messages.len(),
            4,
            "INVITE, 200, in-dialog OPTIONS, BYE"
        );
        assert_eq!(
            store.get("call-1@test").ok_or("call-1")?.number,
            1,
            "the first kept dialog is number 1"
        );
        assert_eq!(
            store.get("call-2@test").ok_or("call-2")?.number,
            2,
            "a dropped dialog takes no number"
        );
        assert_eq!(
            store.total_messages_dropped_by_method(),
            3,
            "OPTIONS, its 200, INVITE on it"
        );

        let mut both = DialogStore::new(100, false);
        both.set_only_methods(vec!["INVITE".into()]);
        both.set_drop_methods(vec!["Invite".into()]);
        both.process_message(make_invite_msg("call-1@test", t0)?);
        assert_eq!(both.len(), 0, "drop wins over only: nothing is kept");
        assert_eq!(
            both.total_messages_dropped_by_method(),
            1,
            "the one INVITE is counted as dropped"
        );
        Ok(())
    }

    /// INVITE followed by 200 OK yields one dialog in the InCall state
    /// with both messages stored.
    #[test]
    fn invite_and_200_creates_incall_dialog() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);

        store.process_message(make_invite_msg("call-1@test", t0)?);
        store.process_message(make_200_ok("call-1@test", t1)?);

        assert_eq!(store.len(), 1);
        let dialog = store.get("call-1@test").ok_or("dialog should exist")?;
        assert_eq!(*dialog.state(), DialogState::InCall);
        assert_eq!(dialog.messages.len(), 2);
        Ok(())
    }

    /// With rotate enabled, inserting past capacity evicts the oldest
    /// dialog to make room for the new one.
    #[test]
    fn max_dialogs_with_rotate_evicts_oldest() -> Result<(), TestError> {
        let mut store = DialogStore::new(2, true);
        let t0 = base_ts()?;

        store.process_message(make_invite_msg("call-1@test", t0)?);
        store.process_message(make_invite_msg("call-2@test", t0 + TimeDelta::seconds(1))?);

        assert_eq!(store.len(), 2);

        // Third dialog should evict "call-1@test"
        store.process_message(make_invite_msg("call-3@test", t0 + TimeDelta::seconds(2))?);

        assert_eq!(store.len(), 2);
        assert!(store.get("call-1@test").is_none());
        assert!(store.get("call-2@test").is_some());
        assert!(store.get("call-3@test").is_some());
        Ok(())
    }

    /// At large caps, eviction is batched (cap/100 at a time) so cap
    /// pressure costs one O(n) drain per ~1% of capacity instead of an
    /// O(n) shift per insert. After the 1001st insert into a 1000-cap
    /// store, a batch of 10 was evicted and the new dialog added.
    #[test]
    fn large_cap_eviction_is_batched() -> Result<(), TestError> {
        let mut store = DialogStore::new(1000, true);
        for i in 0..1001 {
            store.process_message(make_invite_msg(&format!("b-{i:04}@test"), base_ts()?)?);
            assert!(store.len() <= 1000, "cap is a hard upper bound");
        }
        assert_eq!(
            store.len(),
            991,
            "1001st insert evicts a batch of cap/100 = 10, then inserts"
        );
        assert!(store.get("b-0000@test").is_none(), "oldest evicted");
        assert!(store.get("b-1000@test").is_some(), "newest present");
        Ok(())
    }

    /// Batch eviction must preserve insertion-order iteration — the TUI
    /// call list's default sort IS store iteration order.
    #[test]
    fn batch_eviction_preserves_insertion_order() -> Result<(), TestError> {
        let mut store = DialogStore::new(200, true);
        for i in 0..500 {
            store.process_message(make_invite_msg(&format!("o-{i:04}@test"), base_ts()?)?);
        }
        let ids: Vec<&str> = store.iter().map(|d| d.call_id.as_str()).collect();
        assert!(!ids.is_empty());
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(
            ids, sorted,
            "iteration must remain in insertion order after batched evictions"
        );
        assert_eq!(*ids.last().ok_or("a last element")?, "o-0499@test");
        Ok(())
    }

    /// Without rotate, a new Call-ID arriving at capacity is silently
    /// dropped and existing dialogs are untouched.
    #[test]
    fn max_dialogs_without_rotate_drops_new() -> Result<(), TestError> {
        let mut store = DialogStore::new(2, false);
        let t0 = base_ts()?;

        store.process_message(make_invite_msg("call-1@test", t0)?);
        store.process_message(make_invite_msg("call-2@test", t0 + TimeDelta::seconds(1))?);

        // Third dialog should be dropped silently
        store.process_message(make_invite_msg("call-3@test", t0 + TimeDelta::seconds(2))?);

        assert_eq!(store.len(), 2);
        assert!(store.get("call-3@test").is_none());
        Ok(())
    }

    /// Build and parse an OPTIONS request with an explicit CSeq number and
    /// Via branch parameter (for transaction-identity tests).
    fn make_options_with_branch(
        call_id: &str,
        cseq: u32,
        branch: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "OPTIONS sip:ping@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}"),
                "From: <sip:mon@example.com>;tag=m1",
                "To: <sip:ping@example.com>",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: {cseq} OPTIONS"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse OPTIONS: {e:?}"))?)
    }

    /// Build and parse a 200 OK to OPTIONS with an explicit CSeq number
    /// and Via branch parameter.
    fn make_options_200_with_branch(
        call_id: &str,
        cseq: u32,
        branch: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}"),
                "From: <sip:mon@example.com>;tag=m1",
                "To: <sip:ping@example.com>;tag=u1",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: {cseq} OPTIONS"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse 200 OK: {e:?}"))?)
    }

    // RFC 3261 §17: transaction identity is the top Via branch. OPTIONS
    // keepalives that reuse Call-ID + CSeq but carry a fresh branch are new
    // transactions and must NOT be folded away as retransmissions.
    /// OPTIONS keepalives reusing Call-ID + CSeq but with fresh Via
    /// branches are distinct transactions, not retransmissions.
    #[test]
    fn same_cseq_new_branch_is_not_a_retransmission() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        for i in 0..3u32 {
            let ts = t0 + TimeDelta::seconds(30 * i64::from(i));
            store.process_message(make_options_with_branch(
                "keepalive@test",
                1,
                &format!("z9hG4bK.ka{i}"),
                ts,
            )?);
        }

        let dialog = store.get("keepalive@test").ok_or("dialog should exist")?;
        assert_eq!(dialog.messages.len(), 3, "all three keepalives stored");
        for (i, m) in dialog.messages.iter().enumerate() {
            assert!(
                !m.is_retransmission,
                "keepalive {i} wrongly flagged as retransmission"
            );
        }
        assert_eq!(dialog.timing.total_retransmits(), 0);
        Ok(())
    }

    /// A repeat of the same CSeq AND the same Via branch is flagged as a
    /// retransmission and counted in the timing stats.
    #[test]
    fn same_cseq_same_branch_is_a_retransmission() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        store.process_message(make_options_with_branch(
            "retx-branch@test",
            1,
            "z9hG4bK.same",
            t0,
        )?);
        store.process_message(make_options_with_branch(
            "retx-branch@test",
            1,
            "z9hG4bK.same",
            t0 + TimeDelta::milliseconds(500),
        )?);

        let dialog = store.get("retx-branch@test").ok_or("dialog should exist")?;
        assert_eq!(dialog.messages.len(), 2);
        assert!(!dialog.messages[0].is_retransmission);
        assert!(dialog.messages[1].is_retransmission);
        assert_eq!(dialog.timing.total_retransmits(), 1);
        Ok(())
    }

    /// Responses are also keyed by branch: 200 OKs from distinct
    /// transactions are new, while a repeated 200 OK (same branch) is a
    /// retransmission.
    #[test]
    fn response_retransmission_keyed_by_branch_too() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Two full keepalive transactions: each 200 OK carries its own branch.
        for i in 0..2u32 {
            let ts = t0 + TimeDelta::seconds(30 * i64::from(i));
            let branch = format!("z9hG4bK.tx{i}");
            store.process_message(make_options_with_branch(
                "resp-branch@test",
                1,
                &branch,
                ts,
            )?);
            store.process_message(make_options_200_with_branch(
                "resp-branch@test",
                1,
                &branch,
                ts + TimeDelta::milliseconds(20),
            )?);
        }
        let dialog = store.get("resp-branch@test").ok_or("dialog should exist")?;
        assert_eq!(dialog.messages.len(), 4);
        assert!(
            dialog.messages.iter().all(|m| !m.is_retransmission),
            "distinct transactions must not be flagged"
        );

        // A genuinely repeated 200 OK (same branch) IS a retransmission.
        store.process_message(make_options_200_with_branch(
            "resp-branch@test",
            1,
            "z9hG4bK.tx1",
            t0 + TimeDelta::seconds(31),
        )?);
        let dialog = store.get("resp-branch@test").ok_or("dialog should exist")?;
        assert!(dialog.messages[4].is_retransmission);
        Ok(())
    }

    // Adversarial branch values: none of these may panic, and behavior must be
    // deterministic. An empty `branch=` is treated as absent (CSeq fallback),
    // so two of them compare equal → retransmission.
    /// Adversarial branch values (backslashes, quotes, spaces, empty) are
    /// handled deterministically without panicking.
    #[test]
    fn adversarial_branch_values_are_handled() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        for (cid, branch) in [
            ("adv-backslash@test", r"z9hG4bK.a\b\\c"),
            ("adv-quote@test", "z9hG4bK.'\"quoted"),
            ("adv-space@test", "z9hG4bK.with stuff"),
        ] {
            store.process_message(make_options_with_branch(cid, 1, branch, t0)?);
            store.process_message(make_options_with_branch(
                cid,
                1,
                branch,
                t0 + TimeDelta::milliseconds(100),
            )?);
            let dialog = store.get(cid).ok_or("dialog should exist")?;
            assert!(
                dialog.messages[1].is_retransmission,
                "{cid}: identical odd branch must still detect retransmission"
            );
        }

        // Empty branch value → fallback identity (same as no branch at all).
        store.process_message(make_options_with_branch("adv-empty@test", 1, "", t0)?);
        store.process_message(make_options_with_branch(
            "adv-empty@test",
            1,
            "",
            t0 + TimeDelta::milliseconds(100),
        )?);
        let dialog = store.get("adv-empty@test").ok_or("dialog should exist")?;
        assert!(dialog.messages[1].is_retransmission);
        Ok(())
    }

    /// Retransmitted INVITEs are stored for ladder display but flagged,
    /// and only the repeats count as retransmissions.
    #[test]
    fn retransmission_stored_with_flag() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::milliseconds(500);
        let t2 = t0 + TimeDelta::milliseconds(1000);

        // Send INVITE three times (same CSeq)
        store.process_message(make_invite_msg("retrans@test", t0)?);
        store.process_message(make_invite_msg("retrans@test", t1)?);
        store.process_message(make_invite_msg("retrans@test", t2)?);

        let dialog = store.get("retrans@test").ok_or("dialog should exist")?;
        // All three INVITEs stored: original + 2 retransmissions
        assert_eq!(dialog.messages.len(), 3);
        // Retransmit count should be 2 (second and third are retransmissions)
        assert_eq!(dialog.timing.total_retransmits(), 2);
        // First message is NOT a retransmission
        assert!(!dialog.messages[0].is_retransmission);
        // Second and third ARE retransmissions
        assert!(dialog.messages[1].is_retransmission);
        assert!(dialog.messages[2].is_retransmission);
        Ok(())
    }

    /// A retransmitted INVITE after the 200 OK does not regress the
    /// dialog state from InCall.
    #[test]
    fn retransmissions_do_not_update_state() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);
        let t2 = t0 + TimeDelta::seconds(2);

        // INVITE, then 200 OK, then retransmitted INVITE
        store.process_message(make_invite_msg("state-test@test", t0)?);
        store.process_message(make_200_ok("state-test@test", t1)?);

        let dialog = store.get("state-test@test").ok_or("dialog should exist")?;
        assert_eq!(*dialog.state(), DialogState::InCall);

        // Now process a retransmitted INVITE (same CSeq)
        store.process_message(make_invite_msg("state-test@test", t2)?);

        let dialog = store.get("state-test@test").ok_or("dialog should exist")?;
        // State should still be InCall — the retransmission should not change it
        assert_eq!(*dialog.state(), DialogState::InCall);
        // Should have 3 messages now (original INVITE + 200 OK + retransmitted INVITE)
        assert_eq!(dialog.messages.len(), 3);
        assert!(dialog.messages[2].is_retransmission);
        Ok(())
    }

    /// A response to `call_id`'s INVITE, `status` from the fork tagged
    /// `to_tag`, on one Via branch, at `ts`.
    fn fork_response(
        call_id: &str,
        status: &str,
        to_tag: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            &format!("SIP/2.0 {status}"),
            &[
                "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-one",
                "From: <sip:alice@example.com>;tag=t1",
                &format!("To: <sip:bob@example.com>;tag={to_tag}"),
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse {status}: {e:?}"))?)
    }

    /// The `retransmit_counts` total of `call_id` in `store`.
    fn retransmits(store: &DialogStore, call_id: &str) -> Result<u32, TestError> {
        let d = store.get(call_id).ok_or("dialog should exist")?;
        Ok(d.timing.retransmit_counts.values().sum())
    }

    /// A 2xx from a second fork of the INVITE's transaction is another
    /// fork's answer, not a retransmission of the first (RFC 3261 section
    /// 13.2.2.4): the store passes it to the state machine, which records it.
    #[test]
    fn a_second_forks_2xx_is_not_a_retransmission() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let call = "fork-store@test";
        store.process_message(make_invite_msg(call, t0)?);
        store.process_message(fork_response(
            call,
            "200 OK",
            "fork-b",
            t0 + TimeDelta::seconds(1),
        )?);
        store.process_message(fork_response(
            call,
            "200 OK",
            "fork-a",
            t0 + TimeDelta::seconds(2),
        )?);
        let d = store.get(call).ok_or("dialog should exist")?;
        assert_eq!(
            d.forked_answers(),
            ["fork-a"],
            "the second fork's answer is recorded"
        );
        assert!(
            !d.messages[2].is_retransmission,
            "and not marked a retransmission"
        );
        assert_eq!(retransmits(&store, call)?, 0, "nothing was retransmitted");
        Ok(())
    }

    /// The same fork's 2xx sent again is a retransmission, counted once, and
    /// records no fork.
    #[test]
    fn the_same_forks_2xx_again_is_a_retransmission() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let call = "fork-retx@test";
        store.process_message(make_invite_msg(call, t0)?);
        store.process_message(fork_response(
            call,
            "200 OK",
            "fork-b",
            t0 + TimeDelta::seconds(1),
        )?);
        store.process_message(fork_response(
            call,
            "200 OK",
            "fork-b",
            t0 + TimeDelta::seconds(2),
        )?);
        let d = store.get(call).ok_or("dialog should exist")?;
        assert!(d.forked_answers().is_empty(), "{:?}", d.forked_answers());
        assert!(
            d.messages[2].is_retransmission,
            "the repeat is a retransmission"
        );
        assert_eq!(retransmits(&store, call)?, 1, "counted once");
        Ok(())
    }

    /// Provisional responses from two forks are two responses, not one sent
    /// twice; a `100 Trying` carries no `To` tag, and its repeat is still a
    /// retransmission.
    #[test]
    fn ringing_from_two_forks_is_not_a_retransmission() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let call = "fork-ring@test";
        store.process_message(make_invite_msg(call, t0)?);
        store.process_message(fork_response(call, "180 Ringing", "fork-a", t0)?);
        store.process_message(fork_response(call, "180 Ringing", "fork-b", t0)?);
        assert_eq!(retransmits(&store, call)?, 0, "two forks ringing");
        let raw = build_sip(
            "SIP/2.0 100 Trying",
            &[
                "Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-one",
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        for _ in 0..2 {
            let trying = parse_sip(
                &raw,
                t0,
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("should parse 100: {e:?}"))?;
            store.process_message(trying);
        }
        assert_eq!(retransmits(&store, call)?, 1, "the repeated 100 Trying");
        Ok(())
    }

    /// Messages with distinct Call-IDs create independent dialogs.
    #[test]
    fn multiple_dialogs_independent() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        store.process_message(make_invite_msg("call-a@test", t0)?);
        store.process_message(make_invite_msg("call-b@test", t0)?);
        store.process_message(make_invite_msg("call-c@test", t0)?);

        assert_eq!(store.len(), 3);
        assert!(store.get("call-a@test").is_some());
        assert!(store.get("call-b@test").is_some());
        assert!(store.get("call-c@test").is_some());
        Ok(())
    }

    /// INVITE → 200 OK → BYE through the store ends in Completed with all
    /// three messages stored.
    #[test]
    fn full_call_lifecycle() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        store.process_message(make_invite_msg("lifecycle@test", t0)?);
        store.process_message(make_200_ok("lifecycle@test", t0 + TimeDelta::seconds(2))?);
        store.process_message(make_bye_msg("lifecycle@test", t0 + TimeDelta::seconds(60))?);

        let dialog = store.get("lifecycle@test").ok_or("dialog should exist")?;
        assert_eq!(*dialog.state(), DialogState::Completed);
        assert_eq!(dialog.messages.len(), 3);
        Ok(())
    }

    /// active_dialog_count counts only dialogs in an active state and drops as
    /// calls complete, while len keeps counting completed ones.
    #[test]
    fn active_dialog_count_tracks_live_dialogs() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Two active calls
        store.process_message(make_invite_msg("active-1@test", t0)?);
        store.process_message(make_invite_msg("active-2@test", t0)?);

        assert_eq!(store.active_dialog_count(), 2);

        // Complete one
        store.process_message(make_200_ok("active-1@test", t0 + TimeDelta::seconds(1))?);
        store.process_message(make_bye_msg("active-1@test", t0 + TimeDelta::seconds(10))?);

        assert_eq!(store.active_dialog_count(), 1);
        assert_eq!(store.len(), 2);
        Ok(())
    }

    /// The two gauges are different numbers on a store that holds dialogs in
    /// non-InCall active states.
    ///
    /// This fixture is deliberately built so the two CANNOT coincide: one
    /// dialog is answered (InCall), one is still ringing, and one is a
    /// SUBSCRIBE that is active and is not a call at all. A fixture where the
    /// two happen to be equal would pass against a build that computed one of
    /// them twice, which is the obvious way to get this wrong.
    /// A call whose BYE was never seen stops being counted as up.
    ///
    /// Measured on a five-day harness: dialog_count 84351, stream_count 100,
    /// active_call_count 38509, with zero drops and zero undecodable frames.
    /// Nothing aged an InCall dialog out, so every call whose BYE went missing
    /// stayed "up" forever — and BYEs go missing routinely: UDP loss, a capture
    /// started mid-call, a restart, a tap that sees one direction, a caller that
    /// simply vanishes. The figure grew with UPTIME rather than tracking
    /// concurrency, which makes it useless for the alert its own docstring
    /// promises: "channels in use, a carrier's simultaneous-call limit".
    #[test]
    fn a_call_whose_bye_was_never_seen_stops_counting_as_up() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Answered long ago and never torn down — the accumulating case.
        store.process_message(make_invite_msg("stale@test", t0)?);
        store.process_message(make_200_ok("stale@test", t0 + TimeDelta::seconds(1))?);
        // Answered just now.
        let recent = t0 + TimeDelta::hours(9);
        store.process_message(make_invite_msg("fresh@test", recent)?);
        store.process_message(make_200_ok("fresh@test", recent + TimeDelta::seconds(1))?);

        let now = recent + TimeDelta::seconds(2);
        assert_eq!(
            store.active_call_count_at(now),
            1,
            "only the recently-active call is up; the nine-hour-silent one is \
             an unobserved BYE, not a channel in use"
        );
        Ok(())
    }

    /// The window is generous enough that a real call is not dropped early.
    ///
    /// Under-counting a long quiet call would be its own defect, so the cutoff
    /// is twice RFC 4028's default `Session-Expires` — any call using session
    /// timers refreshes well inside it.
    #[test]
    fn a_call_inside_the_idle_window_is_still_counted() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg("quiet@test", t0)?);
        store.process_message(make_200_ok("quiet@test", t0 + TimeDelta::seconds(1))?);

        let just_inside = t0 + DEFAULT_ACTIVE_IDLE_WINDOW - TimeDelta::seconds(60);
        assert_eq!(
            store.active_call_count_at(just_inside),
            1,
            "a call silent for less than the window is still up"
        );
        let just_outside = t0 + DEFAULT_ACTIVE_IDLE_WINDOW + TimeDelta::seconds(60);
        assert_eq!(
            store.active_call_count_at(just_outside),
            0,
            "past the window it is no longer evidence of a channel in use"
        );
        Ok(())
    }

    /// `active_dialog_count` has the identical flaw and the identical fix.
    #[test]
    fn active_dialog_count_also_ages_out() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg("stale@test", t0)?);
        store.process_message(make_200_ok("stale@test", t0 + TimeDelta::seconds(1))?);
        let now = t0 + DEFAULT_ACTIVE_IDLE_WINDOW + TimeDelta::hours(1);
        assert_eq!(
            store.active_dialog_count_at(now),
            0,
            "a dialog nobody has touched in hours is not an active dialog"
        );
        Ok(())
    }

    #[test]
    fn active_call_count_excludes_setup_and_subscriptions() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Answered: InCall. A call, and up.
        store.process_message(make_invite_msg("answered@test", t0)?);
        store.process_message(make_200_ok("answered@test", t0 + TimeDelta::seconds(1))?);

        // Offered but never answered: Trying. A call, not up.
        store.process_message(make_invite_msg("ringing@test", t0)?);

        // Presence: Active. Not a call at all, and it carries no media.
        store.process_message(make_subscribe_msg("presence@test", t0)?);
        store.process_message(make_subscribe_200_ok(
            "presence@test",
            t0 + TimeDelta::seconds(1),
        )?);

        assert_eq!(
            store.active_call_count(),
            1,
            "only the answered INVITE is a call that is up"
        );
        assert_eq!(
            store.active_dialog_count(),
            3,
            "all three are active dialogs: answered, ringing, and the subscription"
        );
        assert_ne!(
            store.active_call_count(),
            store.active_dialog_count(),
            "the two gauges must be distinct computations, not one number under two names"
        );
        assert!(
            store.active_call_count() <= store.active_dialog_count(),
            "InCall is a subset of the six active states"
        );
        Ok(())
    }

    /// A message without a Call-ID header is silently dropped and creates
    /// no dialog.
    #[test]
    fn message_without_call_id_is_dropped() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);

        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = parse_sip(
            &raw,
            base_ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        store.process_message(msg);
        assert_eq!(store.len(), 0);
        Ok(())
    }

    /// A freshly created store is empty with zero total and active counts.
    #[test]
    fn is_empty_on_new_store() -> Result<(), TestError> {
        let store = DialogStore::new(100, false);
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store.active_dialog_count(), 0);
        assert_eq!(store.active_call_count(), 0);
        Ok(())
    }

    /// iter yields every tracked dialog exactly once.
    #[test]
    fn iter_returns_all_dialogs() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        store.process_message(make_invite_msg("iter-1@test", t0)?);
        store.process_message(make_invite_msg("iter-2@test", t0)?);

        let call_ids: Vec<&str> = store.iter().map(|d| d.call_id.as_str()).collect();
        assert_eq!(call_ids.len(), 2);
        assert!(call_ids.contains(&"iter-1@test"));
        assert!(call_ids.contains(&"iter-2@test"));
        Ok(())
    }

    /// Timing measurements (setup time here) are populated when messages
    /// flow through the store's processing path.
    #[test]
    fn timing_populated_through_store() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::milliseconds(1500);

        store.process_message(make_invite_msg("timed@test", t0)?);
        store.process_message(make_200_ok("timed@test", t1)?);

        let dialog = store.get("timed@test").ok_or("dialog should exist")?;
        assert_eq!(dialog.timing.setup_ms(), Some(1500));
        Ok(())
    }

    /// Responses with the same CSeq but different status codes (100 then
    /// 180) are distinct messages, not retransmissions.
    #[test]
    fn different_response_codes_not_retransmission() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::milliseconds(100);
        let t2 = t0 + TimeDelta::milliseconds(500);

        store.process_message(make_invite_msg("multi-resp@test", t0)?);

        // 100 Trying
        let trying = {
            let raw = build_sip(
                "SIP/2.0 100 Trying",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    "Call-ID: multi-resp@test",
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            parse_sip(
                &raw,
                t1,
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("should parse: {e:?}"))?
        };
        store.process_message(trying);

        // 180 Ringing (different status code, same CSeq — NOT a retransmission)
        let ringing = {
            let raw = build_sip(
                "SIP/2.0 180 Ringing",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=t2",
                    "Call-ID: multi-resp@test",
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            parse_sip(
                &raw,
                t2,
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("should parse: {e:?}"))?
        };
        store.process_message(ringing);

        let dialog = store.get("multi-resp@test").ok_or("dialog should exist")?;
        assert_eq!(dialog.messages.len(), 3); // INVITE + 100 + 180
        assert_eq!(dialog.timing.total_retransmits(), 0);
        Ok(())
    }

    /// The hop a test leg is sent on: an `@access` leg from the caller to the
    /// SBC, any other leg from the SBC to the callee.
    ///
    /// A B2BUA's two legs are two hops. Two overlapping legs with one origin on
    /// one hop are what reuse of the origin looks like, which
    /// `crate::sip::sdp_origin` refuses to call one session.
    fn origin_leg_hop(call_id: &str) -> (IpAddr, IpAddr) {
        if call_id.ends_with("@access") {
            (ip(192, 0, 2, 1), ip(192, 0, 2, 10))
        } else {
            (ip(192, 0, 2, 10), ip(198, 51, 100, 30))
        }
    }

    /// Build an INVITE carrying an SDP body with the given `o=` line, sent on
    /// [`origin_leg_hop`].
    fn make_invite_with_origin(
        call_id: &str,
        origin: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let sdp = format!(
            "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\n\
             m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        );
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{call_id}"),
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Type: application/sdp",
                &format!("Content-Length: {}", sdp.len()),
            ],
            sdp.as_bytes(),
        );
        let (src, dst) = origin_leg_hop(call_id);
        Ok(
            parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("should parse INVITE: {e:?}"))?,
        )
    }

    /// A passthrough SBC rewrote the Call-ID and the Via branch but forwarded
    /// the SDP body untouched, so the RFC 8866 origin tuple still crosses.
    #[test]
    fn the_sdp_origin_tuple_correlates_legs_a_passthrough_sbc_rewrote() -> Result<(), TestError> {
        const ORIGIN: &str = "alice 2890844526 2890842807 IN IP4 198.51.100.7";
        let ts = Utc::now();
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_with_origin("leg-a@access", ORIGIN, ts)?);
        // Same session, later sess-version — the SBC re-anchored nothing, but
        // a re-INVITE bumped the version. The tuple excludes it on purpose.
        store.process_message(make_invite_with_origin(
            "leg-b@core",
            "alice 2890844526 2890842999 IN IP4 198.51.100.7",
            ts,
        )?);

        let found = store.find_correlated_scored("leg-a@access");
        let hit = found
            .iter()
            .find(|r| r.reason == CorrelationReason::SdpOrigin)
            .ok_or("the origin tuple must correlate the legs")?;
        assert_eq!(hit.dialog.call_id, "leg-b@core");
        assert_eq!(hit.score, 90);
        Ok(())
    }

    /// [`make_invite_with_origin`] with the SDP carried as `content_type` and
    /// `body_of(sdp)`, for the multipart and the mistyped cases, sent on
    /// [`origin_leg_hop`].
    fn make_invite_with_origin_as(
        call_id: &str,
        origin: &str,
        content_type: Option<&str>,
        body_of: impl Fn(&str) -> Vec<u8>,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let sdp = format!(
            "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\n\
             m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        );
        let body = body_of(&sdp);
        let via = format!("Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK{call_id}");
        let cid = format!("Call-ID: {call_id}");
        let ct = content_type.map(|ct| format!("Content-Type: {ct}"));
        let len = format!("Content-Length: {}", body.len());
        let mut headers = vec![
            via.as_str(),
            "From: <sip:alice@example.com>;tag=t1",
            "To: <sip:bob@example.com>",
            cid.as_str(),
            "CSeq: 1 INVITE",
        ];
        if let Some(ct) = ct.as_deref() {
            headers.push(ct);
        }
        headers.push(&len);
        let raw = build_sip("INVITE sip:bob@example.com SIP/2.0", &headers, &body);
        let (src, dst) = origin_leg_hop(call_id);
        Ok(
            parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("should parse INVITE: {e:?}"))?,
        )
    }

    /// A SIP-I body: the SDP, then a binary ISUP part
    /// ([RFC 3204 section 4.1](https://www.rfc-editor.org/rfc/rfc3204.html#section-4.1)).
    fn sip_i_body(sdp: &str) -> Vec<u8> {
        let mut b = format!("--B\r\nContent-Type: application/sdp\r\n\r\n{sdp}\r\n").into_bytes();
        b.extend_from_slice(b"--B\r\nContent-Type: application/ISUP; version=itu-t\r\n\r\n");
        b.extend_from_slice(&[0x01, 0x00, 0xff, 0xc3, 0x28]);
        b.extend_from_slice(b"\r\n--B--\r\n");
        b
    }

    /// Two SIP-I legs whose multipart offers carry one SDP origin tuple
    /// correlate by it, as two `application/sdp` legs do: the origin is read
    /// from the message's SDP by the rule `SipMessage::sdp` keeps.
    #[test]
    fn the_sdp_origin_tuple_correlates_sip_i_legs() -> Result<(), TestError> {
        const ORIGIN: &str = "gw 2890844526 2890842807 IN IP4 198.51.100.7";
        let ts = Utc::now();
        let mut store = DialogStore::new(100, false);
        for leg in ["sip-i-a@access", "sip-i-b@core"] {
            store.process_message(make_invite_with_origin_as(
                leg,
                ORIGIN,
                Some("multipart/mixed; boundary=B"),
                sip_i_body,
                ts,
            )?);
        }
        let found = store.find_correlated_scored("sip-i-a@access");
        let hit = found
            .iter()
            .find(|r| r.reason == CorrelationReason::SdpOrigin)
            .ok_or("the origin tuple in the multipart SDP must correlate the legs")?;
        assert_eq!(
            hit.dialog.call_id, "sip-i-b@core",
            "the SDP origin in the multipart body must point at the B leg"
        );
        assert_eq!(hit.score, 90, "an SDP origin match scores 90");
        Ok(())
    }

    /// An SDP body with no `Content-Type` still correlates, as it did and as
    /// `SipMessage::sdp` reads it; one declared as another type is that type
    /// and does not ([RFC 3261 section 20.15](https://www.rfc-editor.org/rfc/rfc3261.html#section-20.15)
    /// requires the header on a body).
    #[test]
    fn the_origin_is_read_from_the_bodies_sdp_reads_and_no_others() -> Result<(), TestError> {
        const ORIGIN: &str = "gw 2890844526 2890842807 IN IP4 198.51.100.7";
        let plain = |sdp: &str| sdp.as_bytes().to_vec();
        for (ct, correlates) in [(None, true), (Some("text/plain"), false)] {
            let ts = Utc::now();
            let mut store = DialogStore::new(100, false);
            store.process_message(make_invite_with_origin("typed@access", ORIGIN, ts)?);
            store.process_message(make_invite_with_origin_as(
                "other@core",
                ORIGIN,
                ct,
                plain,
                ts,
            )?);
            let by_origin = store
                .find_correlated_scored("typed@access")
                .iter()
                .any(|r| r.reason == CorrelationReason::SdpOrigin);
            assert_eq!(by_origin, correlates, "the other leg's body typed {ct:?}");
        }
        Ok(())
    }

    /// THE fabrication guard at store level: a shared `sess-id` from two
    /// different originators must NOT correlate. RFC 8866 recommends deriving
    /// it from a timestamp, so this collision is ordinary, not contrived.
    #[test]
    fn a_shared_sess_id_from_different_originators_does_not_correlate() -> Result<(), TestError> {
        let ts = Utc::now();
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_with_origin(
            "call-1@access",
            "alice 2890844526 2890842807 IN IP4 198.51.100.7",
            ts,
        )?);
        store.process_message(make_invite_with_origin(
            "call-2@access",
            "bob 2890844526 2890842807 IN IP4 203.0.113.9",
            ts,
        )?);
        assert!(
            store
                .find_correlated_scored("call-1@access")
                .iter()
                .all(|r| r.reason != CorrelationReason::SdpOrigin),
            "same sess-id, different originator — the tuple must keep them apart"
        );
        Ok(())
    }

    /// Build an INVITE carrying an RFC 7989 `Session-ID`.
    fn make_invite_with_session_id(
        call_id: &str,
        session_id: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                &format!("Session-ID: {session_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse INVITE: {e:?}"))?)
    }

    /// The case the whole feature exists for: an SBC rewrote the Call-ID, so
    /// nothing else ties the legs together, and the two `Session-ID` values are
    /// DIFFERENT STRINGS because the halves swap perspective across a B2BUA.
    #[test]
    fn session_id_correlates_two_legs_across_a_b2bua_that_rewrote_the_call_id()
    -> Result<(), TestError> {
        const A: &str = "ab30317f1a784dc48ff824d0d3715d86";
        const B: &str = "47755a9de7794ba387653f2099600ef2";
        let ts = Utc::now();
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_with_session_id(
            "leg-a@access",
            &format!("{A};remote={B}"),
            ts,
        )?);
        store.process_message(make_invite_with_session_id(
            "leg-b@core",
            &format!("{B};remote={A}"),
            ts,
        )?);

        let found = store.find_correlated_scored("leg-a@access");
        assert_eq!(found.len(), 1, "the far leg must be found");
        assert_eq!(found[0].dialog.call_id, "leg-b@core");
        assert_eq!(found[0].score, 100);
        assert_eq!(
            found[0].reason,
            CorrelationReason::SessionId,
            "and attributed to the standard, not to a timing guess"
        );
        Ok(())
    }

    /// Mutation guard for the test above: unrelated sessions must NOT
    /// correlate, or `same_session_as` returning true would pass both.
    #[test]
    fn different_session_ids_do_not_correlate() -> Result<(), TestError> {
        let ts = Utc::now();
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_with_session_id(
            "leg-a@access",
            "ab30317f1a784dc48ff824d0d3715d86;remote=47755a9de7794ba387653f2099600ef2",
            ts,
        )?);
        store.process_message(make_invite_with_session_id(
            "unrelated@core",
            "11111111111111111111111111111111;remote=22222222222222222222222222222222",
            ts,
        )?);
        assert!(
            store
                .find_correlated_scored("leg-a@access")
                .iter()
                .all(|r| r.reason != CorrelationReason::SessionId)
        );
        Ok(())
    }

    /// A shared `nil` half must not tie together every call still being set up.
    #[test]
    fn a_shared_nil_half_does_not_correlate_unrelated_setups() -> Result<(), TestError> {
        const NIL: &str = "00000000000000000000000000000000";
        let ts = Utc::now();
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_with_session_id(
            "setup-1@access",
            &format!("ab30317f1a784dc48ff824d0d3715d86;remote={NIL}"),
            ts,
        )?);
        store.process_message(make_invite_with_session_id(
            "setup-2@access",
            &format!("47755a9de7794ba387653f2099600ef2;remote={NIL}"),
            ts,
        )?);
        assert!(
            store
                .find_correlated_scored("setup-1@access")
                .iter()
                .all(|r| r.reason != CorrelationReason::SessionId),
            "nil is absence; two calls both saying 'unknown' are not one call"
        );
        Ok(())
    }

    // ── RFC 7315 P-Charging-Vector correlation ───────────────────────────
    //
    // EVERY fixture below is SYNTHETIC and has to be: `P-Charging-Vector`
    // appears in no capture this repository holds or can reach, so there is
    // nothing to derive one from. Addresses come from RFC 5737's documentation
    // ranges and names from RFC 2606's. RFC 7315 §4.6.2.3's own example icid
    // is NOT copied — it embeds 192.0.6.8, which is not a documentation
    // address.
    //
    // The positive tests below DENY EVERY OTHER STRATEGY, because
    // `find_correlated_scored` answers from seven of them and a test that
    // asserts "something correlated" passes without any charging-vector code
    // at all. Denials, one per strategy:
    //
    //   session_id       no `Session-ID` header on either leg
    //   x_call_id        no `X-Call-ID`, and no configured alternative
    //   sdp_origin       no body at all, so no origin tuple
    //   via_branch       distinct branch parameters
    //   timing_heuristic disjoint endpoint IPs AND created_at more than 2 s
    //                    apart — both, since either alone leaves the other
    //                    free to match
    //
    // With all of those denied the assertion can be the strong one: EXACTLY
    // one result, with the expected reason and score, or none at all.

    /// One leg of an isolated pair: distinct branch, distinct endpoints, no
    /// body, no correlation header, and a caller-chosen instant.
    ///
    /// `vectors` may be empty, which yields an INVITE with no
    /// `P-Charging-Vector` at all — the fall-through case a helper that always
    /// writes one cannot express.
    fn make_isolated_invite(
        call_id: &str,
        vectors: &[&str],
        src: IpAddr,
        dst: IpAddr,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let mut headers = vec![
            format!("Via: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK{call_id}"),
            "From: <sip:alice@example.com>;tag=t1".to_string(),
            "To: <sip:bob@example.net>".to_string(),
            format!("Call-ID: {call_id}"),
            "CSeq: 1 INVITE".to_string(),
            "Content-Length: 0".to_string(),
        ];
        headers.extend(vectors.iter().map(|v| format!("P-Charging-Vector: {v}")));
        let borrowed: Vec<&str> = headers.iter().map(String::as_str).collect();
        let raw = build_sip("INVITE sip:bob@example.net SIP/2.0", &borrowed, b"");
        Ok(
            parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("should parse INVITE with P-Charging-Vector: {e:?}"))?,
        )
    }

    /// A store holding two isolated legs, `leg-a@access` and `leg-b@core`.
    ///
    /// The two are three seconds apart on disjoint endpoint pairs, so the
    /// timing heuristic cannot answer for the strategy under test.
    fn isolated_pair(a_vectors: &[&str], b_vectors: &[&str]) -> Result<DialogStore, TestError> {
        let mut store = DialogStore::new(100, false);
        store.process_message(make_isolated_invite(
            "leg-a@access",
            a_vectors,
            ip(192, 0, 2, 1),
            ip(192, 0, 2, 2),
            base_ts()?,
        )?);
        store.process_message(make_isolated_invite(
            "leg-b@core",
            b_vectors,
            ip(198, 51, 100, 1),
            ip(198, 51, 100, 2),
            base_ts()? + TimeDelta::seconds(3),
        )?);
        Ok(store)
    }

    /// The isolation itself, asserted rather than assumed: two legs carrying no
    /// charging vector correlate on NOTHING.
    ///
    /// Without this, every "expect exactly one result" below could be passing
    /// because some other strategy was quietly answering, and nobody would
    /// know which. This is the fixture's own proof of denial.
    #[test]
    fn the_isolated_pair_correlates_on_nothing_at_all() -> Result<(), TestError> {
        assert!(
            isolated_pair(&[], &[])?
                .find_correlated_scored("leg-a@access")
                .is_empty(),
            "the fixture must deny all seven strategies, or the icid tests below \
             prove nothing about the icid"
        );
        Ok(())
    }

    /// The B2BUA case, in the parameter [RFC 7315 section 4.6.4.1](https://www.rfc-editor.org/rfc/rfc7315.html#section-4.6.4.1) provides for it: the
    /// new leg's `related-icid` names the original dialog's `icid-value`.
    #[test]
    fn related_icid_correlates_the_leg_it_points_at() -> Result<(), TestError> {
        const A_ICID: &str = "P-CSCF1.example.net-1718452800-0001";
        const B_ICID: &str = "SBC1.example.net-1718452800-0002";
        let store = isolated_pair(
            &[&format!("icid-value={A_ICID}")],
            &[&format!(
                "icid-value={B_ICID};related-icid={A_ICID};related-icid-generated-at=192.0.2.1"
            )],
        )?;
        let found = store.find_correlated_scored("leg-a@access");
        assert_eq!(found.len(), 1, "exactly one leg, from exactly one strategy");
        assert_eq!(found[0].dialog.call_id, "leg-b@core");
        assert_eq!(
            found[0].reason,
            CorrelationReason::ChargingVectorRelatedIcid
        );
        assert_eq!(found[0].score, 95);
        Ok(())
    }

    /// The pointer is one-way, so the query must work from the leg that does
    /// NOT carry it. Asking from the far end is the ordinary case: an operator
    /// starts from whichever Call-ID the complaint named.
    #[test]
    fn related_icid_correlates_in_both_query_directions() -> Result<(), TestError> {
        const A_ICID: &str = "P-CSCF1.example.net-1718452800-0001";
        let store = isolated_pair(
            &[&format!("icid-value={A_ICID}")],
            &[&format!(
                "icid-value=SBC1.example.net-1718452800-0002;related-icid={A_ICID}"
            )],
        )?;
        let from_b = store.find_correlated_scored("leg-b@core");
        assert_eq!(from_b.len(), 1);
        assert_eq!(from_b[0].dialog.call_id, "leg-a@access");
        assert_eq!(
            from_b[0].reason,
            CorrelationReason::ChargingVectorRelatedIcid
        );
        Ok(())
    }

    /// Plain `icid-value` equality: an intermediary carried a per-dialog
    /// identifier onto a second dialog. A different claim from `related-icid`
    /// and a different score, which is why the two reasons are separate.
    #[test]
    fn a_shared_icid_value_correlates_at_a_lower_score_than_related_icid() -> Result<(), TestError>
    {
        const ICID: &str = "P-CSCF1.example.net-1718452800-0001";
        let store = isolated_pair(
            &[&format!("icid-value={ICID};icid-generated-at=192.0.2.1")],
            &[&format!("orig-ioi=home1.example.net;icid-value=\"{ICID}\"")],
        )?;
        let found = store.find_correlated_scored("leg-a@access");
        assert_eq!(found.len(), 1, "exactly one leg, from exactly one strategy");
        assert_eq!(found[0].dialog.call_id, "leg-b@core");
        assert_eq!(found[0].reason, CorrelationReason::ChargingVectorIcid);
        assert_eq!(
            found[0].score, 85,
            "below sdp_origin's 90 and above via_branch's 80"
        );
        Ok(())
    }

    /// THE negative control, and the one that catches the likeliest bug:
    /// matching on the header's PRESENCE rather than on its value. Identical
    /// to the two positives except for ONE CHARACTER.
    ///
    /// Expect NOTHING — not a lower score, not a timing fallback. The pair is
    /// isolated, so anything at all here is the charging-vector code answering
    /// when it should be silent.
    #[test]
    fn icids_differing_by_one_character_correlate_on_nothing() -> Result<(), TestError> {
        let store = isolated_pair(
            &["icid-value=P-CSCF1.example.net-1718452800-0001"],
            &["icid-value=P-CSCF1.example.net-1718452800-0002"],
        )?;
        assert!(
            store.find_correlated_scored("leg-a@access").is_empty(),
            "one character apart is a different identifier"
        );
        Ok(())
    }

    /// The same control for `related-icid`: a pointer that names something
    /// else, off by one character, points at nothing here.
    #[test]
    fn a_related_icid_off_by_one_character_correlates_on_nothing() -> Result<(), TestError> {
        let store = isolated_pair(
            &["icid-value=P-CSCF1.example.net-1718452800-0001"],
            &["icid-value=SBC1.example.net-1718452800-0002;\
               related-icid=P-CSCF1.example.net-1718452800-0009"],
        )?;
        assert!(
            store.find_correlated_scored("leg-a@access").is_empty(),
            "a related-icid naming a different dialog is not a link to this one"
        );
        Ok(())
    }

    /// Parameter isolation: two legs whose `icid-value` differs but whose
    /// `icid-generated-at` is identical — the NORMAL case, one proxy
    /// generating both.
    ///
    /// An implementation that compared whole header values, or fell back to
    /// the generating address, would correlate every call that proxy touched.
    /// The address is also the one parameter that must never be surfaced.
    #[test]
    fn a_shared_generating_address_does_not_correlate() -> Result<(), TestError> {
        let store = isolated_pair(
            &["icid-value=P-CSCF1.example.net-1718452800-0001;icid-generated-at=192.0.2.1"],
            &["icid-value=P-CSCF1.example.net-1718452800-0002;icid-generated-at=192.0.2.1"],
        )?;
        assert!(
            store.find_correlated_scored("leg-a@access").is_empty(),
            "one proxy generated both; that is not one call"
        );
        Ok(())
    }

    /// An `icid-value` that is present but empty is absence, and two legs
    /// emitting it must not be joined by it.
    #[test]
    fn an_empty_icid_value_does_not_correlate() -> Result<(), TestError> {
        let store = isolated_pair(
            &["icid-value=;icid-generated-at=192.0.2.1"],
            &["icid-value=\"\";icid-generated-at=192.0.2.2"],
        )?;
        assert!(
            store.find_correlated_scored("leg-a@access").is_empty(),
            "an empty charging identifier is not a charging identifier"
        );
        Ok(())
    }

    /// End to end, through the store, of the attack the parser refuses: the
    /// text `icid-value=<the other leg's id>` sitting between two `;` inside a
    /// quoted `orig-ioi`. A substring scan — or any splitter that does not
    /// track quotes — correlates these and reports `identifier_match: true`
    /// for text the far end chose.
    #[test]
    fn a_decoy_icid_inside_another_parameter_does_not_correlate() -> Result<(), TestError> {
        const ICID: &str = "P-CSCF1.example.net-1718452800-0001";
        let store = isolated_pair(
            &[&format!("icid-value={ICID}")],
            &[&format!("orig-ioi=\"x;icid-value={ICID};y\"")],
        )?;
        assert!(
            store.find_correlated_scored("leg-a@access").is_empty(),
            "the identifier is the parameter, not the text anywhere in the header"
        );
        Ok(())
    }

    /// The header can arrive more than once — it has no comma-separated list
    /// form, so a second node that inserts its own inserts a whole header line.
    /// Every one of them is read.
    #[test]
    fn a_repeated_charging_vector_header_is_read_in_full() -> Result<(), TestError> {
        const ICID: &str = "IBCF1.example.net-1718452800-0009";
        let store = isolated_pair(
            &[
                "icid-value=P-CSCF1.example.net-1718452800-0001",
                &format!("icid-value={ICID}"),
            ],
            &[&format!("icid-value={ICID}")],
        )?;
        let found = store.find_correlated_scored("leg-a@access");
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].reason,
            CorrelationReason::ChargingVectorIcid,
            "the second header carried the match and must not be ignored"
        );
        Ok(())
    }

    /// A leg with NO `P-Charging-Vector` falls through to the strategies that
    /// do apply, rather than matching on an absent value.
    ///
    /// Deliberately NOT the isolated fixture: these two legs share endpoints
    /// and an instant, so the timing heuristic is available and the assertion
    /// is that it — and not a charging-vector strategy — is what answers.
    #[test]
    fn a_leg_with_no_charging_vector_falls_through_to_the_other_strategies() -> Result<(), TestError>
    {
        let ts = base_ts()?;
        let mut store = DialogStore::new(100, false);
        store.process_message(make_isolated_invite(
            "leg-a@access",
            &[],
            ip(192, 0, 2, 1),
            ip(192, 0, 2, 2),
            ts,
        )?);
        store.process_message(make_isolated_invite(
            "leg-b@core",
            &[],
            ip(192, 0, 2, 1),
            ip(192, 0, 2, 3),
            ts,
        )?);
        let found = store.find_correlated_scored("leg-a@access");
        assert_eq!(
            found
                .iter()
                .map(|r| r.reason.clone())
                .collect::<Vec<_>>()
                .as_slice(),
            [CorrelationReason::TimingHeuristic],
            "absence is not an identifier, and the leg must still be found by \
             the strategy that does apply"
        );
        Ok(())
    }

    fn make_invite_with_x_call_id(
        call_id: &str,
        x_call_id: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                &format!("X-Call-ID: {x_call_id}"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse INVITE with X-Call-ID: {e:?}"))?)
    }

    /// Build an INVITE carrying an arbitrary correlation header.
    fn make_invite_with_header(
        call_id: &str,
        header_name: &str,
        header_value: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                &format!("{header_name}: {header_value}"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse INVITE with custom header: {e:?}"))?)
    }

    /// A custom correlation header configured via with_xcid_headers
    /// (X-CID) correlates the B-leg that points back through it.
    #[test]
    fn xcid_custom_header_correlates() -> Result<(), TestError> {
        // With a custom correlation header configured, a B-leg pointing back via
        // that header (X-CID here, not X-Call-ID) must correlate.
        let mut store = DialogStore::new(100, false).with_xcid_headers(vec!["X-CID".to_string()]);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg("a-leg@test", t0)?);
        store.process_message(make_invite_with_header(
            "b-leg@test",
            "X-CID",
            "a-leg@test",
            t0 + TimeDelta::seconds(30),
        )?);
        let correlated = store.find_correlated("a-leg@test");
        assert_eq!(correlated.len(), 1);
        assert_eq!(correlated[0].call_id, "b-leg@test");
        Ok(())
    }

    /// A header outside the configured correlation list (X-CID where only
    /// X-Call-ID is configured) does not correlate.
    #[test]
    fn xcid_header_not_in_configured_list_is_ignored() -> Result<(), TestError> {
        // With X-Call-ID configured, a B-leg carrying only X-CID (30s
        // later, so the timing heuristic can't match) must NOT correlate.
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg("a-leg@test", t0)?);
        store.process_message(make_invite_with_header(
            "b-leg@test",
            "X-CID",
            "a-leg@test",
            t0 + TimeDelta::seconds(30),
        )?);
        assert!(
            store.find_correlated("a-leg@test").is_empty(),
            "X-CID must not correlate when only X-Call-ID is configured"
        );
        Ok(())
    }

    /// No correlation header is configured by default (RFC 6648).
    ///
    /// `X-Call-ID` used to be the built-in default, so sipnab followed a
    /// vendor-prefixed header nobody had asked it to follow. RFC 6648 section
    /// 3 says a tool should not choose such a name, and the identifier that
    /// crosses a B2BUA by design is RFC 7989 `Session-ID`, which correlation
    /// strategy 0 already reads. An operator whose estate stamps `X-Call-ID`
    /// says so in `[sip] xcid_headers`.
    #[test]
    fn no_correlation_header_is_configured_by_default() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg("a-leg@test", t0)?);
        // 30 s apart, so the timing heuristic cannot match either.
        store.process_message(make_invite_with_x_call_id(
            "b-leg@test",
            "a-leg@test",
            t0 + TimeDelta::seconds(30),
        )?);
        assert!(
            store.find_correlated("a-leg@test").is_empty(),
            "X-Call-ID must not correlate unless the operator configured it"
        );
        Ok(())
    }

    /// An empty override means no correlation header, not the old default.
    ///
    /// `with_xcid_headers(vec![])` used to be ignored, so a configuration that
    /// deliberately turned the header off got `["X-Call-ID"]` back.
    #[test]
    fn with_xcid_headers_empty_clears_the_list() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false)
            .with_xcid_headers(vec!["X-Call-ID".to_string()])
            .with_xcid_headers(vec![]);
        let t0 = base_ts()?;
        store.process_message(make_invite_msg("a-leg@test", t0)?);
        store.process_message(make_invite_with_x_call_id(
            "b-leg@test",
            "a-leg@test",
            t0 + TimeDelta::seconds(30),
        )?);
        assert!(
            store.find_correlated("a-leg@test").is_empty(),
            "an empty list must clear the headers, not restore a default"
        );
        Ok(())
    }

    /// X-Call-ID correlation works in both directions: A-leg finds B-leg
    /// and B-leg finds A-leg.
    #[test]
    fn find_correlated_via_x_call_id() -> Result<(), TestError> {
        let mut store =
            DialogStore::new(100, false).with_xcid_headers(vec!["X-Call-ID".to_string()]);
        let t0 = base_ts()?;

        // A-leg: normal INVITE
        store.process_message(make_invite_msg("a-leg@test", t0)?);

        // B-leg: INVITE with X-Call-ID pointing to A-leg
        store.process_message(make_invite_with_x_call_id(
            "b-leg@test",
            "a-leg@test",
            t0 + TimeDelta::seconds(1),
        )?);

        // A-leg should find B-leg as correlated
        let correlated = store.find_correlated("a-leg@test");
        assert_eq!(correlated.len(), 1);
        assert_eq!(correlated[0].call_id, "b-leg@test");

        // B-leg should also find A-leg as correlated
        let correlated = store.find_correlated("b-leg@test");
        assert_eq!(correlated.len(), 1);
        assert_eq!(correlated[0].call_id, "a-leg@test");
        Ok(())
    }

    /// Unrelated dialogs (no shared headers/branches, created more than
    /// 2 s apart) do not correlate.
    #[test]
    fn find_correlated_returns_empty_for_unlinked() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Use timestamps > 2s apart so the timing heuristic doesn't match
        store.process_message(make_invite_msg("standalone@test", t0)?);
        store.process_message(make_invite_msg("another@test", t0 + TimeDelta::seconds(5))?);

        assert!(store.find_correlated("standalone@test").is_empty());
        assert!(store.find_correlated("another@test").is_empty());
        Ok(())
    }

    /// find_correlated for a Call-ID not in the store returns empty.
    #[test]
    fn find_correlated_unknown_call_id_returns_empty() -> Result<(), TestError> {
        let store = DialogStore::new(100, false);
        assert!(store.find_correlated("nonexistent@test").is_empty());
        Ok(())
    }

    /// Legs whose X-Call-ID headers point at each other correlate without
    /// duplicate results.
    #[test]
    fn find_correlated_bidirectional_x_call_id() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Both legs have X-Call-ID pointing to each other
        store.process_message(make_invite_with_x_call_id("leg-1@test", "leg-2@test", t0)?);
        store.process_message(make_invite_with_x_call_id(
            "leg-2@test",
            "leg-1@test",
            t0 + TimeDelta::seconds(1),
        )?);

        let correlated = store.find_correlated("leg-1@test");
        assert_eq!(correlated.len(), 1);
        assert_eq!(correlated[0].call_id, "leg-2@test");
        Ok(())
    }

    // ── Step 4: Scored correlation tests ────────────────────────────────

    /// An X-Call-ID match scores 100 with the XCallId reason.
    #[test]
    fn scored_x_call_id_returns_100() -> Result<(), TestError> {
        let mut store =
            DialogStore::new(100, false).with_xcid_headers(vec!["X-Call-ID".to_string()]);
        let t0 = base_ts()?;

        store.process_message(make_invite_msg("scored-a@test", t0)?);
        store.process_message(make_invite_with_x_call_id(
            "scored-b@test",
            "scored-a@test",
            t0 + TimeDelta::seconds(1),
        )?);

        let results = store.find_correlated_scored("scored-a@test");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].dialog.call_id, "scored-b@test");
        assert_eq!(results[0].score, 100);
        assert_eq!(results[0].reason, CorrelationReason::XCallId);
        Ok(())
    }

    /// Build an INVITE with a Via header containing a specific branch parameter.
    fn make_invite_with_via_branch(
        call_id: &str,
        branch: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                &format!("Via: SIP/2.0/UDP 10.0.0.1:5060;branch={branch}"),
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse INVITE with Via branch: {e:?}"))?)
    }

    /// A shared Via branch on the INVITEs scores 80 with the ViaBranch
    /// reason.
    #[test]
    fn scored_via_branch_returns_80() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        store.process_message(make_invite_with_via_branch(
            "via-a@test",
            "z9hG4bK-shared-branch",
            t0,
        )?);
        store.process_message(make_invite_with_via_branch(
            "via-b@test",
            "z9hG4bK-shared-branch",
            t0 + TimeDelta::seconds(1),
        )?);

        let results = store.find_correlated_scored("via-a@test");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].dialog.call_id, "via-b@test");
        assert_eq!(results[0].score, 80);
        assert_eq!(results[0].reason, CorrelationReason::ViaBranch);
        Ok(())
    }

    /// A shared branch that lacks the RFC 3261 magic cookie, or has fewer
    /// than eight characters after it, ties nothing: a broken user agent
    /// repeats such a branch on unrelated calls.
    #[test]
    fn failure_a_via_branch_without_the_cookie_or_too_short_ties_nothing() -> Result<(), TestError>
    {
        for (n, branch) in ["a1b2c3d4e5f6a7b8", "z9hG4bK1234567"].iter().enumerate() {
            let mut store = DialogStore::new(100, false);
            let t0 = base_ts()?;
            let (a, b) = (format!("weak-a{n}@test"), format!("weak-b{n}@test"));
            store.process_message(make_invite_with_via_branch(&a, branch, t0)?);
            // Past the timing heuristic's window, so only a branch could join.
            store.process_message(make_invite_with_via_branch(
                &b,
                branch,
                t0 + TimeDelta::seconds(5),
            )?);
            let results = store.find_correlated_scored(&a);
            assert!(
                results.is_empty(),
                "branch {branch} ties nothing: {:?}",
                results.iter().map(|r| &r.reason).collect::<Vec<_>>()
            );
        }
        Ok(())
    }

    /// A branch of the cookie and exactly eight more characters ties.
    #[test]
    fn edge_a_via_branch_of_the_cookie_and_eight_characters_ties() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(make_invite_with_via_branch(
            "edge-a@test",
            "z9hG4bK12345678",
            t0,
        )?);
        store.process_message(make_invite_with_via_branch(
            "edge-b@test",
            "z9hG4bK12345678",
            t0 + TimeDelta::seconds(5),
        )?);
        let results = store.find_correlated_scored("edge-a@test");
        assert_eq!(
            results.iter().map(|r| &r.reason).collect::<Vec<_>>(),
            [&CorrelationReason::ViaBranch],
            "eight characters after the cookie are enough"
        );
        Ok(())
    }

    /// Two INVITE dialogs sharing an endpoint IP and created within 2 s
    /// score 50 with the TimingHeuristic reason.
    #[test]
    fn scored_timing_heuristic_returns_50() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Two INVITEs from same IP within 2 seconds, no other correlation signal
        store.process_message(make_invite_msg("timing-a@test", t0)?);
        store.process_message(make_invite_msg(
            "timing-b@test",
            t0 + TimeDelta::seconds(1),
        )?);

        let results = store.find_correlated_scored("timing-a@test");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].dialog.call_id, "timing-b@test");
        assert_eq!(results[0].score, 50);
        assert_eq!(results[0].reason, CorrelationReason::TimingHeuristic);
        Ok(())
    }

    /// The timing heuristic does not fire for dialogs created more than
    /// 2 s apart.
    #[test]
    fn timing_heuristic_excluded_beyond_2s() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        store.process_message(make_invite_msg("gap-a@test", t0)?);
        store.process_message(make_invite_msg("gap-b@test", t0 + TimeDelta::seconds(3))?);

        let results = store.find_correlated_scored("gap-a@test");
        assert!(results.is_empty());
        Ok(())
    }

    /// A candidate matching several strategies is reported once with the
    /// highest score (X-Call-ID beats Via branch).
    #[test]
    fn scored_dedup_highest_score_wins() -> Result<(), TestError> {
        let mut store =
            DialogStore::new(100, false).with_xcid_headers(vec!["X-Call-ID".to_string()]);
        let t0 = base_ts()?;

        // A-leg: INVITE with a Via branch
        store.process_message(make_invite_with_via_branch(
            "dedup-a@test",
            "z9hG4bK-shared-1",
            t0,
        )?);

        // B-leg: INVITE with X-Call-ID AND matching Via branch
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-shared-1",
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                "Call-ID: dedup-b@test",
                "CSeq: 1 INVITE",
                "X-Call-ID: dedup-a@test",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = parse_sip(
            &raw,
            t0 + TimeDelta::seconds(1),
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;
        store.process_message(msg);

        // X-Call-ID is checked first and wins (score=100), Via is skipped (dedup)
        let results = store.find_correlated_scored("dedup-a@test");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].score, 100);
        assert_eq!(results[0].reason, CorrelationReason::XCallId);
        Ok(())
    }

    // ── Eviction with max_dialogs=3 ──────────────────────────────────

    /// After eviction at a small cap, remaining dialogs stay reachable by
    /// key (immutably and mutably) and iteration order is preserved.
    #[test]
    fn eviction_max3_rotate() -> Result<(), TestError> {
        let mut store = DialogStore::new(3, true);
        let t0 = base_ts()?;

        // Add 4 dialogs — the first should be evicted
        store.process_message(make_invite_msg("evict-1@test", t0)?);
        store.process_message(make_invite_msg("evict-2@test", t0 + TimeDelta::seconds(1))?);
        store.process_message(make_invite_msg("evict-3@test", t0 + TimeDelta::seconds(2))?);
        assert_eq!(store.len(), 3);

        store.process_message(make_invite_msg("evict-4@test", t0 + TimeDelta::seconds(3))?);
        assert_eq!(store.len(), 3);

        // First dialog evicted
        assert!(
            store.get("evict-1@test").is_none(),
            "evict-1 should have been evicted"
        );

        // Remaining 3 accessible by Call-ID
        assert!(
            store.get("evict-2@test").is_some(),
            "evict-2 should still be present"
        );
        assert!(
            store.get("evict-3@test").is_some(),
            "evict-3 should still be present"
        );
        assert!(
            store.get("evict-4@test").is_some(),
            "evict-4 should still be present"
        );

        // Verify index correctness: get_mut also works (proves indices are correct)
        let d2 = store
            .get_mut("evict-2@test")
            .ok_or("evict-2 should be mutable")?;
        assert_eq!(d2.call_id, "evict-2@test");
        let d3 = store
            .get_mut("evict-3@test")
            .ok_or("evict-3 should be mutable")?;
        assert_eq!(d3.call_id, "evict-3@test");
        let d4 = store
            .get_mut("evict-4@test")
            .ok_or("evict-4 should be mutable")?;
        assert_eq!(d4.call_id, "evict-4@test");

        // Verify iteration order: oldest-remaining first
        let call_ids: Vec<&str> = store.iter().map(|d| d.call_id.as_str()).collect();
        assert_eq!(
            call_ids,
            vec!["evict-2@test", "evict-3@test", "evict-4@test"]
        );
        Ok(())
    }

    // ── Message cap per dialog ─────────────────────────────────────────

    /// A dialog's message list stops growing at the per-dialog message
    /// cap even as further messages are processed.
    #[test]
    fn message_cap_at_max_messages_per_dialog() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Create a dialog with the initial INVITE
        store.process_message(make_invite_msg("capped@test", t0)?);

        // Push 600 additional messages (200 OK with incrementing CSeq to avoid
        // retransmission detection). The first message is the INVITE (CSeq 1),
        // so start CSeq at 2.
        for i in 2..602u32 {
            let raw = build_sip(
                "SIP/2.0 200 OK",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=t2",
                    "Call-ID: capped@test",
                    &format!("CSeq: {i} INVITE"),
                    "Content-Length: 0",
                ],
                b"",
            );
            let msg = parse_sip(
                &raw,
                t0 + TimeDelta::milliseconds(i as i64),
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("should parse: {e:?}"))?;
            store.process_message(msg);
        }

        let dialog = store.get("capped@test").ok_or("dialog should exist")?;
        assert_eq!(
            dialog.messages.len(),
            DEFAULT_MAX_MESSAGES_PER_DIALOG,
            "messages should be capped at {DEFAULT_MAX_MESSAGES_PER_DIALOG}"
        );
        Ok(())
    }

    // ── Via branch HashSet correlation smoke test ───────────────────────

    /// Dialogs sharing a Via branch correlate (score 80); a dialog with a
    /// different branch created well apart does not.
    #[test]
    fn via_branch_correlation_smoke_test() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;

        // Two dialogs sharing a Via branch
        store.process_message(make_invite_with_via_branch(
            "smoke-a@test",
            "z9hG4bK-smoke-branch",
            t0,
        )?);
        store.process_message(make_invite_with_via_branch(
            "smoke-b@test",
            "z9hG4bK-smoke-branch",
            t0 + TimeDelta::seconds(1),
        )?);

        // A third dialog with a DIFFERENT branch — should NOT correlate
        store.process_message(make_invite_with_via_branch(
            "smoke-c@test",
            "z9hG4bK-different-branch",
            t0 + TimeDelta::seconds(5), // >2s apart to avoid timing heuristic
        )?);

        // smoke-a should correlate with smoke-b (branch overlap) and smoke-b (timing),
        // but NOT with smoke-c
        let results = store.find_correlated_scored("smoke-a@test");
        let correlated_ids: Vec<&str> = results.iter().map(|r| r.dialog.call_id.as_str()).collect();
        assert!(
            correlated_ids.contains(&"smoke-b@test"),
            "smoke-b should be correlated via branch"
        );
        assert!(
            !correlated_ids.contains(&"smoke-c@test"),
            "smoke-c should NOT be correlated (different branch, >2s apart)"
        );

        // Verify the branch match produces score=80
        let branch_result = results.iter().find(|r| r.dialog.call_id == "smoke-b@test");
        assert!(branch_result.is_some());
        // Score could be 80 (branch) — timing heuristic is also eligible but branch wins first
        assert_eq!(branch_result.ok_or("branch_result is Some")?.score, 80);
        assert_eq!(
            branch_result.ok_or("branch_result is Some")?.reason,
            CorrelationReason::ViaBranch
        );
        Ok(())
    }

    // ── REFER transfer tracking tests ─────────────────────────────────

    /// A REFER during an established call moves the dialog to
    /// Transferring and stores the Refer-To target URI.
    #[test]
    fn refer_stores_refer_to_header() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);
        let t2 = t0 + TimeDelta::seconds(2);

        // Establish call: INVITE -> 200 OK -> InCall
        store.process_message(make_invite_msg("refer-track@test", t0)?);
        store.process_message(make_200_ok("refer-track@test", t1)?);

        let dialog = store.get("refer-track@test").ok_or("dialog should exist")?;
        assert_eq!(*dialog.state(), DialogState::InCall);
        assert!(
            dialog.refer_to.is_none(),
            "refer_to should be None before REFER"
        );

        // Send REFER with Refer-To header
        let refer = {
            let raw = build_sip(
                "REFER sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=t2",
                    "Call-ID: refer-track@test",
                    "CSeq: 2 REFER",
                    "Refer-To: <sip:1003@example.com>",
                    "Content-Length: 0",
                ],
                b"",
            );
            parse_sip(
                &raw,
                t2,
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("should parse REFER: {e:?}"))?
        };
        store.process_message(refer);

        let dialog = store.get("refer-track@test").ok_or("dialog should exist")?;
        assert_eq!(*dialog.state(), DialogState::Transferring);
        assert!(
            dialog.refer_to.is_some(),
            "refer_to should be populated after REFER"
        );
        let refer_to = dialog.refer_to.as_deref().ok_or("refer_to is set")?;
        assert!(
            refer_to.contains("sip:1003@example.com"),
            "refer_to should contain the target URI, got: {refer_to}"
        );
        Ok(())
    }

    /// A REFER using the RFC 3515 compact `r:` form of Refer-To drives
    /// transfer tracking exactly like the long form.
    #[test]
    fn refer_with_compact_r_header_tracks_transfer() -> Result<(), TestError> {
        // RFC 3515 registers `r` as the compact form of Refer-To; a REFER
        // using it must drive transfer tracking exactly like the long form.
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);
        let t2 = t0 + TimeDelta::seconds(2);

        store.process_message(make_invite_msg("refer-compact@test", t0)?);
        store.process_message(make_200_ok("refer-compact@test", t1)?);

        let refer = {
            let raw = build_sip(
                "REFER sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=t2",
                    "Call-ID: refer-compact@test",
                    "CSeq: 2 REFER",
                    "r: <sip:1003@example.com>",
                    "Content-Length: 0",
                ],
                b"",
            );
            parse_sip(
                &raw,
                t2,
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("should parse REFER: {e:?}"))?
        };
        store.process_message(refer);

        let dialog = store.get("refer-compact@test").ok_or("dialog exists")?;
        assert_eq!(*dialog.state(), DialogState::Transferring);
        let refer_to = dialog
            .refer_to
            .as_deref()
            .ok_or("compact r: must populate refer_to")?;
        assert!(refer_to.contains("sip:1003@example.com"));
        Ok(())
    }

    /// A REFER without a Refer-To header leaves the dialog's refer_to
    /// field as None.
    #[test]
    fn refer_without_header_leaves_none() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);
        let t2 = t0 + TimeDelta::seconds(2);

        // Establish call
        store.process_message(make_invite_msg("refer-none@test", t0)?);
        store.process_message(make_200_ok("refer-none@test", t1)?);

        // Send REFER without Refer-To header
        let refer = {
            let raw = build_sip(
                "REFER sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=t2",
                    "Call-ID: refer-none@test",
                    "CSeq: 2 REFER",
                    "Content-Length: 0",
                ],
                b"",
            );
            parse_sip(
                &raw,
                t2,
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("should parse REFER: {e:?}"))?
        };
        store.process_message(refer);

        let dialog = store.get("refer-none@test").ok_or("dialog should exist")?;
        assert!(
            dialog.refer_to.is_none(),
            "refer_to should remain None when no Refer-To header present"
        );
        Ok(())
    }

    /// Build a SIP message with a SIPREC multipart body.
    ///
    /// Shared by the tests below so each states only the thing it varies --
    /// which message carries the metadata, or what the metadata says.
    fn siprec_msg(
        call_id: &str,
        cseq: u32,
        meta: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let body = format!(
            "--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n\
             --b\r\nContent-Type: application/rs-metadata+xml\r\n\r\n{meta}\r\n--b--"
        );
        let raw = build_sip(
            "INVITE sip:recorder@example.invalid SIP/2.0",
            &[
                "From: <sip:alice@example.invalid>;tag=t1",
                "To: <sip:srs@example.invalid>",
                &format!("Call-ID: {call_id}"),
                &format!("CSeq: {cseq} INVITE"),
                "Content-Type: multipart/mixed; boundary=b",
                &format!("Content-Length: {}", body.len()),
            ],
            body.as_bytes(),
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("SIPREC message parses: {e:?}"))?)
    }

    /// Metadata on the message that CREATES the dialog is kept.
    ///
    /// This is the shape an SRC actually sends -- the recording INVITE opens
    /// the dialog and carries the metadata in the same message -- and it is
    /// the one the creating arm used to drop, leaving the field empty for the
    /// whole call.
    #[test]
    fn siprec_on_the_dialog_creating_invite_is_kept() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let meta = "<recording><datamode>complete</datamode>\
<session session_id=\"first-message\"/></recording>";
        store.process_message(siprec_msg("creating@test", 1, meta, base_ts()?)?);
        let d = store.get("creating@test").ok_or("dialog exists")?;
        assert_eq!(
            d.siprec_metadata
                .as_ref()
                .and_then(|m| m.session_id.as_deref()),
            Some("first-message"),
            "the creating message's metadata must survive; it is where an SRC \
             puts it"
        );
        Ok(())
    }

    /// A REFER on the creating message still records its target.
    ///
    /// SDP, REFER and SIPREC share one function now. This is the guard that
    /// folding them together did not quietly move REFER to the arm it was
    /// already in and out of the one it was not: before the change, a capture
    /// whose first message was a REFER recorded no target either.
    #[test]
    fn a_refer_on_the_creating_message_records_its_target() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let raw = build_sip(
            "REFER sip:bob@example.invalid SIP/2.0",
            &[
                "From: <sip:alice@example.invalid>;tag=t1",
                "To: <sip:bob@example.invalid>",
                "Call-ID: refer-first@test",
                "CSeq: 1 REFER",
                "Refer-To: <sip:carol@example.invalid>",
                "Content-Length: 0",
            ],
            b"",
        );
        let msg = parse_sip(
            &raw,
            base_ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("REFER parses: {e:?}"))?;
        store.process_message(msg);
        let d = store.get("refer-first@test").ok_or("dialog exists")?;
        assert_eq!(
            d.refer_to.as_deref(),
            Some("<sip:carol@example.invalid>"),
            "a REFER that opens a dialog names its target too"
        );
        Ok(())
    }

    /// A second recording body replaces the first.
    ///
    /// An SRC re-sends metadata when the session changes -- a party joins, a
    /// stream is added. The dialog must hold the latest description, not the
    /// one it happened to see first.
    #[test]
    fn a_later_siprec_body_replaces_an_earlier_one() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        store.process_message(siprec_msg(
            "replace@test",
            1,
            "<recording><session session_id=\"first\"/></recording>",
            t0,
        )?);
        store.process_message(siprec_msg(
            "replace@test",
            2,
            "<recording><session session_id=\"second\"/></recording>",
            t0 + TimeDelta::seconds(1),
        )?);
        let d = store.get("replace@test").ok_or("dialog exists")?;
        assert_eq!(
            d.siprec_metadata
                .as_ref()
                .and_then(|m| m.session_id.as_deref()),
            Some("second"),
            "the newest description of the recording wins"
        );
        Ok(())
    }

    /// A multipart body that is not SIPREC leaves the field alone.
    ///
    /// `multipart/mixed` carries plenty that is not a recording -- an ISUP
    /// body beside SDP, a PIDF. Reporting a call as recorded because its body
    /// had two parts would be a false positive on the one question this field
    /// answers.
    #[test]
    fn a_multipart_body_that_is_not_siprec_leaves_the_field_empty() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let body = b"--b\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n\
--b\r\nContent-Type: application/isup\r\n\r\n\x01\x02\r\n--b--";
        let raw = build_sip(
            "INVITE sip:bob@example.invalid SIP/2.0",
            &[
                "From: <sip:alice@example.invalid>;tag=t1",
                "To: <sip:bob@example.invalid>",
                "Call-ID: notsiprec@test",
                "CSeq: 1 INVITE",
                "Content-Type: multipart/mixed; boundary=b",
                &format!("Content-Length: {}", body.len()),
            ],
            body,
        );
        let msg = parse_sip(
            &raw,
            base_ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parses: {e:?}"))?;
        store.process_message(msg);
        let d = store.get("notsiprec@test").ok_or("dialog exists")?;
        assert!(
            d.siprec_metadata.is_none(),
            "a multipart body with no rs-metadata part is not a recording"
        );
        Ok(())
    }

    // ── SIPREC metadata parsing test ──────────────────────────────────

    /// SIPREC metadata inside a multipart/mixed body is parsed and stored
    /// on the dialog (session, participants, streams).
    #[test]
    fn siprec_metadata_parsed_from_multipart() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let t0 = base_ts()?;
        let t1 = t0 + TimeDelta::seconds(1);

        // Create dialog with initial INVITE
        store.process_message(make_invite_msg("siprec@test", t0)?);

        let dialog = store.get("siprec@test").ok_or("dialog should exist")?;
        assert!(dialog.siprec_metadata.is_none(), "no SIPREC metadata yet");

        // Build a multipart/mixed message with SIPREC metadata
        let siprec_body = b"--unique-boundary\r\n\
Content-Type: application/sdp\r\n\r\n\
v=0\r\n\
--unique-boundary\r\n\
Content-Type: application/rs-metadata+xml\r\n\r\n\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<recording xmlns=\"urn:ietf:params:xml:ns:recording:1\">\n\
  <session session_id=\"siprec-sess-001\">\n\
    <participant participant_id=\"p1\">\n\
      <nameID><aor>sip:alice@example.com</aor></nameID>\n\
      <name>Alice</name>\n\
    </participant>\n\
    <stream stream_id=\"s1\">\n\
      <label>audio</label>\n\
    </stream>\n\
  </session>\n\
</recording>\n\
--unique-boundary--";

        let content_len = siprec_body.len();
        let raw = build_sip(
            "INVITE sip:recorder@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=t2",
                "Call-ID: siprec@test",
                "CSeq: 2 INVITE",
                "Content-Type: multipart/mixed; boundary=unique-boundary",
                &format!("Content-Length: {content_len}"),
            ],
            siprec_body,
        );
        let msg = parse_sip(
            &raw,
            t1,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse SIPREC INVITE: {e:?}"))?;
        store.process_message(msg);

        let dialog = store.get("siprec@test").ok_or("dialog should exist")?;
        assert!(
            dialog.siprec_metadata.is_some(),
            "SIPREC metadata should be parsed and stored"
        );
        let metadata = dialog
            .siprec_metadata
            .as_ref()
            .ok_or("siprec_metadata is set")?;
        assert_eq!(metadata.session_id.as_deref(), Some("siprec-sess-001"));
        assert_eq!(metadata.participants.len(), 1);
        assert_eq!(metadata.participants[0].name.as_deref(), Some("Alice"));
        assert_eq!(metadata.streams.len(), 1);
        assert_eq!(metadata.streams[0].label.as_deref(), Some("audio"));
        Ok(())
    }
    /// The generation counter is the cache-invalidation signal for the
    /// per-frame displayed-dialogs cache: EVERY mutation — new dialog,
    /// in-place message on an existing dialog, clear, retain — must bump
    /// it, or the TUI would render stale rows.
    #[test]
    fn generation_bumps_on_every_mutation() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let mut store = DialogStore::new(10, false);
        let g0 = store.generation();

        store.process_message(make_invite_msg("gen-1@test", t0)?);
        let g1 = store.generation();
        assert!(g1 > g0, "new dialog must bump the generation");

        // An in-place update (no len() change) must bump too — this is the
        // case a len()-keyed cache would miss.
        store.process_message(make_200_ok("gen-1@test", t0)?);
        let g2 = store.generation();
        assert!(g2 > g1, "in-place message must bump the generation");

        store.retain(|d| d.call_id != "no-such");
        let g3 = store.generation();
        assert!(g3 > g2, "retain must bump the generation");

        store.clear();
        assert!(store.generation() > g3, "clear must bump the generation");
        Ok(())
    }
    /// Opens are counted cumulatively, so a full store still reports a rate.
    ///
    /// `len()` is occupancy. A store pinned at its cap has a constant `len()`
    /// while calls arrive and leave at hundreds per second, so a rate built
    /// from `len()` reads zero on exactly the busy server an operator is
    /// asking about. This counter only ever rises.
    #[test]
    fn opens_are_counted_cumulatively_not_as_occupancy() -> Result<(), TestError> {
        let mut store = DialogStore::new(2, true);
        for n in 0..6 {
            store.process_message(make_invite_msg(&format!("open-{n}"), base_ts()?)?);
        }
        assert_eq!(store.len(), 2, "the cap holds occupancy down");
        assert_eq!(
            store.total_dialogs_opened(),
            6,
            "but all six were opened, and the rate is built on this"
        );
        Ok(())
    }

    /// Repeat messages for a dialog already held are not new opens.
    ///
    /// A counter incremented per message rather than per dialog would turn a
    /// call's own 200 OK into a second "call opened", inflating the rate by
    /// whatever the message-per-dialog ratio happens to be.
    #[test]
    fn a_further_message_for_a_held_dialog_is_not_a_new_open() -> Result<(), TestError> {
        let mut store = DialogStore::new(10, true);
        store.process_message(make_invite_msg("repeat-1", base_ts()?)?);
        assert_eq!(store.total_dialogs_opened(), 1);
        store.process_message(make_200_ok("repeat-1", base_ts()?)?);
        store.process_message(make_bye_msg("repeat-1", base_ts()?)?);
        assert_eq!(
            store.total_dialogs_opened(),
            1,
            "one call, however many messages it carries"
        );
        Ok(())
    }

    /// The per-method split is cumulative, so a method never vanishes.
    ///
    /// Built from the dialogs HELD, a method whose calls have all completed or
    /// been evicted disappears from the breakdown entirely — so "OPTIONS fell
    /// from 98/s to 0/s" renders as no OPTIONS row rather than as the drop.
    #[test]
    fn the_opened_split_keeps_a_method_whose_dialogs_have_all_gone() -> Result<(), TestError> {
        let mut store = DialogStore::new(1, true);
        store.process_message(make_subscribe_msg("gone-sub", base_ts()?)?);
        store.process_message(make_invite_msg("stays-inv", base_ts()?)?);
        assert_eq!(store.len(), 1, "rotation kept only the newest");

        let opened = store.dialogs_opened_by_method();
        assert_eq!(
            opened
                .iter()
                .find(|(m, _)| m == "SUBSCRIBE")
                .map(|(_, c)| *c),
            Some(1),
            "the SUBSCRIBE dialog was evicted, but it was still opened: {opened:?}"
        );
        assert_eq!(
            opened.iter().find(|(m, _)| m == "INVITE").map(|(_, c)| *c),
            Some(1),
            "{opened:?}"
        );
        assert_eq!(
            store.total_dialogs_opened(),
            opened.iter().map(|(_, c)| *c).sum::<u64>(),
            "the total is the sum of the split, not a second counter that can \
             drift from it"
        );
        Ok(())
    }

    /// A merge carries the source's opens, does not recount them, and takes
    /// back the ones its own cap rejects.
    ///
    /// The other cumulative counters are summed from the source at merge time.
    /// Counting an insert here as well would double every dialog that survived
    /// the merge. A dialog the target's cap rejects is one `process_message`
    /// would never have opened.
    #[test]
    fn a_merge_adds_the_sources_opens_exactly_once() -> Result<(), TestError> {
        let mut store = DialogStore::new(1, false);
        store.process_message(make_invite_msg("t-1", base_ts()?)?);

        let mut other = DialogStore::new(4, true);
        other.process_message(make_invite_msg("s-1", base_ts()?)?);
        other.process_message(make_invite_msg("s-2", base_ts()?)?);
        assert_eq!(other.total_dialogs_opened(), 2);

        store.merge([other], |_, at| at);
        assert_eq!(
            store.total_dialogs_opened(),
            1,
            "its own one: the two the target's cap rejected were never opened, \
             as one store fed all three never opens them"
        );
        Ok(())
    }

    // ── tail_page (shared change-tracking pagination) ──────────────────

    /// Build a store of three dialogs updated at t0 < t1 < t2, out of insertion
    /// order, so a test that passes only when the rows are re-sorted by update
    /// time cannot pass on insertion order by accident.
    fn store_of_three_updates() -> Result<DialogStore, TestError> {
        let t0 = base_ts()?;
        let mut store = DialogStore::new(1000, true);
        // Insert middle, then newest, then oldest.
        store.process_message(make_invite_msg("mid@h", t0 + TimeDelta::seconds(1))?);
        store.process_message(make_invite_msg("new@h", t0 + TimeDelta::seconds(2))?);
        store.process_message(make_invite_msg("old@h", t0)?);
        Ok(store)
    }

    /// A merged store lists its dialogs by their first message, whichever
    /// store held them: one on a single store, one that two stores hold parts
    /// of, and the dialogs of a store that does not list its own in that
    /// order.
    #[test]
    fn a_merge_lists_dialogs_by_their_first_message() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let at = |call: &str, s: i64| make_invite_msg(call, t0 + TimeDelta::seconds(s));
        let store = |messages: Vec<SipMessage>| {
            let mut store = DialogStore::new(1000, true);
            for message in messages {
                store.process_message(message);
            }
            store
        };
        let ordered = || -> Result<_, TestError> {
            Ok(store(vec![at("a@h", 1)?, at("both@h", 4)?, at("d@h", 6)?]))
        };
        let other = || -> Result<_, TestError> {
            Ok(store(vec![at("b@h", 2)?, at("both@h", 3)?, at("c@h", 5)?]))
        };
        let unordered = || -> Result<_, TestError> {
            Ok(store(vec![
                at("last@h", 9)?,
                at("first@h", 0)?,
                at("e@h", 7)?,
            ]))
        };
        for stores in [
            [ordered()?, other()?, unordered()?],
            [unordered()?, ordered()?, other()?],
        ] {
            let mut merged = DialogStore::new(1000, true);
            merged.merge(stores, |_, at| at);
            let calls: Vec<&str> = merged.iter().map(|d| d.call_id.as_str()).collect();
            assert_eq!(
                calls,
                [
                    "first@h", "a@h", "b@h", "both@h", "c@h", "d@h", "e@h", "last@h"
                ],
                "by first message"
            );
        }
        Ok(())
    }

    /// With no cursor, every dialog comes back in the order it changed and
    /// the next_cursor names the last change — the position a poller resumes
    /// from.
    #[test]
    fn tail_page_orders_by_change_and_names_the_last() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let (page, next) = store.tail_page(None, 10);
        let ids: Vec<&str> = page.iter().map(|d| d.call_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["mid@h", "new@h", "old@h"],
            "the order they changed in"
        );
        assert_eq!(
            next,
            Some(crate::cursor::format_tail_cursor(3)),
            "the cursor names the last change, so the next poll resumes after it"
        );
        Ok(())
    }

    /// A cursor at the middle row returns only what updated strictly after it,
    /// so a poll that already saw `old` and `mid` gets just `new`.
    #[test]
    fn tail_page_resumes_strictly_after_the_cursor() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let cursor = crate::cursor::parse_cursor(&crate::cursor::format_cursor(
            base_ts()? + TimeDelta::seconds(1),
            "mid@h",
        ))
        .map_err(|e| format!("cursor parses: {e:?}"))?;
        let (page, _next) = store.tail_page(Some(&crate::cursor::TailCursor::Legacy(cursor)), 10);
        let ids: Vec<&str> = page.iter().map(|d| d.call_id.as_str()).collect();
        assert_eq!(ids, vec!["new@h"], "only rows updated after the cursor");
        Ok(())
    }

    /// The limit is applied AFTER the change sort, so next_cursor names the
    /// last row actually returned — never a later row the page skipped.
    #[test]
    fn tail_page_truncates_after_sorting_not_before() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let (page, next) = store.tail_page(None, 1);
        let ids: Vec<&str> = page.iter().map(|d| d.call_id.as_str()).collect();
        assert_eq!(ids, vec!["mid@h"], "the single first-changed row");
        assert_eq!(
            next,
            Some(crate::cursor::format_tail_cursor(1)),
            "the cursor names the row returned, so the next page starts at new"
        );
        Ok(())
    }

    /// A store holding one INVITE at each of `instants` (seconds since the
    /// epoch), for the timeline bound.
    fn store_at(instants: &[i64]) -> Result<DialogStore, TestError> {
        let mut ds = DialogStore::new(1000, true);
        for (i, at) in instants.iter().enumerate() {
            let ts = DateTime::from_timestamp(*at, 0).ok_or("a valid instant")?;
            ds.process_message(make_invite_msg(&format!("span{i}@example.com"), ts)?);
        }
        Ok(ds)
    }

    /// Two dialogs 1.7 billion seconds apart need 28 million one-minute
    /// intervals. Building them took 7.8 GB and 137 s for `--timeline` and
    /// for `GET /v1/timeline` alike, from a two-packet capture. The span is
    /// refused instead, naming how many intervals it needs and a width that
    /// fits.
    #[test]
    fn a_timeline_span_wider_than_the_bound_is_refused() -> Result<(), TestError> {
        let ds = store_at(&[1, 1_700_000_000])?;
        let Err(e) = ds.timeline_buckets(60) else {
            return Err("a 1.7e9-second span at 60 s must be refused".into());
        };
        assert_eq!(e.bucket_seconds, 60);
        assert_eq!(e.intervals, 1_700_000_000 / 60 + 1);
        assert_eq!(e.fitting_seconds, 17_001);
        let text = e.to_string();
        assert!(text.contains("28333334 intervals of 60 s"), "{text}");
        assert!(text.contains("at most 100000"), "{text}");
        assert!(text.contains("17001 s or more"), "{text}");
        Ok(())
    }

    /// The width the refusal names does fit: it answers, within the bound.
    /// On this span it is also the narrowest that does.
    #[test]
    fn the_width_the_refusal_names_answers_within_the_bound() -> Result<(), TestError> {
        let ds = store_at(&[1, 1_700_000_000])?;
        let wide = ds
            .timeline_buckets(60)
            .err()
            .ok_or("refused at 60 s")?
            .fitting_seconds;
        let rows = ds.timeline_buckets(wide).map_err(|e| e.to_string())?;
        assert!(rows.len() as u64 <= MAX_TIMELINE_BUCKETS, "{}", rows.len());
        assert_eq!(rows.iter().map(|(_, n)| n).sum::<u64>(), 2);
        let narrower = ds.timeline_buckets(wide - 1);
        assert!(narrower.is_err(), "one second narrower no longer fits");
        Ok(())
    }

    /// Exactly the bound is answered; one interval more is refused.
    #[test]
    fn the_bound_itself_is_answered_and_one_more_is_refused() -> Result<(), TestError> {
        let last = i64::try_from(MAX_TIMELINE_BUCKETS)? - 1;
        let at_bound = store_at(&[0, last])?;
        let rows = at_bound.timeline_buckets(1).map_err(|e| e.to_string())?;
        assert_eq!(rows.len() as u64, MAX_TIMELINE_BUCKETS);
        let over = store_at(&[0, last + 1])?;
        let e = over
            .timeline_buckets(1)
            .err()
            .ok_or("one over is refused")?;
        assert_eq!(e.intervals, MAX_TIMELINE_BUCKETS + 1);
        Ok(())
    }

    // ---- OPENSIPS topology hiding ("C" flag): decoded Call-ID correlation ----

    /// An INVITE with `call_id` and From tag `from_tag` at `ts`.
    fn make_invite_tagged(
        call_id: &str,
        from_tag: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                &format!("From: <sip:alice@example.com>;tag={from_tag}"),
                "To: <sip:bob@example.com>",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse tagged INVITE: {e:?}"))?)
    }

    #[cfg(feature = "tls")]
    fn th_store(key: &[u8]) -> Result<DialogStore, TestError> {
        use crate::sip::th_callid::{SecretSource, ThCallid, ThCallidKey};
        let th = ThCallid::new(ThCallidKey::from_bytes(key)?, "DLGCH_", SecretSource::File)?;
        Ok(DialogStore::new(1000, false).with_th_callid(Some(std::sync::Arc::new(th))))
    }

    #[cfg(feature = "tls")]
    fn th_results<'a>(store: &'a DialogStore, call_id: &str) -> Vec<&'a str> {
        store
            .find_correlated_scored(call_id)
            .into_iter()
            .filter(|r| r.reason == CorrelationReason::TopologyHidingCallid)
            .map(|r| r.dialog.call_id.as_str())
            .collect()
    }

    /// T12: the decoded strategy is an identifier match with its own wire name,
    /// and every strategy maps to exactly one method, named by what the two
    /// legs were compared on: a decoded Call-ID, a SIP header both carry, the
    /// SDP origin, or timing. Every variant is listed, so a new strategy that
    /// is not given a method here is noticed.
    #[test]
    fn t12_th_callid_reason_and_methods() {
        assert_eq!(
            CorrelationReason::TopologyHidingCallid.strategy(),
            ("th_callid_decoded", true),
            "the decode strategy has its own wire name and is an identifier match"
        );
        for (reason, method) in [
            (CorrelationReason::TopologyHidingCallid, "decoded"),
            (CorrelationReason::XCallId, "header"),
            (CorrelationReason::SessionId, "header"),
            (CorrelationReason::ChargingVectorRelatedIcid, "header"),
            (CorrelationReason::ChargingVectorIcid, "header"),
            (CorrelationReason::ViaBranch, "header"),
            (CorrelationReason::SdpOrigin, "sdp"),
            (CorrelationReason::TimingHeuristic, "timing"),
        ] {
            assert_eq!(reason.method().to_string(), method, "{reason:?}");
        }
    }

    /// T13 (store level): a hidden leg joins its caller leg from either side,
    /// at 100, under the decoded strategy, and its status is `decoded`.
    #[cfg(feature = "tls")]
    #[test]
    fn t13_hidden_leg_joins_its_caller_leg_both_ways() -> Result<(), TestError> {
        use crate::sip::th_callid::encode;
        let t0 = base_ts()?;
        let caller = "a84b4c76e66710@example.com";
        let hidden = encode(
            caller,
            None,
            &crate::test_utils::th_test_secret("right"),
            "DLGCH_",
        );
        let mut store = th_store(&crate::test_utils::th_test_secret("right"))?;
        store.process_message(make_invite_tagged(caller, "ft1", t0)?);
        store.process_message(make_invite_tagged(
            &hidden,
            "ft1",
            t0 + TimeDelta::milliseconds(3),
        )?);
        assert_eq!(
            th_results(&store, caller),
            [hidden.as_str()],
            "from the caller leg, the hidden leg is the one decoded join"
        );
        assert_eq!(
            th_results(&store, &hidden),
            [caller],
            "from the hidden leg, the caller leg is the one decoded join"
        );
        let r = store.find_correlated_scored(&hidden);
        assert_eq!(r[0].score, 100, "a decoded join scores 100");
        assert_eq!(
            r[0].reason,
            CorrelationReason::TopologyHidingCallid,
            "the strongest match is the decoded Call-ID"
        );
        assert_eq!(
            store.th_callid_status(&hidden),
            Some(ThCallidStatus::Decoded),
            "the hidden leg reports that it decoded"
        );
        assert_eq!(
            store.th_callid_status(caller),
            None,
            "the caller leg is not hidden, so it has no status"
        );
        // Loop protection (OpenSIPS 4.0): the tag rides along and must match.
        let caller2 = "b2@example.com";
        let hidden2 = encode(
            caller2,
            Some("ft2"),
            &crate::test_utils::th_test_secret("right"),
            "DLGCH_",
        );
        store.process_message(make_invite_tagged(caller2, "ft2", t0)?);
        store.process_message(make_invite_tagged(&hidden2, "ft2", t0)?);
        assert_eq!(
            th_results(&store, &hidden2),
            [caller2],
            "loop protection's appended tag matches the From tag, so the leg joins"
        );
        Ok(())
    }

    /// T6 (store level): a wrong secret never joins, even a wrong secret built
    /// so that the hidden leg decodes to ANOTHER observed Call-ID.
    #[cfg(feature = "tls")]
    #[test]
    fn t6_wrong_secret_never_joins() -> Result<(), TestError> {
        use crate::sip::th_callid::encode;
        let t0 = base_ts()?;
        let a = "aaaaaaaaaaaaaa@example.com";
        let b = "bbbbbbbbbbbbbb@example.com";
        let hidden = encode(
            a,
            None,
            &crate::test_utils::th_test_secret("right"),
            "DLGCH_",
        );
        // The key that turns `hidden` into `b`: (a XOR right) XOR b, per byte.
        let right = crate::test_utils::th_test_secret("right");
        let evil: Vec<u8> = a
            .bytes()
            .zip(b.bytes())
            .enumerate()
            .map(|(i, (x, y))| x ^ right[i % right.len()] ^ y)
            .collect();
        let mut store = th_store(&evil)?;
        store.process_message(make_invite_tagged(a, "fa", t0)?);
        store.process_message(make_invite_tagged(b, "fb", t0)?);
        store.process_message(make_invite_tagged(&hidden, "fa", t0)?);
        assert!(th_results(&store, &hidden).is_empty(), "evil key joined");
        assert!(
            th_results(&store, b).is_empty(),
            "the Call-ID the evil key decodes to has another From tag, so nothing joins it"
        );
        assert_eq!(
            store.th_callid_status(&hidden),
            Some(ThCallidStatus::Unmatched),
            "decoded to a Call-ID with another From tag is unmatched, not decoded"
        );
        // An ordinary wrong secret: undecodable.
        let mut store = th_store(&crate::test_utils::th_test_secret("wrong"))?;
        store.process_message(make_invite_tagged(a, "fa", t0)?);
        store.process_message(make_invite_tagged(&hidden, "fa", t0)?);
        assert!(
            th_results(&store, &hidden).is_empty(),
            "a wrong secret joins nothing"
        );
        assert_eq!(
            store.th_callid_status(&hidden),
            Some(ThCallidStatus::Undecodable),
            "a wrong secret leaves the hidden Call-ID undecodable"
        );
        let summary = store.th_callid_summary();
        assert_eq!(
            summary.undecodable, 1,
            "one hidden leg the secret did not decode"
        );
        assert_eq!(
            summary.undecoded_with_peer, 1,
            "its caller leg, with the same From tag, was captured"
        );
        assert!(
            summary.wrong_secret_suspected(),
            "a captured caller leg that did not decode points at the secret"
        );
        Ok(())
    }

    /// The hidden leg seen BEFORE its caller leg still joins: two HEP agents
    /// with skewed clocks, or a capture that starts mid-call, show the legs in
    /// either order, and order is not evidence of anything.
    #[cfg(feature = "tls")]
    #[test]
    fn hidden_leg_seen_first_still_joins() -> Result<(), TestError> {
        use crate::sip::th_callid::encode;
        let t0 = base_ts()?;
        let caller = "a84b4c76e66710@example.com";
        let hidden = encode(
            caller,
            None,
            &crate::test_utils::th_test_secret("right"),
            "DLGCH_",
        );
        let mut store = th_store(&crate::test_utils::th_test_secret("right"))?;
        store.process_message(make_invite_tagged(&hidden, "ft1", t0)?);
        store.process_message(make_invite_tagged(
            caller,
            "ft1",
            t0 + TimeDelta::seconds(1),
        )?);
        assert_eq!(
            th_results(&store, &hidden),
            [caller],
            "seen first, the hidden leg still joins its caller leg"
        );
        assert_eq!(
            th_results(&store, caller),
            [hidden.as_str()],
            "seen second, the caller leg still joins the hidden leg"
        );
        assert_eq!(
            store.th_callid_status(&hidden),
            Some(ThCallidStatus::Decoded),
            "the order the legs arrived in does not change the status"
        );
        Ok(())
    }

    /// T7 (store level): the right secret with a different From tag does not join.
    #[cfg(feature = "tls")]
    #[test]
    fn t7_from_tag_mismatch_refuses_the_join() -> Result<(), TestError> {
        use crate::sip::th_callid::encode;
        let t0 = base_ts()?;
        let a = "a84b4c76e66710@example.com";
        let hidden = encode(
            a,
            None,
            &crate::test_utils::th_test_secret("right"),
            "DLGCH_",
        );
        let mut store = th_store(&crate::test_utils::th_test_secret("right"))?;
        store.process_message(make_invite_tagged(a, "fa", t0)?);
        store.process_message(make_invite_tagged(&hidden, "other", t0)?);
        assert!(
            th_results(&store, &hidden).is_empty(),
            "the right secret with another From tag joins nothing"
        );
        assert!(th_results(&store, a).is_empty(), "nor from the caller side");
        assert_eq!(
            store.th_callid_status(&hidden),
            Some(ThCallidStatus::Unmatched),
            "decoded but with no leg holding that Call-ID and From tag is unmatched"
        );
        Ok(())
    }

    /// T8: no secret configured: no decoded join, status `no_secret`, and the
    /// summary says so without suspecting a wrong secret.
    #[cfg(feature = "tls")]
    #[test]
    fn t8_missing_secret_reports_no_secret() -> Result<(), TestError> {
        use crate::sip::th_callid::encode;
        let t0 = base_ts()?;
        let a = "a84b4c76e66710@example.com";
        let hidden = encode(
            a,
            None,
            &crate::test_utils::th_test_secret("right"),
            "DLGCH_",
        );
        let mut store = DialogStore::new(100, false).with_th_callid(None);
        store.process_message(make_invite_tagged(a, "fa", t0)?);
        store.process_message(make_invite_tagged(&hidden, "fa", t0)?);
        assert!(
            th_results(&store, &hidden).is_empty(),
            "with no secret configured nothing joins by decoding"
        );
        assert_eq!(
            store.th_callid_status(&hidden),
            Some(ThCallidStatus::NotConfigured),
            "a hidden Call-ID with no secret configured reports no_secret"
        );
        let summary = store.th_callid_summary();
        assert_eq!(
            summary.not_configured, 1,
            "one hidden leg seen with no secret"
        );
        assert!(
            !summary.wrong_secret_suspected(),
            "no secret is not a wrong secret"
        );
        Ok(())
    }

    /// T15: fifty interleaved hidden calls inside one timing window: each
    /// hidden leg joins its own caller leg and no other.
    #[cfg(feature = "tls")]
    #[test]
    fn t15_busy_proxy_joins_each_leg_to_its_own_caller() -> Result<(), TestError> {
        use crate::sip::th_callid::encode;
        let t0 = base_ts()?;
        let mut store = th_store(&crate::test_utils::th_test_secret("right"))?;
        let mut pairs = Vec::new();
        for i in 0..50 {
            let caller = format!("call-{i:03}@example.com");
            let hidden = encode(
                &caller,
                None,
                &crate::test_utils::th_test_secret("right"),
                "DLGCH_",
            );
            let ts = t0 + TimeDelta::milliseconds(i * 7);
            store.process_message(make_invite_tagged(&caller, &format!("f{i}"), ts)?);
            pairs.push((caller, hidden));
        }
        for (i, (_, hidden)) in pairs.iter().enumerate() {
            let ts = t0 + TimeDelta::milliseconds(i as i64 * 7 + 3);
            store.process_message(make_invite_tagged(hidden, &format!("f{i}"), ts)?);
        }
        for (caller, hidden) in &pairs {
            assert_eq!(th_results(&store, hidden), [caller.as_str()], "{hidden}");
            assert_eq!(th_results(&store, caller), [hidden.as_str()], "{caller}");
        }
        assert_eq!(
            store.th_callid_summary().decoded,
            50,
            "every one of the fifty hidden legs decoded and joined"
        );
        Ok(())
    }

    // ---- OpenSIPS topology hiding: E_SIPNAB_TH_MAP mapping events ----

    /// The caller-side Call-ID of call 1 in the th-mapping capture.
    const MAP_CALLER: &str = "1-th-map@example.com";
    /// The callee-side Call-ID OpenSIPS 4.0.2 wrote for it.
    const MAP_CALLEE: &str = "DLGCH_fl0RBn4kMSMPFR0PPjk8NmETCgM-";

    fn mapping(
        caller: &str,
        callee: &str,
    ) -> Result<crate::sip::th_mapping::ThMapping, crate::sip::th_mapping::EventRefusal> {
        Ok(crate::sip::th_mapping::ThMapping {
            caller_call_id: caller.into(),
            callee_call_id: callee.into(),
        })
    }

    /// The legs `call_id` is joined to by a mapping event.
    fn mapped_to<'a>(store: &'a DialogStore, call_id: &str) -> Vec<&'a str> {
        store
            .find_correlated_scored(call_id)
            .into_iter()
            .filter(|r| r.reason == CorrelationReason::TopologyHidingMapping)
            .map(|r| r.dialog.call_id.as_str())
            .collect()
    }

    /// A mapping joins the two legs exactly, at 100, as `mapping`, whether
    /// the event arrives before the SIP or after it. The legs carry different
    /// From tags here, so nothing but the mapping can join them.
    #[test]
    fn a_mapping_joins_the_legs_whichever_arrives_first() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let invites = || -> Result<[SipMessage; 2], TestError> {
            Ok([
                make_invite_tagged(MAP_CALLER, "fa", t0)?,
                make_invite_tagged(MAP_CALLEE, "fb", t0 + TimeDelta::milliseconds(3))?,
            ])
        };
        let mut before = DialogStore::new(100, false);
        before.apply_th_mapping(mapping(MAP_CALLER, MAP_CALLEE), t0);
        for m in invites()? {
            before.process_message(m);
        }
        let mut after = DialogStore::new(100, false);
        for m in invites()? {
            after.process_message(m);
        }
        after.apply_th_mapping(mapping(MAP_CALLER, MAP_CALLEE), t0 + TimeDelta::seconds(1));
        for (when, store) in [("before", &before), ("after", &after)] {
            assert_eq!(
                mapped_to(store, MAP_CALLER),
                [MAP_CALLEE],
                "event {when} the SIP"
            );
            assert_eq!(
                mapped_to(store, MAP_CALLEE),
                [MAP_CALLER],
                "event {when} the SIP"
            );
            let r = store.find_correlated_scored(MAP_CALLEE);
            assert_eq!(r[0].score, 100, "a stated mapping scores 100 ({when})");
            assert_eq!(
                r[0].reason.method(),
                CorrelationMethod::Mapping,
                "the join says it came from a mapping ({when})"
            );
            assert_eq!(
                store.th_callid_status(MAP_CALLEE),
                Some(ThCallidStatus::Mapped),
                "the callee leg reports that it was mapped ({when})"
            );
            assert_eq!(
                store.th_callid_status(MAP_CALLER),
                None,
                "the caller leg is not a hidden leg ({when})"
            );
            let c = store.th_mapping_counts();
            assert_eq!((c.accepted, c.held, c.pending), (1, 1, 0), "{when}: {c:?}");
        }
        Ok(())
    }

    /// A repeated event, as a retransmitted INVITE raises, changes nothing.
    #[test]
    fn a_repeated_mapping_event_is_harmless() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_tagged(MAP_CALLER, "fa", t0)?);
        store.process_message(make_invite_tagged(MAP_CALLEE, "fb", t0)?);
        for _ in 0..3 {
            store.apply_th_mapping(mapping(MAP_CALLER, MAP_CALLEE), t0);
        }
        assert_eq!(
            mapped_to(&store, MAP_CALLER),
            [MAP_CALLEE],
            "one join, not three"
        );
        let c = store.th_mapping_counts();
        assert_eq!(
            (c.accepted, c.duplicate, c.held),
            (1, 2, 1),
            "the repeats are counted as duplicates: {c:?}"
        );
        Ok(())
    }

    /// A Call-ID mapped to two partners joins neither, and the hidden leg
    /// says why.
    #[test]
    fn a_conflicting_mapping_joins_nothing_and_is_reported() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let other = "DLGCH_other";
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_tagged(MAP_CALLER, "fa", t0)?);
        store.process_message(make_invite_tagged(MAP_CALLEE, "fb", t0)?);
        store.process_message(make_invite_tagged(other, "fc", t0)?);
        store.apply_th_mapping(mapping(MAP_CALLER, MAP_CALLEE), t0);
        store.apply_th_mapping(mapping(MAP_CALLER, other), t0);
        for cid in [MAP_CALLER, MAP_CALLEE, other] {
            assert!(
                mapped_to(&store, cid).is_empty(),
                "{cid} must not be joined by a mapping a conflict contradicts"
            );
        }
        assert_eq!(
            store.th_callid_status(MAP_CALLEE),
            Some(ThCallidStatus::Conflict),
            "the held mapping's callee leg reports the conflict"
        );
        assert_eq!(
            store.th_mapping_counts().conflict,
            1,
            "one conflict counted"
        );
        Ok(())
    }

    /// With no mapping event, correlation is what it was: no mapping join,
    /// no status, all counts zero.
    #[test]
    fn without_a_mapping_nothing_changes() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_tagged(MAP_CALLER, "fa", t0)?);
        store.process_message(make_invite_tagged(MAP_CALLEE, "fb", t0)?);
        assert!(
            mapped_to(&store, MAP_CALLER).is_empty(),
            "no event, no mapping join"
        );
        assert_eq!(
            store.th_mapping_counts(),
            crate::sip::th_mapping::ThMappingCounts::default(),
            "no event, no counts"
        );
        Ok(())
    }

    /// A mapping whose legs never arrive is pending, then expires once the
    /// configured lifetime of capture time has passed with neither leg in
    /// the store; refused datagrams are counted as malformed.
    #[test]
    fn a_mapping_with_no_legs_is_pending_then_expires() -> Result<(), TestError> {
        use crate::sip::th_mapping::{DEFAULT_TTL_SECS, EventRefusal};
        let t0 = base_ts()?;
        let mut store = DialogStore::new(100, false);
        store.apply_th_mapping(mapping(MAP_CALLER, MAP_CALLEE), t0);
        store.apply_th_mapping(Err(EventRefusal::NotJson), t0);
        let c = store.th_mapping_counts();
        assert_eq!(
            (c.held, c.pending, c.malformed),
            (1, 1, 1),
            "held and waiting for its legs: {c:?}"
        );
        let later = t0 + TimeDelta::seconds(i64::try_from(DEFAULT_TTL_SECS)? + 1);
        store.process_message(make_invite_tagged("unrelated@example.com", "fu", later)?);
        let c = store.th_mapping_counts();
        assert_eq!(
            (c.held, c.pending, c.expired),
            (0, 0, 1),
            "the store's traffic past the lifetime expires it: {c:?}"
        );
        Ok(())
    }

    // ── latest_message_at: the newest message, whatever the read order ──

    /// `base_ts` plus `ms` milliseconds.
    fn at_ms(ms: i64) -> Result<DateTime<Utc>, TestError> {
        Ok(base_ts()? + TimeDelta::milliseconds(ms))
    }

    /// A store fed, in this order, an INVITE for `call_id` at `first_ms` and
    /// one in-dialog request (CSeq 10, 11, ...) at each of `later_ms`.
    fn store_read_in_order(
        call_id: &str,
        first_ms: i64,
        later_ms: &[i64],
    ) -> Result<DialogStore, TestError> {
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_msg(call_id, at_ms(first_ms)?)?);
        for (i, ms) in later_ms.iter().enumerate() {
            store.process_message(make_in_dialog_filler(
                call_id,
                10 + u32::try_from(i)?,
                at_ms(*ms)?,
            )?);
        }
        Ok(store)
    }

    /// The dialog `call_id` of `store`.
    fn held<'a>(store: &'a DialogStore, call_id: &str) -> Result<&'a SipDialog, TestError> {
        Ok(store.get(call_id).ok_or("the dialog is in the store")?)
    }

    /// A dialog of one message: its newest message is that message, which is
    /// also its first and its last read, and it has lasted no time.
    #[test]
    fn a_one_message_dialogs_newest_message_is_that_message() -> Result<(), TestError> {
        let store = store_read_in_order("one@h", 1500, &[])?;
        let d = held(&store, "one@h")?;
        assert_eq!(
            d.latest_message_at,
            at_ms(1500)?,
            "the newest message of a one-message dialog is that message"
        );
        assert_eq!(
            d.created_at, d.latest_message_at,
            "its first message is its newest"
        );
        assert_eq!(
            d.updated_at, d.latest_message_at,
            "its last message read is its newest"
        );
        assert_eq!(d.duration(), TimeDelta::zero(), "one message lasts no time");
        Ok(())
    }

    /// A message newer than every earlier one moves `latest_message_at` to
    /// its timestamp.
    #[test]
    fn a_newer_message_moves_latest_message_at_forward() -> Result<(), TestError> {
        let store = store_read_in_order("newer@h", 0, &[1000, 2500])?;
        assert_eq!(
            held(&store, "newer@h")?.latest_message_at,
            at_ms(2500)?,
            "the newest of 0, 1000 and 2500 ms is 2500 ms"
        );
        Ok(())
    }

    /// A message read after a newer one does not move `latest_message_at`
    /// back to its older timestamp.
    #[test]
    fn an_older_message_read_later_does_not_move_latest_message_at_back() -> Result<(), TestError> {
        let store = store_read_in_order("older@h", 0, &[2500, 900])?;
        assert_eq!(
            held(&store, "older@h")?.latest_message_at,
            at_ms(2500)?,
            "900 ms read after 2500 ms does not move the newest back"
        );
        Ok(())
    }

    /// `updated_at` stays the last message READ: an older message read after
    /// a newer one moves it back. The live vCon export detects change through
    /// it, so this is the regression guard for keeping it.
    #[test]
    fn an_older_message_read_later_still_moves_updated_at_to_it() -> Result<(), TestError> {
        let store = store_read_in_order("read@h", 0, &[2500, 900])?;
        assert_eq!(
            held(&store, "read@h")?.updated_at,
            at_ms(900)?,
            "updated_at is the last message read, 900 ms, though 2500 ms is newer"
        );
        Ok(())
    }

    /// Messages that share one timestamp leave `latest_message_at` on it, and
    /// a dialog all of whose messages share it has lasted no time.
    #[test]
    fn messages_at_one_instant_keep_latest_message_at_on_it() -> Result<(), TestError> {
        let store = store_read_in_order("tie@h", 700, &[700, 700])?;
        let d = held(&store, "tie@h")?;
        assert_eq!(
            d.latest_message_at,
            at_ms(700)?,
            "three messages at 700 ms: the newest is 700 ms"
        );
        assert_eq!(
            d.messages.len(),
            3,
            "a message at the same instant is not a retransmission and is kept"
        );
        assert_eq!(
            d.duration(),
            TimeDelta::zero(),
            "messages at one instant last no time"
        );
        Ok(())
    }

    /// A retransmission read late with an older timestamp is still counted
    /// as one, moves `updated_at` to itself, and leaves `latest_message_at`
    /// on the newest message.
    #[test]
    fn a_late_retransmission_with_an_older_timestamp_leaves_the_newest_message()
    -> Result<(), TestError> {
        let mut store = store_read_in_order("retx-old@h", 0, &[4000])?;
        store.process_message(make_invite_msg("retx-old@h", at_ms(200)?)?);
        let d = held(&store, "retx-old@h")?;
        assert_eq!(
            d.timing.total_retransmits(),
            1,
            "counted as a retransmission"
        );
        assert_eq!(d.updated_at, at_ms(200)?, "the last message read");
        assert_eq!(d.latest_message_at, at_ms(4000)?, "the newest message");
        assert_eq!(
            d.duration(),
            TimeDelta::milliseconds(4000),
            "the duration runs to the newest message, 4000 ms, not to the retransmission at 200 ms"
        );
        Ok(())
    }

    /// A retransmission the dialog is too full to store still carries a
    /// timestamp, and a newer one moves `latest_message_at` forward.
    #[test]
    fn a_retransmission_dropped_at_the_cap_still_moves_latest_message_at() -> Result<(), TestError>
    {
        let cap = DEFAULT_MAX_MESSAGES_PER_DIALOG;
        let mut store = store_with_messages("retx-full@h", cap)?;
        store.process_message(make_invite_msg("retx-full@h", at_ms(9000)?)?);
        let d = held(&store, "retx-full@h")?;
        assert_eq!(d.messages.len(), cap, "the retransmission was not stored");
        assert_eq!(
            d.latest_message_at,
            at_ms(9000)?,
            "a dropped retransmission at 9000 ms is still the newest message"
        );
        Ok(())
    }

    /// The duration runs from the first message to the newest one, not to the
    /// last one read.
    #[test]
    fn the_duration_runs_to_the_newest_message() -> Result<(), TestError> {
        let store = store_read_in_order("dur@h", 0, &[2505, 905])?;
        assert_eq!(
            held(&store, "dur@h")?.duration(),
            TimeDelta::milliseconds(2505),
            "read order 0, 2505, 905 ms lasts 2505 ms"
        );
        Ok(())
    }

    /// A dialog whose last message read is older than the one that opened it
    /// does not report a negative duration: it lasted from that older
    /// message to the newest.
    #[test]
    fn the_duration_is_never_negative() -> Result<(), TestError> {
        let store = store_read_in_order("neg@h", 2000, &[1000])?;
        let d = held(&store, "neg@h")?;
        assert_eq!(
            d.duration(),
            TimeDelta::seconds(1),
            "1 s to 2 s, oldest to newest: {:?}",
            d.duration()
        );
        Ok(())
    }

    /// A store holding `call_id` with `keep_messages_per_idle_dialog() + 5`
    /// messages: the newest at `newest_ms`, and an older one at `last_read_ms`
    /// read last.
    fn idle_candidate(
        call_id: &str,
        newest_ms: i64,
        last_read_ms: i64,
    ) -> Result<DialogStore, TestError> {
        let mut later: Vec<i64> = (1..i64::try_from(keep_messages_per_idle_dialog() + 3)?)
            .map(|i| i * 10)
            .collect();
        later.push(newest_ms);
        later.push(last_read_ms);
        store_read_in_order(call_id, 0, &later)
    }

    /// Quiet EXACTLY the idle limit since its newest message is not idle past
    /// it, although the last message read is older still.
    #[test]
    fn quiet_exactly_the_idle_limit_since_the_newest_message_is_not_compacted()
    -> Result<(), TestError> {
        let mut store = idle_candidate("edge@h", 20_000, 5_000)?;
        let now = at_ms(20_000)? + idle_compact_after();
        let stats = store.compact_idle(now);
        assert_eq!(stats.dialogs_compacted, 0, "{stats:?}");
        Ok(())
    }

    /// One millisecond past the idle limit since the newest message is idle.
    #[test]
    fn quiet_one_millisecond_past_the_idle_limit_is_compacted() -> Result<(), TestError> {
        let mut store = idle_candidate("past@h", 20_000, 5_000)?;
        let now = at_ms(20_001)? + idle_compact_after();
        let stats = store.compact_idle(now);
        assert_eq!(stats.dialogs_compacted, 1, "{stats:?}");
        assert_eq!(
            held(&store, "past@h")?.messages.len(),
            keep_messages_per_idle_dialog(),
            "300 s since the newest message is not idle, though 699 s since the last read is"
        );
        Ok(())
    }

    /// An older message read last does not make a dialog idle: idleness is
    /// measured from the newest message, 300 s before the sweep, not from the
    /// last one read, past the limit.
    #[test]
    fn an_older_message_read_last_does_not_make_a_dialog_idle() -> Result<(), TestError> {
        let mut store = idle_candidate("recent@h", 400_000, 1_000)?;
        let now = at_ms(700_000)?;
        assert!(now - at_ms(1_000)? > idle_compact_after(), "the fixture");
        let stats = store.compact_idle(now);
        assert_eq!(stats.dialogs_compacted, 0, "{stats:?}");
        Ok(())
    }

    /// A dialog whose newest message is inside the active window is active,
    /// though the message read last is far older.
    #[test]
    fn a_dialog_with_a_recent_newest_message_is_active() -> Result<(), TestError> {
        let store = store_read_in_order("live@h", 0, &[900_000, 1_000])?;
        let now = at_ms(900_000)? + active_idle_window() - TimeDelta::seconds(1);
        assert!(now - at_ms(1_000)? > active_idle_window(), "the fixture");
        assert_eq!(
            store.active_dialog_count_at(now),
            1,
            "inside the active window from the newest message"
        );
        Ok(())
    }

    /// A dialog whose newest message is past the active window is not active.
    #[test]
    fn a_dialog_whose_newest_message_is_past_the_window_is_not_active() -> Result<(), TestError> {
        let store = store_read_in_order("gone@h", 0, &[900_000, 1_000])?;
        let now = at_ms(900_001)? + active_idle_window();
        assert_eq!(
            store.active_dialog_count_at(now),
            0,
            "past the active window from the newest message"
        );
        Ok(())
    }

    /// Exactly the active window since its newest message is still active.
    #[test]
    fn exactly_the_active_window_since_the_newest_message_is_active() -> Result<(), TestError> {
        let store = store_read_in_order("rim@h", 0, &[900_000, 1_000])?;
        let now = at_ms(900_000)? + active_idle_window();
        assert_eq!(
            store.active_dialog_count_at(now),
            1,
            "exactly the active window from the newest message is still inside it"
        );
        Ok(())
    }

    /// The concurrent-call count measures from the newest message as well.
    #[test]
    fn the_call_count_measures_from_the_newest_message() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_msg("up@h", at_ms(0)?)?);
        store.process_message(make_200_ok("up@h", at_ms(900_000)?)?);
        store.process_message(make_in_dialog_filler("up@h", 10, at_ms(1_000)?)?);
        assert_eq!(
            held(&store, "up@h")?.state(),
            &DialogState::InCall,
            "the fixture is an answered call"
        );
        let now = at_ms(900_000)? + active_idle_window() - TimeDelta::seconds(1);
        assert_eq!(
            store.active_call_count_at(now),
            1,
            "the call is up and its newest message is inside the window"
        );
        Ok(())
    }

    /// The store's own clock, for the counts asked without a time, is its
    /// newest message: a dialog read last with an old stamp does not wind it
    /// back so far that a dialog past the window still counts.
    #[test]
    fn the_store_clock_is_its_newest_message() -> Result<(), TestError> {
        let mut store = store_read_in_order("clock@h", 0, &[5_000_000, 1_000])?;
        store.process_message(make_invite_msg("stale@h", at_ms(10_000)?)?);
        assert!(
            at_ms(5_000_000)? - at_ms(10_000)? > active_idle_window(),
            "the fixture"
        );
        // clock@h is active at its own newest message; stale@h is far behind it.
        assert_eq!(
            store.active_dialog_count(),
            1,
            "the store clock is clock@h's newest message, so only clock@h is active"
        );
        Ok(())
    }

    /// A call tree's last activity is the newest message of any of its legs.
    #[test]
    fn a_call_trees_last_activity_is_the_newest_message() -> Result<(), TestError> {
        let store = store_read_in_order("tree@h", 0, &[7_000, 2_000])?;
        let tree = store
            .correlation_tree("tree@h", 10)
            .ok_or("a tree for the root")?;
        assert_eq!(
            tree.last_activity,
            Some(at_ms(7_000)?),
            "the tree's last activity is the root's newest message, 7 s, not its last read, 2 s"
        );
        Ok(())
    }

    /// The change-tracking page orders by change: a message with an older
    /// stamp read later is a later change.
    #[test]
    fn the_tail_page_orders_by_the_last_message_read() -> Result<(), TestError> {
        let mut store = store_read_in_order("moved@h", 0, &[10_000, 2_000])?;
        store.process_message(make_invite_msg("still@h", at_ms(5_000)?)?);
        let (page, _) = store.tail_page(None, 10);
        let order: Vec<&str> = page.iter().map(|d| d.call_id.as_str()).collect();
        assert_eq!(
            order,
            ["moved@h", "still@h"],
            "the tail page orders by change: moved@h last changed at change 3, still@h at change 4"
        );
        Ok(())
    }

    /// One call read out of timestamp order across two legs merges, under
    /// every assignment of its legs to workers, to the dialog one store
    /// builds: the newest message is the newest of either leg, and the last
    /// one read is the last one read.
    #[test]
    fn a_merge_keeps_the_newest_message_of_a_call_read_out_of_order() -> Result<(), TestError> {
        let mut seq = Vec::new();
        for n in 0..=4u32 {
            seq.push((0, parity_msg("ooo@h", n, 10 * i64::from(n), u64::from(n))?));
        }
        seq.push((1, parity_msg("ooo@h", 5, 15, 5)?));
        let serial = assert_every_assignment_merges_to_serial(&seq, &[], 2, 1000, true)?;
        let d = held(&serial, "ooo@h")?;
        assert_eq!(
            d.latest_message_at,
            base_ts()? + TimeDelta::seconds(40),
            "the newest message is 40 s, from leg 0, whichever worker held it"
        );
        assert_eq!(
            d.updated_at,
            base_ts()? + TimeDelta::seconds(15),
            "the last message read is the 15 s one on leg 1"
        );
        Ok(())
    }

    /// A merge replays a sweep that finds a call quiet past the limit since
    /// its last message read but not since its newest: one store keeps every
    /// message, and so does every assignment of its legs to workers.
    #[test]
    fn a_merge_measures_idleness_from_the_newest_message() -> Result<(), TestError> {
        let mut seq = Vec::new();
        for n in 0..=30u32 {
            seq.push((0, parity_msg("quiet@h", n, i64::from(n), u64::from(n))?));
        }
        seq.push((1, parity_msg("quiet@h", 31, 1, 31)?));
        seq.push((1, parity_msg("other@h", 0, 629, 32)?));
        let sweeps = [(32, base_ts()? + TimeDelta::seconds(629))];
        let serial = assert_every_assignment_merges_to_serial(&seq, &sweeps, 2, 1000, true)?;
        assert_eq!(
            held(&serial, "quiet@h")?.messages.len(),
            32,
            "599 s after the newest message nothing is compacted"
        );
        assert_eq!(
            serial.total_idle_messages_evicted(),
            0,
            "no message was evicted"
        );
        Ok(())
    }

    /// The merge's shortcut, which skips the replay for a fragment no sweep
    /// compacts, finds no compaction due for a dialog quiet past the limit
    /// only since its last message read.
    #[test]
    fn no_compaction_is_due_for_a_dialog_recent_by_its_newest_message() -> Result<(), TestError> {
        let mut store = DialogStore::new(1000, true);
        for n in 0..=30u32 {
            store.process_message(parity_msg("due@h", n, i64::from(n), u64::from(n))?);
        }
        store.process_message(parity_msg("due@h", 31, 1, 31)?);
        let d = held(&store, "due@h")?;
        let sweeps = [(Some(40u64), base_ts()? + TimeDelta::seconds(629))];
        let due = compaction_due(
            d,
            &|m: &SipMessage| read_index(m),
            &sweeps,
            keep_messages_per_idle_dialog(),
        );
        assert!(!due, "629 s is 599 s after the newest message");
        Ok(())
    }

    // ── 3c: the tail cursor follows the change sequence ──────────────────

    use crate::cursor::{format_tail_cursor, parse_tail_cursor};

    /// The page after `cursor` (from the start without one), as Call-IDs,
    /// and its next cursor.
    fn tail_ids(
        store: &DialogStore,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<String>, Option<String>), TestError> {
        let parsed = cursor.map(parse_tail_cursor).transpose()?;
        let (page, next) = store.tail_page(parsed.as_ref(), limit);
        Ok((page.iter().map(|d| d.call_id.clone()).collect(), next))
    }

    /// A message stamped OLDER than every row of a page already handed out
    /// still brings its dialog back after that page's cursor: the cursor
    /// names a change, not a time.
    #[test]
    fn a_dialog_whose_new_message_is_older_comes_back_after_the_cursor() -> Result<(), TestError> {
        let mut store = store_read_in_order("late@h", 10_000, &[])?;
        store.process_message(make_invite_msg("other@h", at_ms(20_000)?)?);
        let (first, cursor) = tail_ids(&store, None, 10)?;
        assert_eq!(first, ["late@h", "other@h"], "the first page holds both");
        store.process_message(make_in_dialog_filler("late@h", 10, at_ms(1_000)?)?);
        let (again, _) = tail_ids(&store, cursor.as_deref(), 10)?;
        assert_eq!(
            again,
            ["late@h"],
            "late@h changed after the cursor, at 1 s, older than every row the cursor saw"
        );
        Ok(())
    }

    /// The page orders by change: the dialog changed last comes last,
    /// whatever its timestamps.
    #[test]
    fn the_tail_page_orders_by_change() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let (ids, _) = tail_ids(&store, None, 10)?;
        assert_eq!(
            ids,
            ["mid@h", "new@h", "old@h"],
            "mid, new and old were read in that order"
        );
        Ok(())
    }

    /// The next cursor is a version-2 cursor naming the last row's change.
    #[test]
    fn the_next_cursor_names_the_last_rows_change() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let (page, next) = store.tail_page(None, 2);
        let last = page.last().ok_or("a row")?;
        assert_eq!(
            next,
            Some(format_tail_cursor(last.change_seq)),
            "next_cursor resumes after the last row returned"
        );
        assert_eq!(
            next.as_deref(),
            Some("v2:2"),
            "the second change of a fresh store is change 2"
        );
        Ok(())
    }

    /// Paging one row at a time visits every dialog once and then stops.
    #[test]
    fn paging_by_change_visits_every_dialog_once() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let mut cursor: Option<String> = None;
        let mut seen = Vec::new();
        for _ in 0..10 {
            let (ids, next) = tail_ids(&store, cursor.as_deref(), 1)?;
            if ids.is_empty() {
                break;
            }
            seen.extend(ids);
            cursor = next;
        }
        assert_eq!(
            seen,
            ["mid@h", "new@h", "old@h"],
            "each dialog once, in change order"
        );
        Ok(())
    }

    /// A dialog changed twice after the cursor comes back once, at its later
    /// change.
    #[test]
    fn a_dialog_changed_twice_comes_back_once() -> Result<(), TestError> {
        let mut store = store_read_in_order("twice@h", 0, &[])?;
        let (_, cursor) = tail_ids(&store, None, 10)?;
        store.process_message(make_in_dialog_filler("twice@h", 10, at_ms(500)?)?);
        store.process_message(make_in_dialog_filler("twice@h", 11, at_ms(400)?)?);
        let (ids, next) = tail_ids(&store, cursor.as_deref(), 10)?;
        assert_eq!(ids, ["twice@h"], "one row for one dialog");
        assert_eq!(next.as_deref(), Some("v2:3"), "its last change is change 3");
        Ok(())
    }

    /// Every processed message is a change, numbered one above the last,
    /// whichever dialog it lands in.
    #[test]
    fn every_message_is_the_next_change() -> Result<(), TestError> {
        let mut store = store_read_in_order("a@h", 0, &[100])?;
        store.process_message(make_invite_msg("b@h", at_ms(50)?)?);
        assert_eq!(
            held(&store, "a@h")?.change_seq,
            2,
            "a@h: two messages, changes 1 and 2"
        );
        assert_eq!(held(&store, "b@h")?.change_seq, 3, "b@h: the third message");
        Ok(())
    }

    /// A cursor past the last change returns nothing and no cursor.
    #[test]
    fn a_cursor_past_the_last_change_returns_nothing() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let (ids, next) = tail_ids(&store, Some("v2:99"), 10)?;
        assert!(ids.is_empty(), "nothing changed after change 99: {ids:?}");
        assert_eq!(next, None, "no row, no cursor");
        Ok(())
    }

    /// The cursor of the last row returns nothing more until something
    /// changes.
    #[test]
    fn the_last_rows_cursor_returns_nothing_more() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let (_, next) = tail_ids(&store, None, 10)?;
        let (ids, _) = tail_ids(&store, next.as_deref(), 10)?;
        assert!(ids.is_empty(), "nothing after the last change: {ids:?}");
        Ok(())
    }

    /// A message that opens no dialog is no change: the next change keeps
    /// the next number.
    #[test]
    fn a_message_that_opens_nothing_is_no_change() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let mut orphan = make_invite_msg("x@h", at_ms(0)?)?;
        orphan
            .headers
            .retain(|h| !h.name.eq_ignore_ascii_case("Call-ID"));
        assert!(orphan.call_id().is_none(), "the message carries no Call-ID");
        store.process_message(orphan);
        store.process_message(make_invite_msg("y@h", at_ms(1)?)?);
        assert_eq!(
            held(&store, "y@h")?.change_seq,
            1,
            "the first change is y@h's"
        );
        Ok(())
    }

    /// A dialog refused at capacity is no change and never appears.
    #[test]
    fn a_dialog_refused_at_capacity_is_no_change() -> Result<(), TestError> {
        let mut store = DialogStore::new(1, false);
        store.process_message(make_invite_msg("kept@h", at_ms(0)?)?);
        store.process_message(make_invite_msg("refused@h", at_ms(1)?)?);
        let (ids, next) = tail_ids(&store, None, 10)?;
        assert_eq!(ids, ["kept@h"], "the refused dialog is not held");
        assert_eq!(next.as_deref(), Some("v2:1"), "the refusal took no number");
        Ok(())
    }

    /// The sequence does not restart at `clear`, so a cursor from before it
    /// still names a point before every later change.
    #[test]
    fn the_change_sequence_survives_a_clear() -> Result<(), TestError> {
        let mut store = store_of_three_updates()?;
        let (_, cursor) = tail_ids(&store, None, 10)?;
        store.clear();
        store.process_message(make_invite_msg("after@h", at_ms(0)?)?);
        let (ids, _) = tail_ids(&store, cursor.as_deref(), 10)?;
        assert_eq!(
            ids,
            ["after@h"],
            "the dialog after the clear is after the cursor"
        );
        Ok(())
    }

    /// A retransmission is a change, even stamped before every message the
    /// cursor saw: the retransmission arm stamps the dialog as the other arm
    /// does.
    #[test]
    fn a_retransmission_is_a_change() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        let invite = make_invite_msg("rt@h", at_ms(0)?)?;
        store.process_message(invite.clone());
        let (_, cursor) = tail_ids(&store, None, 10)?;
        let mut copy = invite;
        copy.timestamp = at_ms(-10)?;
        store.process_message(copy);
        assert!(
            store
                .get("rt@h")
                .is_some_and(|d| d.messages.iter().any(|m| m.is_retransmission)),
            "the copy was read as a retransmission"
        );
        let (ids, _) = tail_ids(&store, cursor.as_deref(), 10)?;
        assert_eq!(ids, ["rt@h"], "the retransmission changed the dialog");
        Ok(())
    }

    /// Two dialogs whose messages share one timestamp keep the order they
    /// changed in.
    #[test]
    fn one_instant_two_dialogs_keep_their_change_order() -> Result<(), TestError> {
        let mut store = DialogStore::new(100, false);
        store.process_message(make_invite_msg("z@h", at_ms(0)?)?);
        store.process_message(make_invite_msg("a@h", at_ms(0)?)?);
        let (ids, _) = tail_ids(&store, None, 10)?;
        assert_eq!(ids, ["z@h", "a@h"], "change order, not Call-ID order");
        Ok(())
    }

    /// A version-1 cursor still pages on `updated_at`, and hands back a
    /// version-2 cursor.
    #[test]
    fn a_version_1_cursor_still_works_and_hands_back_version_2() -> Result<(), TestError> {
        let store = store_of_three_updates()?;
        let v1 = crate::cursor::format_cursor(base_ts()? + TimeDelta::seconds(1), "mid@h");
        let (ids, next) = tail_ids(&store, Some(&v1), 10)?;
        assert_eq!(
            ids,
            ["new@h"],
            "only rows updated after the version-1 cursor"
        );
        assert_eq!(next.as_deref(), Some("v2:2"), "new@h was the second change");
        Ok(())
    }

    /// A merge of worker stores numbers the merged dialogs' changes afresh,
    /// one each, in the merged order.
    #[test]
    fn a_merge_numbers_every_dialog_once() -> Result<(), TestError> {
        let mut a = DialogStore::new(100, false);
        a.process_message(make_invite_msg("m1@h", at_ms(0)?)?);
        a.process_message(make_in_dialog_filler("m1@h", 10, at_ms(5)?)?);
        let mut b = DialogStore::new(100, false);
        b.process_message(make_invite_msg("m2@h", at_ms(1)?)?);
        a.merge_replaying([b], |_, ts| ts, &[]);
        let mut seqs: Vec<u64> = a.iter().map(|d| d.change_seq).collect();
        seqs.sort_unstable();
        seqs.dedup();
        assert_eq!(seqs.len(), 2, "two dialogs, two numbers: {seqs:?}");
        let (ids, _) = tail_ids(&a, None, 10)?;
        assert_eq!(ids, ["m1@h", "m2@h"], "the merged order, m1 first");
        Ok(())
    }

    // ── 3c: earliest_message_at, the oldest message ─────────────────────

    /// A message older than the first one read moves `earliest_message_at`
    /// back to it, and `created_at` stays on the first one read.
    #[test]
    fn an_older_message_read_later_moves_earliest_back() -> Result<(), TestError> {
        let store = store_read_in_order("back@h", 5_000, &[1_000])?;
        let d = held(&store, "back@h")?;
        assert_eq!(
            d.earliest_message_at,
            at_ms(1_000)?,
            "the oldest message, at 1 s"
        );
        assert_eq!(
            d.created_at,
            at_ms(5_000)?,
            "created_at stays on the first read, 5 s"
        );
        Ok(())
    }

    /// The duration runs from the oldest message to the newest.
    #[test]
    fn the_duration_runs_from_the_oldest_message() -> Result<(), TestError> {
        let store = store_read_in_order("span@h", 5_000, &[1_000, 7_000])?;
        assert_eq!(
            held(&store, "span@h")?.duration(),
            TimeDelta::seconds(6),
            "1 s to 7 s; from the first read, 5 s, it would be 2 s"
        );
        Ok(())
    }

    /// A newer message does not move `earliest_message_at`.
    #[test]
    fn a_newer_message_leaves_earliest_alone() -> Result<(), TestError> {
        let store = store_read_in_order("fwd@h", 1_000, &[2_000, 3_000])?;
        assert_eq!(
            held(&store, "fwd@h")?.earliest_message_at,
            at_ms(1_000)?,
            "the INVITE at 1 s stays the oldest"
        );
        Ok(())
    }

    /// Messages at one instant keep `earliest_message_at` on it.
    #[test]
    fn messages_at_one_instant_keep_earliest_on_it() -> Result<(), TestError> {
        let store = store_read_in_order("same@h", 2_000, &[2_000, 2_000])?;
        let d = held(&store, "same@h")?;
        assert_eq!(
            d.earliest_message_at,
            at_ms(2_000)?,
            "every message is at 2 s"
        );
        assert_eq!(d.duration(), TimeDelta::zero(), "they last no time");
        Ok(())
    }

    /// A retransmission dropped at the message cap still moves
    /// `earliest_message_at` back: it is a message of the dialog.
    #[test]
    fn a_retransmission_dropped_at_the_cap_moves_earliest_back() -> Result<(), TestError> {
        let mut store = store_read_in_order("rtx@h", 3_000, &[])?;
        let dialog = store.get_mut("rtx@h").ok_or("held")?;
        let mut copy = dialog.messages.first().ok_or("the INVITE")?.clone();
        copy.timestamp = at_ms(500)?;
        advance_dialog(dialog, copy, 1);
        assert_eq!(
            dialog.messages.len(),
            1,
            "the copy was dropped at the cap of 1"
        );
        assert_eq!(
            dialog.earliest_message_at,
            at_ms(500)?,
            "the dropped copy at 0.5 s is the oldest message"
        );
        Ok(())
    }

    /// One call read out of timestamp order merges, under every assignment of
    /// its legs to workers, to the dialog one store builds: the oldest
    /// message is the oldest of either leg.
    #[test]
    fn a_merge_keeps_the_oldest_message_of_a_call_read_out_of_order() -> Result<(), TestError> {
        let mut seq = Vec::new();
        for n in 0..=4u32 {
            seq.push((
                0,
                parity_msg("old@h", n, 20 + 10 * i64::from(n), u64::from(n))?,
            ));
        }
        seq.push((1, parity_msg("old@h", 5, 5, 5)?));
        let serial = assert_every_assignment_merges_to_serial(&seq, &[], 2, 1000, true)?;
        assert_eq!(
            held(&serial, "old@h")?.earliest_message_at,
            base_ts()? + TimeDelta::seconds(5),
            "the oldest message is 5 s, from leg 1, whichever worker held it"
        );
        Ok(())
    }

    /// A call tree's first activity is the root's oldest message.
    #[test]
    fn a_call_trees_first_activity_is_the_oldest_message() -> Result<(), TestError> {
        let store = store_read_in_order("tree0@h", 4_000, &[1_500])?;
        let tree = store
            .correlation_tree("tree0@h", 10)
            .ok_or("a tree for the root")?;
        assert_eq!(
            tree.first_activity,
            Some(at_ms(1_500)?),
            "the root's oldest message, 1.5 s, not its first read, 4 s"
        );
        Ok(())
    }

    /// A full fragment whose oldest message is one it counted but could not
    /// keep folds that message's timestamp into the merged dialog's
    /// `earliest_message_at`: the replay never sees the message itself.
    #[test]
    fn a_full_fragment_folds_its_unkept_oldest_message() -> Result<(), TestError> {
        const CAP: usize = 2;
        let mut store = DialogStore::new(100, false);
        store.process_message(read_as(make_invite_msg("fold@h", at_ms(5_000)?)?, 0));
        store.process_message(read_as(
            make_in_dialog_filler("fold@h", 10, at_ms(6_000)?)?,
            1,
        ));
        store.process_message(read_as(
            make_in_dialog_filler("fold@h", 11, at_ms(1_000)?)?,
            2,
        ));
        let mut full = store.dialogs.swap_remove("fold@h").ok_or("full fragment")?;
        full.messages.truncate(CAP);
        let mut other_store = DialogStore::new(100, false);
        other_store.process_message(read_as(
            make_in_dialog_filler("fold@h", 12, at_ms(7_000)?)?,
            3,
        ));
        let other = other_store
            .dialogs
            .swap_remove("fold@h")
            .ok_or("other fragment")?;
        let (mut merged, _) = rebuild_in_read_order(vec![full, other], &read_index, CAP, &[], true);
        let merged = merged.pop().ok_or("one call")?;
        assert_eq!(
            merged.earliest_message_at,
            at_ms(1_000)?,
            "the unkept message at 1 s is the oldest; the kept ones start at 5 s"
        );
        Ok(())
    }
}

/// DEDUP-1: which arriving message is a copy of a stored one, and what a
/// copy does to its dialog.
#[cfg(test)]
mod copy_tests {
    use super::*;
    use crate::capture::parse::InputOrigin;
    use crate::net::TransportProto;
    use crate::sip::message::origin_bit;

    type TestError = Box<dyn std::error::Error>;

    /// A message of call `c@example.com`: `first_line`, CSeq `cseq`, top-Via
    /// branch `branch`, `extra` appended to the headers.
    fn msg(
        first_line: &str,
        cseq: &str,
        branch: &str,
        extra: &str,
        origin: Option<InputOrigin>,
        ms: i64,
    ) -> Result<SipMessage, TestError> {
        let raw = format!(
            "{first_line}\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK{branch}\r\n\
             From: <sip:a@example.com>;tag=f\r\nTo: <sip:b@example.com>\r\n\
             Call-ID: c@example.com\r\nCSeq: {cseq}\r\n{extra}Content-Length: 0\r\n\r\n"
        );
        let ts = chrono::DateTime::from_timestamp_millis(1_700_000_000_000 + ms).ok_or("ts")?;
        let ip = std::net::IpAddr::from([192, 0, 2, 1]);
        let mut m = crate::sip::parser::parse_sip(
            raw.as_bytes(),
            ts,
            ip,
            ip,
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse: {e:?}"))?;
        m.input_origin = origin;
        Ok(m)
    }

    /// The INVITE of these tests from `origin` at `ms`.
    fn invite(origin: Option<InputOrigin>, ms: i64) -> Result<SipMessage, TestError> {
        msg(
            "INVITE sip:b@example.com SIP/2.0",
            "1 INVITE",
            "x1",
            "",
            origin,
            ms,
        )
    }

    /// Its 200 OK.
    fn ok(origin: Option<InputOrigin>, ms: i64) -> Result<SipMessage, TestError> {
        msg("SIP/2.0 200 OK", "1 INVITE", "x1", "", origin, ms)
    }

    const W: Option<InputOrigin> = Some(InputOrigin::Wire);
    const H: Option<InputOrigin> = Some(InputOrigin::Hep);

    /// A dialog opened by `first`, with `rest` advanced into it in order.
    fn dialog(first: SipMessage, rest: Vec<SipMessage>) -> Result<SipDialog, TestError> {
        let mut d = open_dialog(&first).ok_or("opens")?;
        for m in rest {
            advance_dialog(&mut d, m, DEFAULT_MAX_MESSAGES_PER_DIALOG);
        }
        Ok(d)
    }

    // SUCCESS

    #[test]
    fn a_hep_report_of_a_wire_message_is_a_copy() -> Result<(), TestError> {
        assert_eq!(copy_of(&[invite(W, 0)?], &invite(H, 1)?), Some(0), "copy");
        Ok(())
    }

    #[test]
    fn a_wire_capture_of_a_hep_report_is_a_copy() -> Result<(), TestError> {
        assert_eq!(copy_of(&[invite(H, 0)?], &invite(W, 1)?), Some(0), "copy");
        Ok(())
    }

    #[test]
    fn a_response_copy_is_found() -> Result<(), TestError> {
        assert_eq!(
            copy_of(&[invite(W, 0)?, ok(W, 50)?], &ok(H, 51)?),
            Some(1),
            "the 200"
        );
        Ok(())
    }

    #[test]
    fn the_nearest_original_in_time_is_chosen() -> Result<(), TestError> {
        let stored = [invite(W, 0)?, invite(W, 500)?];
        assert_eq!(
            copy_of(&stored, &invite(H, 480)?),
            Some(1),
            "the nearer one"
        );
        assert_eq!(copy_of(&stored, &invite(H, 20)?), Some(0), "the nearer one");
        Ok(())
    }

    #[test]
    fn a_copy_adds_its_source_to_the_original() -> Result<(), TestError> {
        let d = dialog(invite(W, 0)?, vec![invite(H, 1)?])?;
        assert_eq!(d.messages.len(), 1, "one message stored");
        assert_eq!(
            d.messages[0].sources(),
            origin_bit(InputOrigin::Wire) | origin_bit(InputOrigin::Hep),
            "both sources"
        );
        Ok(())
    }

    /// A dialog whose messages came from one source is not searched for
    /// copies. The first message of another source is one all the same, with
    /// however many before it, and so is what a third source adds.
    #[test]
    fn a_copy_is_found_behind_a_long_run_from_one_source() -> Result<(), TestError> {
        let ringing = |i: usize, origin| {
            let branch = format!("y{i}");
            msg("SIP/2.0 180 Ringing", "1 INVITE", &branch, "", origin, 1)
        };
        for first in [W, None] {
            let run: Result<Vec<_>, _> = (0..=COPY_LOOKBACK).map(|i| ringing(i, W)).collect();
            let mut d = dialog(invite(first, 0)?, run?)?;
            let stored = d.messages.len();
            for origin in [H, Some(InputOrigin::Uprobe)] {
                let copy = ringing(COPY_LOOKBACK, origin)?;
                advance_dialog(&mut d, copy, DEFAULT_MAX_MESSAGES_PER_DIALOG);
                assert_eq!(d.messages.len(), stored, "{first:?}, {origin:?}: a copy");
            }
            let again = ringing(COPY_LOOKBACK, W)?;
            advance_dialog(&mut d, again, DEFAULT_MAX_MESSAGES_PER_DIALOG);
            assert_eq!(
                d.messages.len(),
                stored + 1,
                "{first:?}: the wire's second one is a retransmission"
            );
        }
        Ok(())
    }

    /// Compaction drops messages, and a copy of one that stays is still one.
    #[test]
    fn a_copy_is_found_after_compaction() -> Result<(), TestError> {
        let ringing = |i: usize, origin| {
            let branch = format!("y{i}");
            msg("SIP/2.0 180 Ringing", "1 INVITE", &branch, "", origin, 1)
        };
        let run: Result<Vec<_>, _> = (0..COPY_LOOKBACK).map(|i| ringing(i, W)).collect();
        let mut d = dialog(invite(None, 0)?, run?)?;
        let now = d.latest_message_at + chrono::TimeDelta::days(400);
        assert!(compact_dialog(&mut d, now) > 0, "the fixture compacts");
        let stored = d.messages.len();
        let copy = ringing(COPY_LOOKBACK - 1, H)?;
        advance_dialog(&mut d, copy, DEFAULT_MAX_MESSAGES_PER_DIALOG);
        assert_eq!(d.messages.len(), stored, "a copy of the newest message");
        Ok(())
    }

    #[test]
    fn a_copy_is_not_a_retransmission() -> Result<(), TestError> {
        let d = dialog(invite(W, 0)?, vec![invite(H, 1)?])?;
        assert_eq!(d.timing.total_retransmits(), 0, "no retransmission");
        assert!(!d.messages[0].is_retransmission, "not marked");
        Ok(())
    }

    #[test]
    fn a_copy_moves_the_dialogs_times() -> Result<(), TestError> {
        let d = dialog(invite(W, 0)?, vec![invite(H, 700)?])?;
        assert_eq!(
            d.latest_message_at,
            d.messages[0].timestamp + chrono::TimeDelta::milliseconds(700),
            "latest"
        );
        assert_eq!(d.updated_at, d.latest_message_at, "activity");
        Ok(())
    }

    #[test]
    fn a_copy_that_came_first_moves_the_earliest_time() -> Result<(), TestError> {
        let d = dialog(invite(W, 500)?, vec![invite(H, 100)?])?;
        assert_eq!(
            d.earliest_message_at,
            d.messages[0].timestamp - chrono::TimeDelta::milliseconds(400),
            "earliest"
        );
        Ok(())
    }

    #[test]
    fn a_copy_of_the_answer_does_not_answer_twice() -> Result<(), TestError> {
        let d = dialog(invite(W, 0)?, vec![ok(W, 50)?, ok(H, 51)?])?;
        assert_eq!(d.messages.len(), 2, "INVITE and one 200");
        assert_eq!(d.final_status_code(), Some(200), "answered");
        Ok(())
    }

    // FAILURE: not copies

    #[test]
    fn the_same_source_twice_is_not_a_copy() -> Result<(), TestError> {
        assert_eq!(
            copy_of(&[invite(W, 0)?], &invite(W, 500)?),
            None,
            "a retransmission"
        );
        Ok(())
    }

    #[test]
    fn the_same_source_twice_stays_a_retransmission() -> Result<(), TestError> {
        let d = dialog(invite(W, 0)?, vec![invite(W, 500)?])?;
        assert_eq!(d.messages.len(), 2, "both stored");
        assert_eq!(d.timing.total_retransmits(), 1, "one retransmission");
        Ok(())
    }

    #[test]
    fn different_bytes_are_not_a_copy() -> Result<(), TestError> {
        let changed = msg(
            "INVITE sip:b@example.com SIP/2.0",
            "1 INVITE",
            "x1",
            "Max-Forwards: 69\r\n",
            H,
            1,
        )?;
        assert_eq!(copy_of(&[invite(W, 0)?], &changed), None, "a rewrite");
        Ok(())
    }

    #[test]
    fn another_branch_is_not_a_copy() -> Result<(), TestError> {
        let other = msg(
            "INVITE sip:b@example.com SIP/2.0",
            "1 INVITE",
            "x2",
            "",
            H,
            1,
        )?;
        assert_eq!(
            copy_of(&[invite(W, 0)?], &other),
            None,
            "another transaction"
        );
        Ok(())
    }

    #[test]
    fn another_cseq_is_not_a_copy() -> Result<(), TestError> {
        let other = msg(
            "INVITE sip:b@example.com SIP/2.0",
            "2 INVITE",
            "x1",
            "",
            H,
            1,
        )?;
        assert_eq!(copy_of(&[invite(W, 0)?], &other), None, "another request");
        Ok(())
    }

    #[test]
    fn another_status_is_not_a_copy() -> Result<(), TestError> {
        let ringing = msg("SIP/2.0 180 Ringing", "1 INVITE", "x1", "", H, 51)?;
        assert_eq!(copy_of(&[ok(W, 50)?], &ringing), None, "another response");
        Ok(())
    }

    #[test]
    fn a_report_outside_the_window_is_not_a_copy() -> Result<(), TestError> {
        assert_eq!(
            copy_of(&[invite(W, 0)?], &invite(H, 2_001)?),
            None,
            "too late"
        );
        assert_eq!(
            copy_of(&[invite(W, 2_001)?], &invite(H, 0)?),
            None,
            "too early"
        );
        Ok(())
    }

    #[test]
    fn a_message_without_an_origin_is_never_a_copy() -> Result<(), TestError> {
        assert_eq!(
            copy_of(&[invite(W, 0)?], &invite(None, 1)?),
            None,
            "unknown source"
        );
        Ok(())
    }

    #[test]
    fn a_stored_message_without_an_origin_is_never_copied() -> Result<(), TestError> {
        assert_eq!(
            copy_of(&[invite(None, 0)?], &invite(H, 1)?),
            None,
            "unknown original"
        );
        Ok(())
    }

    #[test]
    fn an_original_both_sources_gave_takes_no_third_copy() -> Result<(), TestError> {
        let d = dialog(invite(W, 0)?, vec![invite(H, 1)?, invite(H, 2)?])?;
        assert_eq!(d.messages.len(), 2, "the third is HEP's retransmission");
        assert_eq!(d.timing.total_retransmits(), 1, "one retransmission");
        Ok(())
    }

    // EDGE

    #[test]
    fn exactly_at_the_window_is_a_copy() -> Result<(), TestError> {
        assert_eq!(
            copy_of(&[invite(W, 0)?], &invite(H, 2_000)?),
            Some(0),
            "at 2 s"
        );
        Ok(())
    }

    #[test]
    fn the_same_instant_is_a_copy() -> Result<(), TestError> {
        assert_eq!(copy_of(&[invite(W, 0)?], &invite(H, 0)?), Some(0), "at 0 s");
        Ok(())
    }

    #[test]
    fn each_copy_of_a_retransmission_finds_its_own_original() -> Result<(), TestError> {
        let d = dialog(
            invite(W, 0)?,
            vec![invite(H, 1)?, invite(W, 500)?, invite(H, 501)?],
        )?;
        assert_eq!(d.messages.len(), 2, "two INVITEs, each with both sources");
        assert_eq!(d.timing.total_retransmits(), 1, "one retransmission");
        let both = origin_bit(InputOrigin::Wire) | origin_bit(InputOrigin::Hep);
        assert!(
            d.messages.iter().all(|m| m.sources() == both),
            "both sources each"
        );
        Ok(())
    }

    #[test]
    fn a_merged_message_is_not_copied_by_a_source_it_holds() -> Result<(), TestError> {
        let mut merged = invite(W, 0)?;
        merged.also_seen_by = origin_bit(InputOrigin::Hep);
        assert_eq!(
            copy_of(&[merged.clone()], &invite(H, 1)?),
            None,
            "HEP already gave it"
        );
        assert_eq!(
            copy_of(&[merged], &invite(W, 1)?),
            None,
            "the wire already gave it"
        );
        Ok(())
    }

    #[test]
    fn a_replayed_merged_message_merges_all_its_sources() -> Result<(), TestError> {
        // The parallel merge replays a fragment's stored messages; one that
        // already holds a copy brings both of its sources.
        let mut replayed = invite(H, 1)?;
        replayed.also_seen_by = origin_bit(InputOrigin::Uprobe);
        let d = dialog(invite(W, 0)?, vec![replayed])?;
        assert_eq!(d.messages.len(), 1, "merged");
        assert_eq!(
            d.messages[0].sources(),
            origin_bit(InputOrigin::Wire)
                | origin_bit(InputOrigin::Hep)
                | origin_bit(InputOrigin::Uprobe),
            "every source"
        );
        Ok(())
    }

    #[test]
    fn an_original_beyond_the_lookback_is_not_found() -> Result<(), TestError> {
        let mut stored = vec![invite(W, 0)?];
        for i in 0..COPY_LOOKBACK {
            stored.push(msg(
                "SIP/2.0 100 Trying",
                "1 INVITE",
                &format!("y{i}"),
                "",
                W,
                1,
            )?);
        }
        assert_eq!(copy_of(&stored, &invite(H, 2)?), None, "too far back");
        stored.remove(1);
        assert_eq!(copy_of(&stored, &invite(H, 2)?), Some(0), "just inside");
        Ok(())
    }

    #[test]
    fn an_empty_dialog_has_nothing_to_copy() -> Result<(), TestError> {
        assert_eq!(copy_of(&[], &invite(H, 0)?), None, "nothing stored");
        Ok(())
    }

    #[test]
    fn sources_names_its_own_origin_and_its_copies() -> Result<(), TestError> {
        let mut m = invite(W, 0)?;
        assert_eq!(m.sources(), origin_bit(InputOrigin::Wire), "own origin");
        m.also_seen_by = origin_bit(InputOrigin::Hep);
        assert_eq!(
            m.sources(),
            origin_bit(InputOrigin::Wire) | origin_bit(InputOrigin::Hep),
            "and a copy"
        );
        m.input_origin = None;
        m.also_seen_by = 0;
        assert_eq!(m.sources(), 0, "none");
        Ok(())
    }

    #[test]
    fn every_origin_has_its_own_bit() {
        let bits: Vec<u8> = InputOrigin::ALL.iter().map(|&o| origin_bit(o)).collect();
        let union = bits.iter().fold(0u8, |acc, b| acc | b);
        assert_eq!(
            union.count_ones() as usize,
            InputOrigin::ALL.len(),
            "distinct bits: {bits:?}"
        );
    }
}
