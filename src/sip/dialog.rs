// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! SIP dialog type and state machine.
//!
//! A [`SipDialog`] tracks the lifecycle of a SIP conversation identified by
//! its Call-ID. The [`DialogState`] enum models the state machine transitions
//! for INVITE, REGISTER, and SUBSCRIBE dialogs, driven by incoming SIP
//! messages.

use std::net::IpAddr;

use chrono::{DateTime, Utc};

use super::SipMessage;
use super::dialog_state_machine::{Arrival, Cell, Family, family_of_seed, transition};
use super::method::SipMethod;
use super::sdp_timeline::SdpExchange;
use super::timing::DialogTiming;

/// Dialog lifecycle state, covering INVITE, REGISTER, and SUBSCRIBE flows.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[non_exhaustive]
pub enum DialogState {
    /// INVITE sent, no provisional response yet.
    Trying,
    /// 180 Ringing or 183 Session Progress received.
    Ringing,
    /// 200 OK to INVITE received; media session active.
    InCall,
    /// BYE completed; dialog terminated normally. Only an answered call (or
    /// one a capture saw from its middle) gets here: a BYE in an early dialog
    /// ends no session, and the INVITE's final response decides the call.
    Completed,
    /// The cancel took effect: the 487 to the INVITE came back, or a CANCEL
    /// was seen and no final response followed within 64*T1 (32 s) on the
    /// capture clock ([RFC 3261 section 9.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.1),
    /// [section 9.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.2)).
    /// The 487 alone is enough, so a capture that missed the CANCEL still
    /// reports it. A CANCEL by itself changes nothing: until the 487 or the
    /// timeout the call keeps its label, and a 2xx, 486 or 302 that crossed
    /// the CANCEL decides the call instead.
    Canceled,
    /// Final error response received (4xx, 5xx, or 6xx).
    Failed,
    /// A 3xx redirected the request elsewhere.
    ///
    /// The dialog ended here and did not fail: the UAC is expected to retry at
    /// the Contact the redirect named, which is a *new* dialog with a new
    /// Call-ID. Reporting this as `Failed` would blame the callee for a routing
    /// decision, and leaving it in `Trying` — which is what sipnab did before
    /// this variant existed — reads as a call nobody ever answered.
    Redirected,
    /// REGISTER 200 OK received; registration active.
    Registered,
    /// Registration expired or de-registered.
    Expired,
    /// SUBSCRIBE pending (no 200 OK yet).
    Pending,
    /// SUBSCRIBE active (200 OK received or NOTIFY in-dialog).
    Active,
    /// Subscription terminated.
    Terminated,
    /// REFER sent; transfer in progress.
    Transferring,
}

impl DialogState {
    /// Every variant, for exhaustive iteration.
    ///
    /// Adding a variant without adding it here fails
    /// `every_state_is_listed_in_all`, which walks this list against the
    /// compiler's own exhaustiveness check.
    pub const ALL: [Self; 13] = [
        Self::Trying,
        Self::Ringing,
        Self::InCall,
        Self::Completed,
        Self::Canceled,
        Self::Failed,
        Self::Redirected,
        Self::Registered,
        Self::Expired,
        Self::Pending,
        Self::Active,
        Self::Terminated,
        Self::Transferring,
    ];

    /// The state's canonical name (e.g. `"InCall"`).
    ///
    /// THE table. It used to be five: this one, the filter DSL's
    /// `state_to_str`, the report writer's `state_str`, an inline match in the
    /// TUI statistics view, and the call list's `state_display_labeled`.
    ///
    /// Adding a variant was compiler-caught in all five. CHANGING A SPELLING
    /// was caught in none — and `Redirected` was asserted in none of them, so
    /// renaming it in the DSL alone would have left
    /// `--filter "state == 'Redirected'"` silently returning zero rows.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Trying => "Trying",
            Self::Ringing => "Ringing",
            Self::InCall => "InCall",
            Self::Completed => "Completed",
            Self::Canceled => "Canceled",
            Self::Failed => "Failed",
            Self::Redirected => "Redirected",
            Self::Registered => "Registered",
            Self::Expired => "Expired",
            Self::Pending => "Pending",
            Self::Active => "Active",
            Self::Terminated => "Terminated",
            Self::Transferring => "Transferring",
        }
    }
    /// Whether the dialog has ended: nothing more is expected on it.
    ///
    /// THE list of end states. The live vCon export writes a container for a
    /// dialog in one of these and never for a running one, so a second copy
    /// of this list elsewhere would let the two disagree about when a call is
    /// over. Exhaustive rather than a wildcard, so a new variant has to be
    /// classified here.
    ///
    /// An INVITE call's final state is never replaced: the transition table
    /// moves only an undecided call, which is property P1 of
    /// `docs/design/formal-sip-dialog.md`. The REGISTER and SUBSCRIBE
    /// machines' answers are not guarded that way, so callers that act on a
    /// final state still watch `updated_at`.
    #[must_use]
    pub const fn is_final(&self) -> bool {
        match self {
            Self::Completed
            | Self::Canceled
            | Self::Failed
            | Self::Redirected
            | Self::Expired
            | Self::Terminated => true,
            Self::Trying
            | Self::Ringing
            | Self::InCall
            | Self::Registered
            | Self::Pending
            | Self::Active
            | Self::Transferring => false,
        }
    }
}

impl std::fmt::Display for DialogState {
    /// Write the state's canonical name (e.g. "InCall") to `f`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A tracked SIP dialog (call, registration, or subscription).
///
/// Created when the first message for a given Call-ID is processed.
/// Updated by subsequent messages via [`update_state`].
#[derive(Debug)]
pub struct SipDialog {
    /// What identifies this call: its Call-ID, or, for a later call that uses
    /// a Call-ID again, the Call-ID and the call's place
    /// (`<Call-ID>;call=2`; see [`crate::sip::call_reuse`]).
    ///
    /// Unique in a store that tracks by Call-ID, so every map of calls,
    /// every stream's `associated_dialog` and every surface that takes a
    /// Call-ID uses this value. For what the messages carry, read
    /// [`Self::sip_call_id`].
    pub call_id: String,
    /// The call's place among the calls the store opened with one Call-ID: 1
    /// for the first, and the only one unless the Call-ID was used again.
    pub occurrence: u32,
    /// User part extracted from the From URI.
    pub from_user: Option<String>,
    /// User part extracted from the To URI.
    pub to_user: Option<String>,
    /// Host (with optional `:port`) extracted from the From URI.
    pub from_host: Option<String>,
    /// Host (with optional `:port`) extracted from the To URI.
    pub to_host: Option<String>,
    /// The From URI as written in the message that opened the dialog: the
    /// addr-spec, URI parameters kept, without display name or `tag`.
    ///
    /// This and the three fields below are captured when the dialog opens
    /// and never re-read from `messages`, so idle compaction, which can drop
    /// messages, cannot change what a filter on them selects.
    pub from_uri: Option<String>,
    /// The To URI as written in the message that opened the dialog.
    pub to_uri: Option<String>,
    /// The request-URI of the request that opened the dialog; `None` when a
    /// capture began on a response.
    pub request_uri: Option<String>,
    /// The user part of the opening request's `P-Asserted-Identity`.
    pub pai_user: Option<String>,
    /// Tag parameter from the From header.
    pub from_tag: Option<String>,
    /// The remote end's tag: the `To` tag of the response that established
    /// the dialog, or the best candidate seen so far when none has.
    ///
    /// Not simply the first `To` tag seen. A `401` or `407` challenge carries a
    /// tag of its own and creates no dialog, and the re-sent request is
    /// answered under a different one. [`update_state`] keeps the tag from the
    /// strongest evidence, by `RemoteTagBasis`.
    pub to_tag: Option<String>,
    /// What [`Self::to_tag`] was taken from.
    pub(crate) to_tag_basis: RemoteTagBasis,
    /// The `To` tags of the other forks that answered the opening request
    /// `2xx`, in the order they answered: see [`Self::forked_answers`].
    pub(crate) forked_answers: Vec<String>,
    /// Display name from the From header.
    pub from_display: Option<String>,
    /// Display name from the To header.
    pub to_display: Option<String>,
    /// Current dialog state (private — use `state()` accessor and `update_state()` mutator).
    state: DialogState,
    /// Initial SIP method that created this dialog (e.g., `SipMethod::Invite`).
    pub method: SipMethod,
    /// All SIP messages seen in this dialog, in order.
    pub messages: Vec<SipMessage>,
    /// The timestamp of the first message sipnab READ for this dialog, which
    /// is not always the earliest.
    ///
    /// It never changes after the dialog opens, which is why the pagers, the
    /// time windows, the buckets and the vCon uuid key on it. On an `-I` set
    /// whose files overlap in time, a file read later can hold an older
    /// message; for when the dialog's messages begin, read
    /// [`Self::earliest_message_at`].
    pub created_at: DateTime<Utc>,
    /// Timestamp of the message processed last: the last one READ, which is
    /// not always the newest.
    ///
    /// On an `-I` set whose files overlap in time, a file read later can hold
    /// a message stamped earlier than one already read, and `updated_at` then
    /// moves back to it. That is what it is for: it changes on every message,
    /// whatever its timestamp, so the live vCon export (which records the
    /// `updated_at` each container was written at) and anything else that
    /// asks "has this dialog changed?" see every message. For how long the
    /// dialog lasted or how long it has been quiet, read
    /// [`Self::latest_message_at`].
    pub updated_at: DateTime<Utc>,
    /// The newest timestamp among the dialog's messages, whatever order they
    /// were read in. Never earlier than `created_at`, and never moves back.
    ///
    /// Durations ([`Self::duration`]), idle compaction, the active counts and
    /// the newest-first sorts measure from it.
    pub latest_message_at: DateTime<Utc>,
    /// The oldest timestamp among the dialog's messages, whatever order they
    /// were read in. Never later than `created_at`, and never moves forward.
    ///
    /// The start of every span that ends at [`Self::latest_message_at`]:
    /// [`Self::duration`], the call report's `Time` line, a call tree's
    /// `first_activity` and the `sdp_origin` lifetime.
    pub earliest_message_at: DateTime<Utc>,
    /// The store's change sequence number of this dialog's last change: the
    /// message processed last. Assigned by the
    /// [`DialogStore`](crate::sip::dialog_store::DialogStore) that holds the
    /// dialog, strictly increasing across every dialog it changes, so a tail
    /// cursor that names it never falls behind a dialog that changed later,
    /// whatever the message's timestamp. 0 until a store stamps it.
    pub change_seq: u64,
    /// The dialog's number in the store that holds it: 1 for the first dialog
    /// it ever opened, 2 for the next, and so on. Assigned once, when the
    /// dialog is first seen, and kept for good: filters, search, sorting,
    /// eviction and `clear` never renumber, so the call list's `#` names the
    /// same dialog for as long as it is shown. 0 until a store numbers it.
    pub number: u64,
    /// User-supplied tags (from `--tag` CLI flag).
    pub tags: Vec<String>,
    /// Source IP address of the initial message.
    pub src_addr: IpAddr,
    /// Destination IP address of the initial message.
    pub dst_addr: IpAddr,
    /// Source port of the initial message (stable across message
    /// compaction, unlike `messages.first()`).
    pub src_port: u16,
    /// Frame the dialog opened in, captured when the dialog was created.
    ///
    /// Stored rather than read back from `messages.first()`, for the same
    /// reason `src_port` is. `compact_idle` selects *anchors*, not position 0.
    /// In the common case the anchor set does include the opening request, so
    /// the two agree -- measured, not assumed: mutating the projection to read
    /// `messages.first()` still passes
    /// `the_real_compaction_path_leaves_the_opening_frame_alone`.
    ///
    /// They diverge when position 0 is not an anchor, which
    /// `retained_indices` decides via `carries_dialog_outcome`: a dialog whose
    /// first retained message is a retransmission, or one adopted from a
    /// mid-dialog message, can lose position 0 while surviving. Then
    /// `messages.first()` is a later message, and reporting its frame as the
    /// dialog's opening frame is a pointer to real bytes that are not the
    /// bytes described -- a confident wrong answer, which is the failure this
    /// whole feature exists to prevent.
    ///
    /// Storing it also removes the dependency rather than reasoning about it,
    /// which is worth more than the bytes it costs.
    ///
    /// `None` for live capture and any path where the message carried no
    /// frame. Absent means unknown, never guessed.
    pub first_frame: Option<crate::capture::packet::FrameRef>,
    /// Which capture source delivered the message that OPENED this dialog.
    ///
    /// First, never latest, exactly as [`first_frame`](Self::first_frame) is
    /// and for the same reason: reassigning per message would leave every
    /// dialog reporting whichever source happened to speak last. In a
    /// composite run that is a real possibility rather than a theoretical one
    /// — with no BPF filter excluding the signaling ports the mirror already
    /// covers, the SAME message arrives from both sources (F6).
    ///
    /// So this answers "where did this dialog come from", not "was every
    /// message of it from there". The second question needs a per-message
    /// tally, which nothing asks for yet; `SipMessage::input_origin` carries
    /// what it would be built from.
    ///
    /// `None` when the opening message carried no origin — hand-built, or
    /// synthesized for a report.
    pub input_origin: Option<crate::capture::parse::InputOrigin>,
    /// Destination port of the initial message.
    pub dst_port: u16,
    /// Transaction timing measurements.
    pub timing: DialogTiming,
    /// SDP offer/answer timeline.
    pub sdp_timeline: Vec<SdpExchange>,
    /// Who sent each entry of [`Self::sdp_timeline`].
    pub(crate) sdp_senders: super::sdp_timeline::SenderIndex,
    /// REFER transfer target URI, if a REFER has been received in this dialog.
    pub refer_to: Option<String>,
    /// SIPREC recording metadata, if present.
    pub siprec_metadata: Option<super::siprec::SirecMetadata>,
    /// CSeq identities seen in this dialog, for O(1) retransmission
    /// detection independent of message retention (capped; see
    /// [`MAX_SEEN_CSEQ_PER_DIALOG`]). Key format:
    /// `"<R|r><status> <seq> <method>"`.
    pub(crate) seen_cseq: std::collections::HashSet<String>,
    /// Whether this dialog has carried a BYE request. A 2xx to the INVITE
    /// that crossed the caller's early BYE answers a call that BYE ended
    /// ([RFC 3261 section 15.1.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-15.1.2)).
    pub(crate) bye_seen: bool,
    /// When the first CANCEL of this INVITE dialog was seen, while the call
    /// had no final response yet. A CANCEL decides nothing by itself; when no
    /// final response follows within [`CANCEL_TIMEOUT`] the call is
    /// `Canceled` ([RFC 3261 section 9.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.1)),
    /// on the capture clock: see [`Self::state_at`] and [`update_state`].
    pub(crate) cancel_seen_at: Option<DateTime<Utc>>,
    /// Messages idle compaction dropped from [`Self::messages`].
    pub(crate) messages_compacted: usize,
    /// Every source that delivered a message to this dialog, as a set of
    /// `crate::sip::message::origin_bit`s; bits of messages no longer stored
    /// stay. A message from the only source there is copies no stored one, so
    /// none is searched for it.
    pub(crate) message_sources: u8,
    /// Whether an INVITE without a `To` tag, one that asks for a call, was seen.
    pub(crate) opening_invite_seen: bool,
    /// The CSeq numbers of the re-INVITEs this dialog carried: INVITE
    /// requests sent inside an established dialog, which carry a `To` tag
    /// ([RFC 3261 section 12.2.1.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-12.2.1.1))
    /// and arrive once the call has its answer.
    /// A response to one of these renegotiates the session and does not
    /// answer the call; the CSeq method alone cannot tell the two apart
    /// (capped; see [`MAX_REINVITES_PER_DIALOG`]).
    pub(crate) reinvite_cseqs: Vec<u32>,
}

/// Cap on the forks one dialog lists as answered. Each needs a tag of its own
/// on a 2xx, which costs a sender nothing, and every later answer is compared
/// with each. No proxy forks a call to this many phones that all answer it.
/// Later ones are counted and not listed.
pub(crate) const MAX_FORKED_ANSWERS_PER_DIALOG: usize = 64;

/// Cap on the re-INVITE CSeq numbers one dialog remembers, for the same reason
/// as [`MAX_SEEN_CSEQ_PER_DIALOG`]: a peer cycling CSeq numbers must not grow
/// memory without bound. A re-INVITE past the cap is not remembered, and its
/// response is read as the INVITE's, which every state guard still bounds.
pub(crate) const MAX_REINVITES_PER_DIALOG: usize = 64;

/// How long after a CANCEL a call with no final response is `Canceled`:
/// 64*T1 with RFC 3261's default T1 of 500 ms
/// ([RFC 3261 section 9.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.1):
/// with no final response for the original request in 64*T1 seconds, the
/// client SHOULD consider the original transaction canceled).
pub(crate) const CANCEL_TIMEOUT: chrono::TimeDelta = chrono::TimeDelta::seconds(32);

/// Has an INVITE dialog in `state`, which saw its first CANCEL at
/// `cancel_seen_at`, reached the CANCEL timeout by `now`?
///
/// One rule for both places that apply it: [`SipDialog::state_at`] and
/// [`update_state`]. Only an undecided call (`Trying`, `Ringing`) times out;
/// one with a final response keeps it.
fn cancel_timed_out(
    state: &DialogState,
    cancel_seen_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    matches!(state, DialogState::Trying | DialogState::Ringing)
        && cancel_seen_at.is_some_and(|at| now >= at + CANCEL_TIMEOUT)
}

/// Cap on per-dialog seen-CSeq entries: a hostile peer cycling CSeq
/// numbers must not grow memory without bound. Past the cap, new CSeq
/// identities are no longer remembered (their later retransmissions go
/// undetected — same degraded mode the old stored-message scan had past
/// the message cap).
pub const MAX_SEEN_CSEQ_PER_DIALOG: usize = 4096;

/// Build the seen-set key identifying a message for retransmission
/// purposes: direction, status code (responses), CSeq number, method, and
/// the top-Via branch (the RFC 3261 transaction ID). Without the branch,
/// distinct transactions that reuse Call-ID + CSeq — e.g. OPTIONS or
/// REGISTER keepalives — would be misclassified as retransmissions.
/// Messages lacking a branch (RFC 2543 peers) fall back to CSeq identity.
/// A response's key also holds its `To` tag: a forking proxy relays the
/// responses of several legs on one transaction, and two legs' `180` or
/// `2xx` are two responses, not one sent twice
/// ([RFC 3261 section 13.2.2.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-13.2.2.4)).
/// `\n` separates the branch and the tag because header values cannot
/// contain one after parsing, so a crafted CSeq method can't collide with a
/// branch.
///
/// # Arguments
///
/// * `msg` — The parsed SIP message to derive an identity key for.
///
/// # Returns
///
/// The identity key string, or `None` when the message has no parseable
/// CSeq header (such a message cannot be tracked for retransmission).
pub(crate) fn seen_cseq_key(msg: &SipMessage) -> Option<String> {
    let (seq, method) = msg.cseq()?;
    let branch = msg.top_via_branch().unwrap_or("");
    let mut seq_digits = [0; 10];
    let seq = decimal(seq, &mut seq_digits);
    // `concat` sizes the key exactly and copies each part once: this runs for
    // every SIP message a dialog takes in, and `format!` made more than one
    // allocation per key.
    Some(if msg.is_request {
        ["R ", seq, " ", method, "\n", branch].concat()
    } else {
        let mut code_digits = [0; 10];
        let code = decimal(u32::from(msg.status_code.unwrap_or(0)), &mut code_digits);
        let tag = msg.to_tag().unwrap_or("");
        ["r", code, " ", seq, " ", method, "\n", branch, "\n", tag].concat()
    })
}

/// `n` in decimal, written into the end of `digits`, as `n.to_string()`
/// spells it.
fn decimal(mut n: u32, digits: &mut [u8; 10]) -> &str {
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b"0123456789"[(n % 10) as usize];
        n /= 10;
        if n == 0 {
            break;
        }
    }
    // Only ASCII digits were written, so this cannot fail.
    std::str::from_utf8(&digits[start..]).unwrap_or("")
}

/// The final responses of one transaction, folded into its outcome by
/// [`SipDialog::final_status_code`]'s rule.
#[derive(Default)]
struct FinalCodeFold {
    /// The highest 2xx seen.
    max_2xx: Option<u16>,
    /// The highest final code that is not a 401/407 challenge.
    max_non_auth: Option<u16>,
    /// The highest final code, challenges included.
    max_any: Option<u16>,
}

impl FinalCodeFold {
    /// Fold in one response code; provisional (`< 200`) codes are ignored.
    fn observe(&mut self, code: u16) {
        if code < 200 {
            return;
        }
        self.max_any = self.max_any.max(Some(code));
        if code != 401 && code != 407 {
            self.max_non_auth = self.max_non_auth.max(Some(code));
        }
        if (200..300).contains(&code) {
            self.max_2xx = self.max_2xx.max(Some(code));
        }
    }

    /// The outcome. A 2xx means the request was accepted — that is its
    /// outcome, even when a later re-INVITE or a forked leg carries a higher
    /// code; taking the plain max counted an answered, in-call dialog as
    /// Failed. Only when no 2xx exists does the highest failure code stand,
    /// and a request only ever challenged reports the challenge.
    fn outcome(&self) -> Option<u16> {
        self.max_2xx.or(self.max_non_auth).or(self.max_any)
    }
}

impl SipDialog {
    /// How long the dialog has lasted so far: from
    /// [`Self::earliest_message_at`] to [`Self::latest_message_at`], the
    /// oldest message to the newest, whatever order they were read in.
    ///
    /// THE duration every surface reports (`duration_sec`, the dialog
    /// table's Duration column, the call report, the TUI, the filter DSL's
    /// `duration`, the short-call fraud check), so they cannot disagree.
    #[must_use]
    pub fn duration(&self) -> chrono::TimeDelta {
        self.latest_message_at - self.earliest_message_at
    }

    /// The `To` tags of the forks that answered the opening request `2xx`
    /// after the one in [`Self::to_tag`], in the order they answered; empty
    /// for a call one leg answered.
    ///
    /// A proxy that forks an INVITE can draw a `2xx` from more than one leg,
    /// and each one is a dialog of its own
    /// ([RFC 3261 section 13.2.2.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-13.2.2.4)): the caller acknowledges every one
    /// and usually ends the extra ones with a `BYE`. sipnab keeps the first
    /// answer as this dialog and records the others here, so a forked call
    /// says it was answered more than once.
    #[must_use]
    pub fn forked_answers(&self) -> &[String] {
        &self.forked_answers
    }

    /// The Call-ID the dialog's messages carry: [`Self::call_id`] without the
    /// place of a later call.
    #[must_use]
    pub fn sip_call_id(&self) -> &str {
        if self.occurrence <= 1 {
            return &self.call_id;
        }
        self.call_id
            .rsplit_once(crate::sip::call_reuse::MARK)
            .map_or(self.call_id.as_str(), |(wire, _)| wire)
    }

    /// Returns a reference to the current dialog state.
    pub fn state(&self) -> &DialogState {
        &self.state
    }

    /// The state as of `now` (the capture's clock), for views that ask
    /// "is this dialog over?".
    ///
    /// The state machine moves only on messages, so an INVITE dialog whose
    /// CANCEL drew no final response, and two REGISTER dialogs, that end in
    /// silence never reach a final state there:
    /// - an INVITE dialog still `Trying` or `Ringing` 64*T1 (32 s) or more
    ///   after its first CANCEL is `Canceled`
    ///   ([RFC 3261 section 9.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.1));
    /// - one still `Trying` whose newest final answer is a non-2xx (a
    ///   `401`/`407`, an auth loop) and that sent no REGISTER with a higher
    ///   CSeq after it is `Failed`; a credentialed retry still waiting for
    ///   its answer keeps it `Trying`;
    /// - one `Registered` whose granted interval (the last `2xx`'s Contact
    ///   `expires`, else its `Expires`, else RFC 3261's 3600 s) ran out before
    ///   `now` with no further message is `Expired`.
    ///
    /// Every other dialog returns [`Self::state`] unchanged.
    #[must_use]
    pub fn state_at(&self, now: DateTime<Utc>) -> DialogState {
        if cancel_timed_out(&self.state, self.cancel_seen_at, now) {
            return DialogState::Canceled;
        }
        if self.method != SipMethod::Register {
            return self.state.clone();
        }
        let final_answers = || {
            self.messages.iter().rev().filter(|m| {
                !m.is_request
                    && m.status_code.is_some_and(|c| c >= 200)
                    && m.cseq()
                        .is_some_and(|(_, meth)| meth.eq_ignore_ascii_case("REGISTER"))
            })
        };
        match self.state {
            DialogState::Trying => {
                // The newest final answer is a refusal, and no REGISTER with
                // a higher CSeq answered it (a credentialed retry still in
                // flight is not over).
                let refused = final_answers()
                    .next()
                    .filter(|m| m.status_code.is_some_and(|c| c >= 300))
                    .and_then(|m| m.cseq().map(|(n, _)| n));
                match refused {
                    Some(n) if !self.register_sent_after(n) => DialogState::Failed,
                    _ => DialogState::Trying,
                }
            }
            DialogState::Registered => {
                let Some(ok) = final_answers().find(|m| m.status_code.is_some_and(|c| c < 300))
                else {
                    return DialogState::Registered;
                };
                let granted = i64::from(crate::sip::registration_expiry(ok).unwrap_or(3600));
                if self.latest_message_at + chrono::TimeDelta::seconds(granted) < now {
                    DialogState::Expired
                } else {
                    DialogState::Registered
                }
            }
            _ => self.state.clone(),
        }
    }

    /// Whether the dialog holds a REGISTER request whose CSeq number is
    /// above `cseq`: a new transaction, such as the credentialed retry after
    /// a challenge. A retransmission (the same CSeq) does not count. CSeq,
    /// not capture order, decides, so reordered packets give the same answer.
    fn register_sent_after(&self, cseq: u32) -> bool {
        self.messages.iter().any(|m| {
            m.is_request
                && m.cseq()
                    .is_some_and(|(n, meth)| n > cseq && meth.eq_ignore_ascii_case("REGISTER"))
        })
    }

    /// The final SIP response code of the transaction that decides the
    /// dialog's outcome — the code behind the [`DialogState`] word: 200 for
    /// an answered call (`InCall`/`Completed`), the 4xx/5xx/6xx for a
    /// `Failed` one (486 busy vs 503 unavailable vs 404 …), 487 for
    /// `Canceled`. Returns `None` while that transaction has no final
    /// response yet, so a `Ringing`/`Trying` dialog shows no code.
    ///
    /// The deciding transaction is the INVITE whenever the dialog holds one —
    /// including a Call-ID that registered first and then called, which is
    /// one dialog opened by the REGISTER — and otherwise the dialog's own
    /// [`method`](Self::method): the `PUBLISH`, `SUBSCRIBE`, `MESSAGE`,
    /// `OPTIONS` or `REGISTER` that opened it. Only final (`>= 200`)
    /// responses whose CSeq method is that one count, so a canceled call
    /// reports 487, not the 200 that acknowledged its CANCEL, and a
    /// subscription reports the answer to its SUBSCRIBE, not to a NOTIFY.
    /// Reading INVITE responses alone left every non-INVITE dialog with no
    /// final status on every surface, a PUBLISH refused with 489 included.
    ///
    /// Auth challenges (401/407) are *intermediate* — a request challenged
    /// then accepted reports its real outcome (200), not the 407 — so they
    /// are ignored unless the request was *only* ever challenged (never
    /// authenticated), in which case the challenge is the outcome.
    pub fn final_status_code(&self) -> Option<u16> {
        self.final_status_code_of(self.messages.iter().map(SipMessage::cseq))
    }

    /// [`Self::final_status_code`] read from CSeqs the caller already parsed:
    /// `cseqs` yields [`SipMessage::cseq`] of each of [`Self::messages`], in
    /// order (as [`crate::sip::message::cseqs`] returns them).
    pub(crate) fn final_status_code_of<'a>(
        &self,
        cseqs: impl IntoIterator<Item = Option<(u32, &'a str)>>,
    ) -> Option<u16> {
        // Single scan, no intermediate Vec: fold the INVITE responses and the
        // own-method responses side by side, and pick the INVITE fold when
        // the dialog holds any INVITE at all (a call still ringing behind a
        // REGISTER must report no final status, not the REGISTER's 200).
        let own_method = self.method.as_str();
        let mut invite = FinalCodeFold::default();
        let mut own = FinalCodeFold::default();
        let mut holds_invite = false;
        for (m, cseq) in self.messages.iter().zip(cseqs) {
            let Some((_, method)) = cseq else {
                continue;
            };
            let is_invite = method == "INVITE";
            holds_invite |= is_invite;
            if m.is_request {
                continue;
            }
            let Some(code) = m.status_code else { continue };
            if is_invite {
                invite.observe(code);
            }
            if method == own_method {
                own.observe(code);
            }
        }
        if holds_invite {
            invite.outcome()
        } else {
            own.outcome()
        }
    }

    /// Create a new dialog from the first message in a conversation.
    ///
    /// Initializes the dialog state based on the message's method:
    /// - INVITE → `Trying`
    /// - REGISTER → `Trying`
    /// - SUBSCRIBE → `Pending`
    /// - All others → `Trying`
    ///
    /// For a response, the dialog method is derived from the CSeq header.
    ///
    /// # Arguments
    ///
    /// * `msg` — The first message of the conversation; cloned into the
    ///   dialog's message list and mined for From/To identity, addresses,
    ///   timestamps, and the initial seen-CSeq entry.
    ///
    /// # Returns
    ///
    /// The new dialog, or `None` when the message carries no Call-ID (no
    /// dialog identity exists without one) or when its method cannot be
    /// determined.
    ///
    /// The second case used to fabricate `SipMethod::Custom("UNKNOWN")`, and
    /// that was not a cosmetic placeholder. `method` is set once here and never
    /// corrected: a malformed response — Call-ID present, CSeq absent or
    /// unparseable — arriving BEFORE the INVITE created a dialog under that
    /// Call-ID labeled `UNKNOWN`, and the real INVITE then matched the
    /// existing entry and left the label wrong for the rest of the capture.
    /// `dialog_store`'s INVITE-specific matching (`candidate.method ==
    /// SipMethod::Invite`) stops working on that dialog, and every per-method
    /// count and filter reports it under a method nothing sent.
    ///
    /// Declining to create it is what keeps the later INVITE able to create it
    /// correctly, and matches the rule already applied one line above: a
    /// message that cannot supply a dialog identity does not get a dialog. The
    /// message itself is still captured, counted and searchable — only the
    /// dialog correlation is withheld, which is the thing that could not be
    /// established.
    pub fn new(msg: &SipMessage) -> Option<Self> {
        let call_id = msg.call_id()?.to_string();
        let method = if msg.is_request {
            msg.method.clone()?
        } else {
            // For responses, derive the method from CSeq.
            msg.cseq().map(|(_, m)| SipMethod::parse(m))?
        };

        let initial_state = match method {
            SipMethod::Subscribe => DialogState::Pending,
            _ => DialogState::Trying,
        };

        Some(SipDialog {
            call_id,
            occurrence: 1,
            from_user: msg.from_user(),
            to_user: msg.to_user(),
            from_host: msg.from_host(),
            to_host: msg.to_host(),
            from_uri: msg.from_uri(),
            to_uri: msg.to_uri(),
            request_uri: msg.request_uri.clone(),
            pai_user: msg.pai_user(),
            from_tag: msg.from_tag().map(str::to_string),
            to_tag: msg.to_tag().map(str::to_string),
            to_tag_basis: remote_tag_basis(&method, msg),
            forked_answers: Vec::new(),
            from_display: msg.from_display(),
            to_display: msg.to_display(),
            state: initial_state,
            method,
            messages: vec![msg.clone()],
            created_at: msg.timestamp,
            updated_at: msg.timestamp,
            latest_message_at: msg.timestamp,
            earliest_message_at: msg.timestamp,
            change_seq: 0,
            number: 0,
            src_addr: msg.src_addr,
            dst_addr: msg.dst_addr,
            src_port: msg.src_port,
            dst_port: msg.dst_port,
            first_frame: msg.frame.clone(),
            // Taken from the SAME message as `first_frame`, so the two cannot
            // name different packets.
            input_origin: msg.input_origin,
            tags: Vec::new(),
            timing: DialogTiming::default(),
            sdp_timeline: Vec::new(),
            sdp_senders: super::sdp_timeline::SenderIndex::default(),
            refer_to: None,
            siprec_metadata: None,
            seen_cseq: seen_cseq_key(msg).into_iter().collect(),
            // Both filled by `update_state`, which runs on the opening message
            // too.
            bye_seen: false,
            reinvite_cseqs: Vec::new(),
            cancel_seen_at: None,
            messages_compacted: 0,
            message_sources: msg.sources(),
            opening_invite_seen: crate::sip::call_reuse::is_opening_invite(msg),
        })
    }
}

/// Transition the dialog state based on a new SIP message.
///
/// Reads the cell the transition table declares for this dialog's family, the
/// arriving message and the current state, and applies it when it is a move.
/// The table lives in `sip::dialog_state_machine`, which carries the rules and
/// their RFC citations; this function is the only thing that applies them, and
/// it decides nothing of its own.
///
/// Two coordinates come off the message. The dialog's **family** comes from
/// the method that opened it, corrected for the four methods that cannot open
/// one — a capture beginning on a `BYE` or a `CANCEL` is an INVITE dialog seen
/// from its middle, not a dialog of a new kind. The arriving message's
/// **transaction** is its own method when it is a request and its CSeq method
/// when it is a response ([RFC 3261 section 8.1.1.5](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.5)), which is what separates a `2xx`
/// that answers the call from a `2xx` that acknowledges the `CANCEL` ending it.
///
/// A message that supplies neither — a response with no CSeq, a request with
/// no method — reaches a declared no-change rather than a guess.
///
/// # Arguments
///
/// * `dialog` — The dialog whose state machine is advanced.
/// * `msg` — The incoming SIP message driving the transition.
///
/// # Side effects
///
/// May rewrite `dialog.state`, and records the remote tag in `dialog.to_tag`
/// when this message's `To` tag is stronger evidence of the remote end than
/// the one held (see `RemoteTagBasis`), or in `dialog.forked_answers` when it
/// is another fork's `2xx` after the dialog's own. A BYE sets
/// `dialog.bye_seen` and a re-INVITE's CSeq number goes to
/// `dialog.reinvite_cseqs`, which later responses read. The first CANCEL of
/// an undecided INVITE dialog sets `dialog.cancel_seen_at`; a message that
/// arrives 64*T1 (32 s) or more after it, with the call still
/// undecided, first makes the call `Canceled`. No other fields are touched.
pub fn update_state(dialog: &mut SipDialog, msg: &SipMessage) {
    let family = family_of_seed(&dialog.method);
    // RFC 3261 9.1: no final response 64*T1 after the CANCEL, and the call
    // is canceled. The capture clock is this message's time, so the order the
    // dialog's own messages arrive in decides it, as for every other rule.
    if cancel_timed_out(&dialog.state, dialog.cancel_seen_at, msg.timestamp) {
        dialog.state = DialogState::Canceled;
    }
    let cseq_method = msg.cseq().map(|(_, m)| SipMethod::parse(m));
    let cell = if msg.is_request {
        msg.method.as_ref().map(|method| {
            // RFC 6665 §8.4: `substate-value *(";" subexp-params)`. Match the
            // value token exactly — `starts_with("terminated")` would also
            // fire on `terminatedfoo`.
            let subscription_state = msg
                .header("Subscription-State")
                .map(|v| v.split(';').next().unwrap_or("").trim());
            transition(
                family,
                &Arrival::Request {
                    method,
                    subscription_state,
                },
                dialog.state(),
            )
        })
    } else {
        msg.status_code.map(|code| {
            transition(
                family,
                &Arrival::Response {
                    cseq_method: cseq_method.as_ref(),
                    code,
                    granted_expiry: crate::sip::registration_expiry(msg),
                    after_bye: dialog.bye_seen,
                    reinvite: msg
                        .cseq()
                        .is_some_and(|(seq, _)| dialog.reinvite_cseqs.contains(&seq)),
                },
                dialog.state(),
            )
        })
    };
    if let Some(Cell::To(next)) = cell {
        dialog.state = next;
    }

    // What later responses need to know about the requests this dialog has
    // carried: which CSeq numbers are re-INVITEs, and whether a BYE was seen.
    if msg.is_request {
        match msg.method.as_ref() {
            // A re-INVITE is sent inside an established dialog (RFC 3261
            // section 14): it carries a `To` tag AND the call already has its
            // answer. A `To` tag alone is not enough: some UAs put one on the
            // call's own INVITE, and reading that as a re-INVITE left the
            // call's final response deciding nothing.
            Some(SipMethod::Invite)
                if msg.to_tag().is_some()
                    && !matches!(dialog.state, DialogState::Trying | DialogState::Ringing) =>
            {
                if let Some((seq, _)) = msg.cseq()
                    && !dialog.reinvite_cseqs.contains(&seq)
                    && dialog.reinvite_cseqs.len() < MAX_REINVITES_PER_DIALOG
                {
                    dialog.reinvite_cseqs.push(seq);
                }
            }
            Some(SipMethod::Bye) => dialog.bye_seen = true,
            // The 64*T1 clock runs from the first CANCEL, and only for a call
            // the CANCEL could still end.
            Some(SipMethod::Cancel)
                if family == Family::Invite
                    && dialog.cancel_seen_at.is_none()
                    && matches!(dialog.state, DialogState::Trying | DialogState::Ringing) =>
            {
                dialog.cancel_seen_at = Some(msg.timestamp);
            }
            _ => {}
        }
    }

    // The remote tag, from the strongest evidence seen. A tag equal to the
    // local one is the far end answering a request the REMOTE party sent (a
    // re-INVITE from the callee), which names the caller, never the remote end.
    if let Some(tag) = msg.to_tag()
        && dialog.from_tag.as_deref() != Some(tag)
    {
        let basis = remote_tag_basis(&dialog.method, msg);
        // Another fork's answer after the dialog's own: a second dialog
        // (RFC 3261 section 13.2.2.4), recorded once, in arrival order.
        if basis == RemoteTagBasis::Confirmed
            && dialog.to_tag_basis == RemoteTagBasis::Confirmed
            && dialog.to_tag.as_deref() != Some(tag)
            && !dialog.forked_answers.iter().any(|t| t == tag)
        {
            if dialog.forked_answers.len() < MAX_FORKED_ANSWERS_PER_DIALOG {
                dialog.forked_answers.push(tag.to_string());
            } else {
                crate::capture::input_limits::InputLimit::ForkedAnswers.note(1);
            }
        }
        if dialog.to_tag.is_none() || basis > dialog.to_tag_basis {
            dialog.to_tag = Some(tag.to_string());
            dialog.to_tag_basis = basis;
        }
    }
}

/// What a `To` tag was taken from, weakest first.
///
/// [RFC 3261 section 12.1](https://datatracker.ietf.org/doc/html/rfc3261#section-12.1)
/// creates a dialog only from a 101-199 or 2xx response to the request that
/// opens it. Any other tag is a candidate at best, so a stronger one replaces
/// it, and the first tag of a given strength is kept against later ones of the
/// same strength.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RemoteTagBasis {
    /// A message that creates no dialog: a request, a response to another
    /// method, or a final response outside 2xx such as a `401` challenge.
    #[default]
    NoDialog,
    /// A 101-199 response to the opening request: an early dialog.
    Early,
    /// A 2xx response to the opening request: the dialog itself.
    Confirmed,
}

/// The `RemoteTagBasis` a message's `To` tag would have in a dialog opened
/// by `opening`.
fn remote_tag_basis(opening: &SipMethod, msg: &SipMessage) -> RemoteTagBasis {
    if msg.is_request {
        return RemoteTagBasis::NoDialog;
    }
    let answers_opening = msg
        .cseq()
        .is_some_and(|(_, method)| SipMethod::parse(method) == *opening);
    match msg.status_code {
        Some(101..=199) if answers_opening => RemoteTagBasis::Early,
        Some(200..=299) if answers_opening => RemoteTagBasis::Confirmed,
        _ => RemoteTagBasis::NoDialog,
    }
}

/// How many dialogs each opening method accounts for, dominant class first.
///
/// # One rule, one implementation
///
/// `list_dialogs` and `find_problems` report this beside `total_matched` over
/// MCP; `GET /v1/dialogs` reports it beside `total` over REST. Both derive it
/// here rather than tallying their own. Two copies of a count agree today and
/// drift the first time one of them learns about a method the other does not —
/// and a breakdown that disagrees with itself across surfaces is worse than
/// none, because each surface looks internally consistent.
///
/// # Why any surface needs it
///
/// A dialog page is dominated by whatever the deployment does most, and in the
/// field that is the keepalive plane rather than the calls. On a real capture,
/// 98 of 110 rows returned by `find_problems` were OPTIONS, 89 of them tripping
/// the alias solely on `retransmits > 3` — dead qualify peers, not call faults.
/// A caller reading the first page had no way to learn that without already
/// suspecting it.
///
/// # Ordering
///
/// Descending count, then method name: the dominant class first, and a stable
/// order for ties so two runs over one capture cannot disagree. An agent that
/// diffs this field between runs must not see rows swap for no reason.
///
/// # Arguments
///
/// * `dialogs` — the dialogs to tally, whatever population the caller's own
///   total counts. Passing a page rather than the whole match set would
///   describe the page, which is not the question either surface is answering.
///
/// # Returns
///
/// `(method, count)` pairs, ordered as above. Empty when `dialogs` is empty.
pub fn method_breakdown<'a>(
    dialogs: impl IntoIterator<Item = &'a SipDialog>,
) -> Vec<(String, usize)> {
    let mut tally: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for d in dialogs {
        *tally.entry(d.method.as_str()).or_default() += 1;
    }
    let mut rows: Vec<(String, usize)> = tally
        .into_iter()
        .map(|(method, count)| (method.to_string(), count))
        .collect();
    crate::sort::sort_by_dyn(
        &mut rows,
        &mut |a: &(String, usize), b: &(String, usize)| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)),
    );
    rows
}

/// The dimensions a dialog can be grouped by, one per "how many, by what"
/// question. One list, shared by the MCP `aggregate_dialogs` tool and the REST
/// `/v1/aggregate` route so the two surfaces offer the same dimensions.
pub const GROUPABLE: &[&str] = &[
    "state",
    "response_code",
    "method",
    "from.user",
    "to.user",
    "ua",
    "src.ip",
    "dst.ip",
    "rtp.codec",
];

/// The bucket `dialog` falls into for `key`, as written on the wire, `None` for
/// a key outside [`GROUPABLE`].
///
/// The RAW value: a sender-controlled dimension (`from.user`, `to.user`, `ua`,
/// `rtp.codec`) is returned verbatim, because a program consuming REST wants the
/// value it can key on. The MCP surface wraps those same four in its own
/// injection fence before a value reaches a model; the fencing is the surface's,
/// the bucketing rule is here.
///
/// `(none)` rather than dropping the row: "how many dialogs carry no User-Agent"
/// is a real question, and a bucket set that silently omits them would not sum
/// to the total reported beside it.
pub fn dialog_group_value_raw(
    key: &str,
    dialog: &SipDialog,
    streams: &[&crate::rtp::stream::RtpStream],
) -> Option<String> {
    Some(match key {
        "state" => dialog.state().to_string(),
        "response_code" => dialog
            .final_status_code()
            .map_or_else(|| "(none)".to_string(), |c| c.to_string()),
        "method" => dialog.method.as_str().to_string(),
        "from.user" => dialog.from_user.clone().unwrap_or_else(|| "(none)".into()),
        "to.user" => dialog.to_user.clone().unwrap_or_else(|| "(none)".into()),
        // Across all messages, matching `Field::Ua`: the UA can sit on any of
        // them, not only the first.
        "ua" => dialog
            .messages
            .iter()
            .find_map(|m| m.user_agent().map(str::to_string))
            .unwrap_or_else(|| "(none)".into()),
        "src.ip" => dialog.src_addr.to_string(),
        "dst.ip" => dialog.dst_addr.to_string(),
        "rtp.codec" => streams
            .first()
            .and_then(|s| s.codec.clone())
            .unwrap_or_else(|| "(none)".to_string()),
        _ => return None,
    })
}

/// One call summarized to the fields a side-by-side comparison diffs: its
/// state, outcome code, message count, the request methods it carried, and its
/// signaling diagnosis. The MCP `compare_dialogs` tool and the REST
/// `/v1/dialogs/compare` route render exactly these.
///
/// None of the fields is sender-controlled free text: `state` is a sipnab enum,
/// the methods come from the parsed [`SipMethod`], and the hints are sipnab's
/// own diagnosis — so a surface that fences attacker strings need not fence
/// these.
#[derive(Debug, Clone, PartialEq)]
pub struct DialogSide {
    /// The dialog's Call-ID.
    pub call_id: String,
    /// The dialog state, as the [`DialogState`] variant name.
    pub state: String,
    /// The final response code of the dialog's INVITE, or of the request that
    /// opened a dialog without one, `None` while it has none.
    pub final_status_code: Option<u16>,
    /// How many SIP messages the dialog holds.
    pub msg_count: usize,
    /// The distinct request methods seen, sorted.
    pub methods: Vec<String>,
    /// The signaling-diagnosis hints for the call.
    pub hints: Vec<String>,
}

/// Summarize one dialog into the fields [`compare_dialogs`] diffs.
pub fn dialog_side(dialog: &SipDialog) -> DialogSide {
    let mut methods: Vec<String> = dialog
        .messages
        .iter()
        .filter(|m| m.is_request)
        .filter_map(|m| m.method.as_ref().map(|x| x.as_str().to_string()))
        .collect();
    methods.sort();
    methods.dedup();
    DialogSide {
        call_id: dialog.call_id.clone(),
        state: format!("{:?}", dialog.state()),
        final_status_code: dialog.final_status_code(),
        msg_count: dialog.messages.len(),
        methods,
        hints: crate::sip::diagnosis::diagnose_signaling(&dialog.messages).hints,
    }
}

/// Two dialogs summarized side by side, naming which fields differ.
///
/// The comparison itself is the rule worth sharing: an agent or a REST client
/// asked to diff two objects will sometimes report a difference that is not
/// there. `differences` names the fields that moved, in a fixed order, so both
/// surfaces answer the same "why did this call work and that one not?" the same
/// way. `hints` is reported per side but not diffed — two calls rarely carry
/// identical hint wording, and a hint delta is noise beside the four facts that
/// decide the outcome.
#[derive(Debug, Clone)]
pub struct DialogComparison {
    /// The first dialog's summary.
    pub a: DialogSide,
    /// The second dialog's summary.
    pub b: DialogSide,
    /// The field names that differ, a subset of `state`, `final_status_code`,
    /// `msg_count`, `methods`, in that order.
    pub differences: Vec<String>,
}

/// Compare two dialogs, naming the fields that differ. See [`DialogComparison`].
pub fn compare_dialogs(a: &SipDialog, b: &SipDialog) -> DialogComparison {
    let a = dialog_side(a);
    let b = dialog_side(b);
    let mut differences = Vec::new();
    if a.state != b.state {
        differences.push("state".to_string());
    }
    if a.final_status_code != b.final_status_code {
        differences.push("final_status_code".to_string());
    }
    if a.msg_count != b.msg_count {
        differences.push("msg_count".to_string());
    }
    if a.methods != b.methods {
        differences.push("methods".to_string());
    }
    DialogComparison { a, b, differences }
}

// ── Tests ────────────────────────────────────────────────────────────

/// Unit tests for dialog creation and the per-method state machines
/// (INVITE, REGISTER, SUBSCRIBE, and REFER-driven transfers).
#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::TransportProto;
    use crate::sip::parser::parse_sip;
    use std::net::{IpAddr, Ipv4Addr};

    type TestError = Box<dyn std::error::Error>;

    /// Fixed 127.0.0.1 address used as both source and destination of
    /// every test message.
    fn localhost() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// Fixed timestamp (2024-06-15 12:00:00 UTC) so tests are deterministic.
    fn ts() -> Result<DateTime<Utc>, TestError> {
        Ok(
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2024, 6, 15, 12, 0, 0)
                .single()
                .ok_or("invalid fixture timestamp")?,
        )
    }

    use crate::test_utils::build_sip_message as build_sip;

    /// Build and parse a minimal INVITE (CSeq 1, from-tag only) for the
    /// shared `dialog-test@example.com` Call-ID.
    fn make_invite() -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: \"Alice\" <sip:alice@example.com>;tag=t1",
                "To: \"Bob\" <sip:bob@example.com>",
                "Call-ID: dialog-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Build and parse a response with the given status, reason phrase, and
    /// CSeq method, carrying both from- and to-tags.
    fn make_response(
        status: u16,
        reason: &str,
        cseq_method: &str,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            &format!("SIP/2.0 {status} {reason}"),
            &[
                "From: \"Alice\" <sip:alice@example.com>;tag=t1",
                "To: \"Bob\" <sip:bob@example.com>;tag=t2",
                "Call-ID: dialog-test@example.com",
                &format!("CSeq: 1 {cseq_method}"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Build and parse an in-dialog request (CSeq 2) for the given method.
    fn make_request(method: &str) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            &format!("{method} sip:bob@example.com SIP/2.0"),
            &[
                "From: \"Alice\" <sip:alice@example.com>;tag=t1",
                "To: \"Bob\" <sip:bob@example.com>;tag=t2",
                "Call-ID: dialog-test@example.com",
                &format!("CSeq: 2 {method}"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Build and parse a response carrying the given `From` and `To` tags and
    /// CSeq, so a test can name which side of the dialog answered.
    fn make_tagged_response(
        status: u16,
        cseq: &str,
        from_tag: &str,
        to_tag: &str,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            &format!("SIP/2.0 {status} Status"),
            &[
                &format!("From: \"Alice\" <sip:alice@example.com>;tag={from_tag}"),
                &format!("To: \"Bob\" <sip:bob@example.com>;tag={to_tag}"),
                "Call-ID: dialog-test@example.com",
                &format!("CSeq: {cseq}"),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Feed `responses` to a fresh INVITE dialog from Alice (tag `t1`) and
    /// return the remote tag it settled on.
    fn remote_tag_after(
        responses: &[(u16, &str, &str, &str)],
    ) -> Result<Option<String>, TestError> {
        let mut dialog = SipDialog::new(&make_invite()?).ok_or("an INVITE opens a dialog")?;
        for &(status, cseq, from_tag, to_tag) in responses {
            update_state(
                &mut dialog,
                &make_tagged_response(status, cseq, from_tag, to_tag)?,
            );
        }
        Ok(dialog.to_tag)
    }

    /// An authentication challenge's tag is not the dialog's remote tag.
    ///
    /// [RFC 3261 section 12.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-12.1) creates a dialog only from a 101-199 or 2xx
    /// response; a `401` ends its transaction and creates none, and the
    /// re-sent INVITE is answered under a fresh tag. Keeping the challenge's
    /// tag made every consumer of `to_tag` name a dialog that never existed:
    /// on `Asterisk_ZFONE_XLITE.pcap` the vCon exporter could not match the
    /// callee's SDP to the callee and exported the call audio with no
    /// `parties`.
    #[test]
    fn the_answer_tag_replaces_an_auth_challenge_tag() -> Result<(), TestError> {
        assert_eq!(
            remote_tag_after(&[
                (401, "1 INVITE", "t1", "challenge"),
                (180, "2 INVITE", "t1", "callee"),
                (200, "2 INVITE", "t1", "callee"),
            ])?
            .as_deref(),
            Some("callee"),
        );
        // No provisional: the 2xx alone establishes the dialog.
        assert_eq!(
            remote_tag_after(&[
                (401, "1 INVITE", "t1", "challenge"),
                (200, "2 INVITE", "t1", "callee"),
            ])?
            .as_deref(),
            Some("callee"),
        );
        Ok(())
    }

    /// A call that fails after a challenge names the tag of the leg that
    /// reached the callee, carried by its provisional response.
    #[test]
    fn a_provisional_tag_replaces_an_auth_challenge_tag() -> Result<(), TestError> {
        assert_eq!(
            remote_tag_after(&[
                (407, "1 INVITE", "t1", "challenge"),
                (180, "2 INVITE", "t1", "early"),
                (486, "2 INVITE", "t1", "early"),
            ])?
            .as_deref(),
            Some("early"),
        );
        Ok(())
    }

    /// When forked legs ring under different tags, the leg that answers is
    /// the dialog, and nothing after the answer moves the tag.
    #[test]
    fn the_answering_fork_wins_and_the_tag_then_stays() -> Result<(), TestError> {
        assert_eq!(
            remote_tag_after(&[
                (180, "1 INVITE", "t1", "fork-a"),
                (180, "1 INVITE", "t1", "fork-b"),
                (200, "1 INVITE", "t1", "fork-b"),
                (200, "1 INVITE", "t1", "fork-a"),
            ])?
            .as_deref(),
            Some("fork-b"),
            "the first 2xx establishes the dialog; a later 2xx from another fork \
             is a second dialog, recorded in forked_answers"
        );
        Ok(())
    }

    /// Responses as (status, CSeq, `From` tag, `To` tag).
    type Responses<'a> = &'a [(u16, &'a str, &'a str, &'a str)];

    /// Feed `responses` to a fresh INVITE dialog from Alice (tag `t1`) and
    /// return the dialog.
    fn dialog_after(responses: Responses<'_>) -> Result<SipDialog, TestError> {
        let mut dialog = SipDialog::new(&make_invite()?).ok_or("an INVITE opens a dialog")?;
        for &(status, cseq, from_tag, to_tag) in responses {
            update_state(
                &mut dialog,
                &make_tagged_response(status, cseq, from_tag, to_tag)?,
            );
        }
        Ok(dialog)
    }

    /// A forked INVITE answered `2xx` by two legs is two dialogs
    /// ([RFC 3261 section 13.2.2.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-13.2.2.4)): the first answer stays the
    /// dialog, and the later fork's tag is recorded, not lost.
    #[test]
    fn a_second_fork_answer_is_recorded() -> Result<(), TestError> {
        let d = dialog_after(&[
            (180, "1 INVITE", "t1", "fork-a"),
            (180, "1 INVITE", "t1", "fork-b"),
            (200, "1 INVITE", "t1", "fork-b"),
            (200, "1 INVITE", "t1", "fork-a"),
        ])?;
        assert_eq!(
            d.to_tag.as_deref(),
            Some("fork-b"),
            "the first answer stays the dialog"
        );
        assert_eq!(
            d.forked_answers(),
            ["fork-a"],
            "the later fork's answer is recorded"
        );
        Ok(())
    }

    /// Three answering forks: every later one, in the order they answered.
    #[test]
    fn every_later_fork_answer_is_recorded_in_order() -> Result<(), TestError> {
        let d = dialog_after(&[
            (200, "1 INVITE", "t1", "fork-a"),
            (200, "1 INVITE", "t1", "fork-c"),
            (200, "1 INVITE", "t1", "fork-b"),
        ])?;
        assert_eq!(
            d.to_tag.as_deref(),
            Some("fork-a"),
            "the first answer stays the dialog"
        );
        assert_eq!(d.forked_answers(), ["fork-c", "fork-b"], "in arrival order");
        Ok(())
    }

    /// A stream of answers, each under a tag and an SDP of its own, fills the
    /// two lists of the call to their limits and no further.
    #[test]
    fn sdp_timeline_and_forks_are_capped_per_dialog() -> Result<(), TestError> {
        use crate::capture::input_limits::InputLimit;
        use crate::sip::sdp_timeline::{MAX_SDP_EXCHANGES_PER_DIALOG, track_sdp};

        let mut dialog = SipDialog::new(&make_invite()?).ok_or("an INVITE opens a dialog")?;
        let sent = 700;
        let mut answers = Vec::new();
        for n in 0..sent {
            let mut answer = make_tagged_response(200, "1 INVITE", "t1", &format!("fork-{n}"))?;
            answer.headers.push(crate::sip::message::SipHeader {
                name: "Content-Type".into(),
                value: "application/sdp".into(),
                line_span: None,
            });
            answer.body = format!(
                "v=0\r\no=- 0 0 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n\
                 m=audio {} RTP/AVP 0\r\n",
                4000 + n
            )
            .into_bytes()
            .into();
            answers.push(answer);
        }
        let mut unlisted = 0;
        let unrecorded = InputLimit::SdpExchanges.counted_during(|| {
            unlisted = InputLimit::ForkedAnswers.counted_during(|| {
                for answer in &answers {
                    update_state(&mut dialog, answer);
                }
            });
            for answer in &answers {
                track_sdp(&mut dialog.sdp_timeline, answer);
            }
        });
        assert_eq!(
            dialog.forked_answers().len(),
            MAX_FORKED_ANSWERS_PER_DIALOG,
            "full, and no further"
        );
        assert_eq!(dialog.forked_answers()[0], "fork-1", "the first stay");
        assert_eq!(
            unlisted,
            (sent - 1 - MAX_FORKED_ANSWERS_PER_DIALOG) as u64,
            "the first answer is the dialog's own, and the rest are counted"
        );
        assert_eq!(
            dialog.sdp_timeline.len(),
            MAX_SDP_EXCHANGES_PER_DIALOG,
            "full, and no further"
        );
        assert_eq!(
            unrecorded,
            (sent - MAX_SDP_EXCHANGES_PER_DIALOG) as u64,
            "each answer that left the timeline is counted"
        );
        let port = |place: usize| {
            dialog
                .sdp_timeline
                .get(place)
                .and_then(|exchange| exchange.media_port)
        };
        assert_eq!(
            [port(0), port(99), port(100), port(499)],
            [Some(4000), Some(4099), Some(4300), Some(4699)],
            "the first 100 and the newest 400 stay"
        );
        Ok(())
    }

    /// A call answered by one leg has no forked answer, however many legs
    /// rang or refused and however often the answer is retransmitted.
    #[test]
    fn one_answer_is_not_a_fork() -> Result<(), TestError> {
        let cases: [(&str, Responses<'_>); 4] = [
            (
                "retransmitted 200",
                &[(200, "1 INVITE", "t1", "a"), (200, "1 INVITE", "t1", "a")],
            ),
            (
                "forks that only rang",
                &[
                    (180, "1 INVITE", "t1", "a"),
                    (183, "1 INVITE", "t1", "b"),
                    (200, "1 INVITE", "t1", "a"),
                ],
            ),
            (
                "a fork that refused",
                &[(486, "1 INVITE", "t1", "a"), (200, "1 INVITE", "t1", "b")],
            ),
            (
                "unanswered",
                &[(180, "1 INVITE", "t1", "a"), (180, "1 INVITE", "t1", "b")],
            ),
        ];
        for (what, responses) in cases {
            let d = dialog_after(responses)?;
            assert!(
                d.forked_answers().is_empty(),
                "{what}: {:?}",
                d.forked_answers()
            );
        }
        Ok(())
    }

    /// Only a `2xx` to the request that opened the dialog is a fork's
    /// answer: not the `200` to a `BYE`, a `PRACK` or a re-INVITE, and not
    /// the answer to a re-INVITE the callee sent, whose `To` tag is the
    /// caller's own.
    #[test]
    fn a_2xx_to_another_request_is_not_a_fork_answer() -> Result<(), TestError> {
        let d = dialog_after(&[
            (200, "1 INVITE", "t1", "a"),
            (200, "2 BYE", "t1", "b"),
            (200, "3 PRACK", "t1", "c"),
            (200, "102 INVITE", "a", "t1"),
        ])?;
        assert!(d.forked_answers().is_empty(), "{:?}", d.forked_answers());
        Ok(())
    }

    /// Each fork is recorded once, whatever the order and repetition of
    /// retransmissions, and a `2xx` that carries no `To` tag records nothing.
    #[test]
    fn a_fork_answer_is_recorded_once() -> Result<(), TestError> {
        let d = dialog_after(&[
            (200, "1 INVITE", "t1", "a"),
            (200, "1 INVITE", "t1", "b"),
            (200, "1 INVITE", "t1", "a"),
            (200, "1 INVITE", "t1", "b"),
        ])?;
        assert_eq!(d.forked_answers(), ["b"], "one entry per fork");
        let mut untagged = SipDialog::new(&make_invite()?).ok_or("an INVITE opens a dialog")?;
        update_state(
            &mut untagged,
            &make_tagged_response(200, "1 INVITE", "t1", "a")?,
        );
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: \"Alice\" <sip:alice@example.com>;tag=t1",
                "To: \"Bob\" <sip:bob@example.com>",
                "Call-ID: dialog-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let no_tag = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;
        update_state(&mut untagged, &no_tag);
        assert!(
            untagged.forked_answers().is_empty(),
            "an untagged 2xx is no fork"
        );
        Ok(())
    }

    /// A 2xx answering a request the CALLEE sent carries the caller's tag in
    /// `To`, and must not become the remote tag.
    ///
    /// The Asterisk capture has this shape: the PBX re-INVITEs the caller,
    /// and the caller's `200 OK` has `To` tag equal to the dialog's `From` tag.
    #[test]
    fn a_reverse_reinvite_answer_keeps_the_callee_tag() -> Result<(), TestError> {
        assert_eq!(
            remote_tag_after(&[
                (401, "1 INVITE", "t1", "challenge"),
                (200, "2 INVITE", "t1", "callee"),
                (200, "102 INVITE", "callee", "t1"),
            ])?
            .as_deref(),
            Some("callee"),
        );
        // Before any answer, too: the caller's own tag is never the remote one.
        assert_eq!(
            remote_tag_after(&[
                (401, "1 INVITE", "t1", "challenge"),
                (200, "102 INVITE", "callee", "t1"),
            ])?
            .as_deref(),
            Some("challenge"),
        );
        Ok(())
    }

    /// Build `n` dialogs whose opening method is `method`.
    ///
    /// `method_breakdown` reads `d.method` and nothing else, so the rest of the
    /// dialog is irrelevant to it — but the dialogs are built through
    /// `SipDialog::new` rather than by struct literal, so a change to how the
    /// opening method is derived reaches these tests instead of being masked
    /// by a hand-set field.
    fn dialogs_of(method: &str, n: usize) -> Result<Vec<SipDialog>, TestError> {
        (0..n)
            .map(|_| -> Result<SipDialog, TestError> {
                Ok(SipDialog::new(&make_request(method)?).ok_or("a request opens a dialog")?)
            })
            .collect()
    }

    /// No dialogs means no rows — not a row saying zero.
    ///
    /// The negative case the surfaces actually hit: `find_problems` on a clean
    /// capture matches nothing, and a caller that trusts `by_method[0]` must
    /// find an empty array rather than a fabricated bucket.
    #[test]
    fn method_breakdown_of_nothing_is_empty() -> Result<(), TestError> {
        assert!(method_breakdown(std::iter::empty()).is_empty());
        Ok(())
    }

    /// One method, many dialogs: one row carrying the whole population.
    #[test]
    fn method_breakdown_counts_every_dialog_in_one_bucket() -> Result<(), TestError> {
        let dialogs = dialogs_of("REGISTER", 7)?;
        assert_eq!(
            method_breakdown(dialogs.iter()),
            vec![("REGISTER".to_string(), 7)]
        );
        Ok(())
    }

    /// The dominant method comes first, whatever order the dialogs arrive in.
    ///
    /// Built deliberately with the SMALLEST group first, because insertion
    /// order is the ordering a broken implementation would fall back to and
    /// this is the case that separates the two.
    #[test]
    fn method_breakdown_ranks_by_count_not_by_arrival() -> Result<(), TestError> {
        let mut dialogs = dialogs_of("MESSAGE", 1)?;
        dialogs.extend(dialogs_of("REGISTER", 2)?);
        dialogs.extend(dialogs_of("INVITE", 5)?);

        assert_eq!(
            method_breakdown(dialogs.iter()),
            vec![
                ("INVITE".to_string(), 5),
                ("REGISTER".to_string(), 2),
                ("MESSAGE".to_string(), 1),
            ]
        );
        Ok(())
    }

    /// Equal counts are ordered by method name, so two runs cannot disagree.
    ///
    /// This pins the CONTRACT rather than today's mechanism. The tally is a
    /// `BTreeMap` and the sort is stable, so ties already emerge in name order
    /// and removing the comparator's name tie-break changes no output — a
    /// mutation confirmed that. The assertion still belongs here: it is what
    /// keeps the observable order fixed if the tally ever becomes a `HashMap`,
    /// which is the change that would silently make two runs over one capture
    /// return rows in different orders.
    ///
    /// The methods are added in reverse alphabetical order so insertion order
    /// and name order disagree.
    #[test]
    fn method_breakdown_breaks_ties_by_name() -> Result<(), TestError> {
        let mut dialogs = dialogs_of("SUBSCRIBE", 3)?;
        dialogs.extend(dialogs_of("REGISTER", 3)?);
        dialogs.extend(dialogs_of("INVITE", 3)?);

        let rows = method_breakdown(dialogs.iter());
        let names: Vec<&str> = rows.iter().map(|(m, _)| m.as_str()).collect();
        assert_eq!(names, vec!["INVITE", "REGISTER", "SUBSCRIBE"]);
        assert!(rows.iter().all(|(_, c)| *c == 3), "got {rows:?}");
        Ok(())
    }

    /// A method sipnab has no variant for still gets its own bucket.
    ///
    /// The negative case for the METHOD side: `SipMethod::parse` maps an
    /// unknown token to `Custom`, and if `as_str` collapsed those to one label
    /// then two unrelated methods would share a row. An operator reading a
    /// breakdown of a capture full of vendor methods would see one meaningless
    /// bucket.
    #[test]
    fn method_breakdown_keeps_unknown_methods_apart() -> Result<(), TestError> {
        let mut dialogs = dialogs_of("FROBNICATE", 2)?;
        dialogs.extend(dialogs_of("WIDGET", 1)?);

        assert_eq!(
            method_breakdown(dialogs.iter()),
            vec![("FROBNICATE".to_string(), 2), ("WIDGET".to_string(), 1)]
        );
        Ok(())
    }

    /// One dialog is one row of one — the smallest population that is not empty.
    #[test]
    fn method_breakdown_of_a_single_dialog_is_one_row() -> Result<(), TestError> {
        let dialogs = dialogs_of("INVITE", 1)?;
        assert_eq!(
            method_breakdown(dialogs.iter()),
            vec![("INVITE".to_string(), 1)]
        );
        Ok(())
    }

    /// Every dialog lands in exactly one bucket: the counts sum to the input.
    ///
    /// The invariant both surfaces publish. REST asserts `by_method` sums to
    /// `total` and MCP to `total_matched`, and both of those go through a store
    /// and a filter; this checks the arithmetic itself, so a failure here says
    /// the tally is wrong rather than that the filter is.
    #[test]
    fn method_breakdown_counts_sum_to_the_population() -> Result<(), TestError> {
        let mut dialogs = dialogs_of("INVITE", 4)?;
        dialogs.extend(dialogs_of("REGISTER", 3)?);
        dialogs.extend(dialogs_of("OPTIONS", 9)?);

        let total: usize = method_breakdown(dialogs.iter())
            .iter()
            .map(|(_, c)| c)
            .sum();
        assert_eq!(total, dialogs.len());
        Ok(())
    }

    /// Two runs over one population return byte-identical rows.
    ///
    /// An agent diffing this field between polls must not see rows move for no
    /// reason. The tally is a `BTreeMap` today so this holds trivially; it stops
    /// holding the moment that becomes a `HashMap`, whose iteration order is
    /// randomized per process — and the failure would be intermittent, which is
    /// the kind nobody reproduces.
    #[test]
    fn method_breakdown_is_deterministic_across_runs() -> Result<(), TestError> {
        let mut dialogs = dialogs_of("INVITE", 2)?;
        dialogs.extend(dialogs_of("REGISTER", 2)?);
        dialogs.extend(dialogs_of("OPTIONS", 2)?);
        dialogs.extend(dialogs_of("SUBSCRIBE", 2)?);

        assert_eq!(
            method_breakdown(dialogs.iter()),
            method_breakdown(dialogs.iter())
        );
        Ok(())
    }

    /// A dialog opened by a RESPONSE is bucketed by its CSeq method.
    ///
    /// `SipDialog::new` takes the method from the request line for a request
    /// and from CSeq for a response, and a capture that starts mid-call carries
    /// only the latter. The two are different code paths, and a breakdown that
    /// saw only request-opened dialogs would silently under-count exactly the
    /// captures an operator takes during an incident.
    #[test]
    fn method_breakdown_buckets_a_response_opened_dialog_by_its_cseq() -> Result<(), TestError> {
        let dialog = SipDialog::new(&make_response(200, "OK", "INVITE")?)
            .ok_or("a response opens a dialog through its CSeq")?;
        assert_eq!(
            method_breakdown(std::iter::once(&dialog)),
            vec![("INVITE".to_string(), 1)]
        );
        Ok(())
    }

    /// Full INVITE lifecycle: Trying → (100) Trying → (180) Ringing →
    /// (200) InCall → (BYE) Completed, with identity fields populated.
    #[test]
    fn invite_full_lifecycle() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        assert_eq!(dialog.state, DialogState::Trying);
        assert_eq!(dialog.method, SipMethod::Invite);
        assert_eq!(dialog.call_id, "dialog-test@example.com");
        assert_eq!(dialog.from_user.as_deref(), Some("alice"));
        assert_eq!(dialog.to_user.as_deref(), Some("bob"));
        assert_eq!(dialog.from_display.as_deref(), Some("Alice"));
        assert_eq!(dialog.to_display.as_deref(), Some("Bob"));
        assert_eq!(dialog.from_tag.as_deref(), Some("t1"));

        // 100 Trying
        let trying = make_response(100, "Trying", "INVITE")?;
        update_state(&mut dialog, &trying);
        assert_eq!(dialog.state, DialogState::Trying);

        // 180 Ringing
        let ringing = make_response(180, "Ringing", "INVITE")?;
        update_state(&mut dialog, &ringing);
        assert_eq!(dialog.state, DialogState::Ringing);
        assert_eq!(dialog.to_tag.as_deref(), Some("t2"));

        // 200 OK
        let ok = make_response(200, "OK", "INVITE")?;
        update_state(&mut dialog, &ok);
        assert_eq!(dialog.state, DialogState::InCall);

        // BYE
        let bye = make_request("BYE")?;
        update_state(&mut dialog, &bye);
        assert_eq!(dialog.state, DialogState::Completed);
        Ok(())
    }

    /// CANCEL during Ringing moves the dialog to Canceled, and the 487
    /// confirmation keeps it there.
    #[test]
    fn invite_canceled() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let ringing = make_response(180, "Ringing", "INVITE")?;
        update_state(&mut dialog, &ringing);
        assert_eq!(dialog.state, DialogState::Ringing);

        // RFC 3261 9.1: the CANCEL only asks; the call keeps its label.
        let cancel = make_request("CANCEL")?;
        update_state(&mut dialog, &cancel);
        assert_eq!(dialog.state, DialogState::Ringing);

        // 9.2: the 487 says the cancel took effect.
        let terminated = make_response(487, "Request Terminated", "INVITE")?;
        update_state(&mut dialog, &terminated);
        assert_eq!(dialog.state, DialogState::Canceled);
        Ok(())
    }

    /// A 487 with no CANCEL in the capture still marks the dialog Canceled.
    ///
    /// [RFC 3261 section 21.4.25](https://www.rfc-editor.org/rfc/rfc3261.html#section-21.4.25): a 487 means the request "was terminated by a BYE or
    /// CANCEL request". The 487 alone is the proof; seeing the CANCEL is not a
    /// precondition for believing it. A CANCEL can take a different path from
    /// the response, a capture can start mid-dialog, and sampling can drop it.
    ///
    /// This arm previously did nothing at all unless the dialog was ALREADY
    /// Canceled, and because `487` matches before the `400..=699` arm the
    /// response did not fall through to Failed either. A canceled call whose
    /// CANCEL went uncaptured therefore sat in Ringing forever — reported as a
    /// call still waiting for an answer, which is a different diagnosis from
    /// the one the wire actually carried.
    #[test]
    fn invite_487_without_a_captured_cancel_is_canceled() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let ringing = make_response(180, "Ringing", "INVITE")?;
        update_state(&mut dialog, &ringing);
        assert_eq!(dialog.state, DialogState::Ringing);

        // No CANCEL is fed in: the 487 is the only evidence of termination.
        let terminated = make_response(487, "Request Terminated", "INVITE")?;
        update_state(&mut dialog, &terminated);
        assert_eq!(
            dialog.state,
            DialogState::Canceled,
            "a 487 is proof the INVITE transaction was terminated, with or \
             without the CANCEL in the capture"
        );
        Ok(())
    }

    /// A 487 arriving after the call was answered does NOT cancel it.
    ///
    /// The 2xx wins the race ([RFC 3261 section 9](https://www.rfc-editor.org/rfc/rfc3261.html#section-9), [RFC 3261 section 15](https://www.rfc-editor.org/rfc/rfc3261.html#section-15)): once a final 2xx is sent the
    /// CANCEL has no effect. Guarding the transition on Trying/Ringing/Canceled
    /// is what keeps a late or duplicated 487 from rewriting an established
    /// call, and mirrors the guard the 2xx arm uses.
    #[test]
    fn invite_487_after_answer_does_not_cancel() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let ok = make_response(200, "OK", "INVITE")?;
        update_state(&mut dialog, &ok);
        assert_eq!(dialog.state, DialogState::InCall);

        let terminated = make_response(487, "Request Terminated", "INVITE")?;
        update_state(&mut dialog, &terminated);
        assert_eq!(
            dialog.state,
            DialogState::InCall,
            "a 487 after a 2xx must not un-answer an established call"
        );
        Ok(())
    }

    /// An answered call's outcome is its 2xx, not a later re-INVITE (or forked)
    /// failure. `final_status_code` took the numeric MAX across every final
    /// INVITE response, so a 200 followed by a 488 reported 488 — an answered,
    /// in-call dialog counted as Failed, corrupting endpoint failure rates and
    /// group ASR/NER. The doc says the 2xx is the outcome of an answered call.
    #[test]
    fn final_status_code_prefers_a_2xx_over_a_later_failure() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("dialog")?;
        dialog.messages.push(make_response(200, "OK", "INVITE")?);
        dialog
            .messages
            .push(make_response(488, "Not Acceptable Here", "INVITE")?);
        assert_eq!(
            dialog.final_status_code(),
            Some(200),
            "an answered call reports its 2xx, not a later re-INVITE/forked failure"
        );
        Ok(())
    }

    /// A dialog opened by `method`, followed by the given `(code, reason,
    /// CSeq method)` responses, in order.
    fn dialog_with_responses(
        method: &str,
        responses: &[(u16, &str, &str)],
    ) -> Result<SipDialog, TestError> {
        let mut dialog = SipDialog::new(&make_request(method)?).ok_or("dialog")?;
        for (code, reason, cseq_method) in responses {
            dialog
                .messages
                .push(make_response(*code, reason, cseq_method)?);
        }
        Ok(dialog)
    }

    /// The final status read from CSeqs the caller parsed is the one
    /// `final_status_code` parses for itself, on every deciding shape: an
    /// answered call, a failure, a challenge only, a canceled call, a
    /// non-INVITE request, and a call with no final answer yet.
    #[test]
    fn final_status_code_of_parsed_cseqs_agrees() -> Result<(), TestError> {
        /// The opening method and the `(code, reason, CSeq method)` answers.
        type Shape<'a> = (&'a str, &'a [(u16, &'a str, &'a str)]);
        let shapes: [Shape<'_>; 6] = [
            (
                "INVITE",
                &[(180, "Ringing", "INVITE"), (200, "OK", "INVITE")],
            ),
            ("INVITE", &[(486, "Busy Here", "INVITE")]),
            (
                "INVITE",
                &[(407, "Proxy Authentication Required", "INVITE")],
            ),
            (
                "INVITE",
                &[(200, "OK", "CANCEL"), (487, "Request Terminated", "INVITE")],
            ),
            ("PUBLISH", &[(489, "Bad Event", "PUBLISH")]),
            ("INVITE", &[(180, "Ringing", "INVITE")]),
        ];
        for (method, responses) in shapes {
            let dialog = dialog_with_responses(method, responses)?;
            let cseqs = crate::sip::message::cseqs(&dialog.messages);
            assert_eq!(
                dialog.final_status_code_of(cseqs.iter().copied()),
                dialog.final_status_code(),
                "{method} {responses:?}"
            );
        }
        Ok(())
    }

    /// Handed parsed CSeqs, the final status parses none itself.
    #[test]
    fn final_status_code_of_parses_no_cseq() -> Result<(), TestError> {
        let dialog = dialog_with_responses("INVITE", &[(200, "OK", "INVITE")])?;
        let cseqs = crate::sip::message::cseqs(&dialog.messages);
        crate::test_utils::clear_parses();
        assert_eq!(
            dialog.final_status_code_of(cseqs.iter().copied()),
            Some(200),
            "the answer"
        );
        let (cseq, _, _) = crate::test_utils::worst_parses();
        assert_eq!(cseq, 0, "a CSeq was parsed {cseq} times");
        Ok(())
    }

    /// The final status is read from the CSeqs it is handed: a slice that
    /// says the 200 answered a CANCEL leaves the call without a final answer.
    #[test]
    fn final_status_code_of_reads_the_cseqs_it_is_handed() -> Result<(), TestError> {
        let dialog = dialog_with_responses("INVITE", &[(200, "OK", "INVITE")])?;
        let cseqs = [Some((1, "INVITE")), Some((1, "CANCEL"))];
        assert_eq!(
            dialog.final_status_code_of(cseqs),
            None,
            "the handed CSeq method decides, not the message's own header"
        );
        Ok(())
    }

    /// A non-INVITE dialog's final status is the final response to its own
    /// opening method. `final_status_code` read only responses whose CSeq
    /// method was `INVITE`, so a PUBLISH refused with 489 reported no final
    /// status on every surface (compare view, JSON, REST, MCP) while the
    /// state said `Failed` and the hint named the 489.
    #[test]
    fn final_status_code_reports_a_failed_non_invite_request() -> Result<(), TestError> {
        for (method, code, reason) in [
            ("PUBLISH", 489, "Bad Event"),
            ("SUBSCRIBE", 489, "Bad Event"),
            ("MESSAGE", 403, "Forbidden"),
            ("OPTIONS", 404, "Not Found"),
            ("REGISTER", 403, "Forbidden"),
        ] {
            let dialog = dialog_with_responses(method, &[(code, reason, method)])?;
            assert_eq!(
                dialog.final_status_code(),
                Some(code),
                "a {method} answered {code} reports {code}"
            );
        }
        Ok(())
    }

    /// A non-INVITE request that succeeded reports its 2xx, and a challenge it
    /// then answered is intermediate, as it is for INVITE.
    #[test]
    fn final_status_code_reports_a_non_invite_success_past_its_challenge() -> Result<(), TestError>
    {
        for method in ["REGISTER", "SUBSCRIBE", "PUBLISH", "MESSAGE", "OPTIONS"] {
            let dialog = dialog_with_responses(
                method,
                &[(401, "Unauthorized", method), (200, "OK", method)],
            )?;
            assert_eq!(
                dialog.final_status_code(),
                Some(200),
                "a challenged then accepted {method} reports 200"
            );
            let challenged = dialog_with_responses(method, &[(407, "Proxy Auth", method)])?;
            assert_eq!(
                challenged.final_status_code(),
                Some(407),
                "a {method} only ever challenged reports the challenge"
            );
        }
        Ok(())
    }

    /// A Call-ID that registers and then calls is one dialog opened by the
    /// REGISTER, and its outcome is the call's. The INVITE transaction decides
    /// whenever the dialog holds one: a call refused 403 reports 403, not the
    /// registrar's 200, and a call still ringing reports no final status.
    #[test]
    fn final_status_code_is_the_invites_when_a_register_opened_the_dialog() -> Result<(), TestError>
    {
        let refused = dialog_with_responses(
            "REGISTER",
            &[(200, "OK", "REGISTER"), (403, "Forbidden", "INVITE")],
        )?;
        assert_eq!(refused.final_status_code(), Some(403));

        let mut ringing = dialog_with_responses("REGISTER", &[(200, "OK", "REGISTER")])?;
        ringing.messages.push(make_invite()?);
        ringing
            .messages
            .push(make_response(180, "Ringing", "INVITE")?);
        assert_eq!(
            ringing.final_status_code(),
            None,
            "a call still ringing has no final status, whatever the REGISTER got"
        );
        Ok(())
    }

    /// Only responses to the dialog's own method count: a SUBSCRIBE accepted
    /// with 200 whose NOTIFY was then refused still reports the SUBSCRIBE's
    /// 200, and an INVITE dialog ignores the response to a mid-call OPTIONS.
    #[test]
    fn final_status_code_ignores_responses_to_other_methods() -> Result<(), TestError> {
        let subscribe = dialog_with_responses(
            "SUBSCRIBE",
            &[(200, "OK", "SUBSCRIBE"), (481, "No Transaction", "NOTIFY")],
        )?;
        assert_eq!(subscribe.final_status_code(), Some(200));

        let mut invite = SipDialog::new(&make_invite()?).ok_or("dialog")?;
        invite.messages.push(make_response(486, "Busy", "INVITE")?);
        invite.messages.push(make_response(200, "OK", "OPTIONS")?);
        assert_eq!(invite.final_status_code(), Some(486));

        let publish = dialog_with_responses("PUBLISH", &[(200, "OK", "OPTIONS")])?;
        assert_eq!(
            publish.final_status_code(),
            None,
            "a PUBLISH dialog with no response to the PUBLISH has no final status"
        );
        Ok(())
    }

    /// A challenged INVITE that then authenticates reaches `InCall`.
    ///
    /// `domain-primer.md` has always said 401/407 are *intermediate*, and the
    /// REGISTER handler implemented that. The INVITE one did not: a challenge
    /// fell into its `400..=699` arm and set `Failed`, and because the 2xx arm
    /// only transitions from Trying/Ringing/Canceled, the call could never
    /// recover. `outcome_code()` reported 200 while `state` said Failed. The
    /// rule is now one cell in `sip::dialog_state_machine` rather than a
    /// convention four handlers each had to remember.
    ///
    /// A captured BYE hid it, since BYE sets Completed unconditionally — which
    /// is why the sample captures read correctly and this survived. It bit a
    /// call still up, or one whose BYE was not captured. That is live capture.
    #[test]
    fn invite_challenged_then_answered_is_in_call() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut d = SipDialog::new(&invite).ok_or("dialog")?;

        update_state(&mut d, &make_response(100, "Trying", "INVITE")?);
        update_state(&mut d, &make_response(401, "Unauthorized", "INVITE")?);
        assert_ne!(
            d.state,
            DialogState::Failed,
            "an auth challenge is intermediate, not an outcome"
        );

        update_state(&mut d, &make_invite()?);
        update_state(&mut d, &make_response(180, "Ringing", "INVITE")?);
        assert_eq!(d.state, DialogState::Ringing);

        update_state(&mut d, &make_response(200, "OK", "INVITE")?);
        assert_eq!(
            d.state,
            DialogState::InCall,
            "a challenged call that authenticates and answers is in call"
        );
        Ok(())
    }

    /// A 407 proxy challenge behaves the same as a 401.
    #[test]
    fn invite_proxy_challenged_then_answered_is_in_call() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut d = SipDialog::new(&invite).ok_or("dialog")?;
        update_state(
            &mut d,
            &make_response(407, "Proxy Authentication Required", "INVITE")?,
        );
        update_state(&mut d, &make_response(200, "OK", "INVITE")?);
        assert_eq!(d.state, DialogState::InCall);
        Ok(())
    }

    /// A SUBSCRIBE challenge does not terminate the subscription.
    ///
    /// Same rule, same reason: the client re-subscribes with credentials.
    #[test]
    fn subscribe_auth_challenge_is_not_terminal() -> Result<(), TestError> {
        let sub = make_request("SUBSCRIBE")?;
        let mut d = SipDialog::new(&sub).ok_or("dialog")?;
        for code in [401u16, 407] {
            d.state = DialogState::Trying;
            update_state(&mut d, &make_response(code, "Challenge", "SUBSCRIBE")?);
            assert_ne!(
                d.state,
                DialogState::Terminated,
                "{code} challenge must not terminate a SUBSCRIBE dialog"
            );
        }
        update_state(&mut d, &make_response(200, "OK", "SUBSCRIBE")?);
        assert_eq!(d.state, DialogState::Active);
        Ok(())
    }

    /// A challenge a client never answers leaves no success behind.
    ///
    /// The dialog stays pre-answer rather than reporting Failed. `outcome_code`
    /// still reports the challenge, which is the documented rule: the challenge
    /// becomes the answer only for a call that drew one and never authenticated.
    #[test]
    fn invite_challenged_and_never_authenticated_does_not_reach_in_call() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut d = SipDialog::new(&invite).ok_or("dialog")?;
        update_state(
            &mut d,
            &make_response(407, "Proxy Auth Required", "INVITE")?,
        );
        assert!(
            matches!(d.state, DialogState::Trying | DialogState::Ringing),
            "expected a pre-answer state, got {:?}",
            d.state
        );
        assert_ne!(d.state, DialogState::InCall);
        Ok(())
    }

    /// Every seed method, crossed with every transaction a response can
    /// answer, crossed with every registered response code, from every state a
    /// real capture can reach the response in.
    ///
    /// The old sweep was a differential between this list and a second
    /// hand-written expectation table. Both were keyed the same way, so
    /// changing the dispatch moved one of them and a *different* cell fell out
    /// of agreement each time — five narrowings, five cells. The way to make
    /// it green was to edit the expectation to match the implementation, at
    /// which point it restated the code instead of stating a rule.
    ///
    /// It also could not build the cells that mattered. `make_response` was
    /// always called with the dialog's OWN method, so every response in the
    /// sweep carried a CSeq matching the seed — and the mid-dialog shape is a
    /// `CANCEL`-seeded dialog receiving a `487` whose CSeq says `INVITE`. And
    /// the dialog was fresh, so the starting state was only ever `Trying` or
    /// `Pending` while three of the four INVITE response arms are guarded on
    /// the state.
    ///
    /// Both axes are widened here, and the assertions are properties of the
    /// result rather than agreement with a second copy of the table. The table
    /// itself is proved in `sip::dialog_state_machine`; what this proves is
    /// that the pipeline around it — dialog creation, the creating message's
    /// own transition, family selection — feeds it the right coordinate.
    #[test]
    fn every_method_and_class_reaches_a_declared_state() -> Result<(), TestError> {
        use crate::sip::response_codes::{ResponseClass, response_class};

        const METHODS: [&str; 14] = [
            "ACK",
            "BYE",
            "CANCEL",
            "INFO",
            "INVITE",
            "MESSAGE",
            "NOTIFY",
            "OPTIONS",
            "PRACK",
            "PUBLISH",
            "REFER",
            "REGISTER",
            "SUBSCRIBE",
            "UPDATE",
        ];
        // The transactions a response can answer. Not the full method list:
        // the axis exists to separate "answers the transaction that decides
        // this dialog" from "answers some other transaction in it", and these
        // six cover both sides for every family.
        const CSEQ_METHODS: [&str; 6] = ["INVITE", "BYE", "CANCEL", "REGISTER", "SUBSCRIBE", "ACK"];
        // Every code in the IANA registry, mirrored from docs/sip-response-codes.md.
        const CODES: [u16; 75] = [
            100, 180, 181, 182, 183, 199, 200, 202, 204, 300, 301, 302, 305, 380, 400, 401, 402,
            403, 404, 405, 406, 407, 408, 410, 412, 413, 414, 415, 416, 417, 420, 421, 422, 423,
            424, 425, 428, 429, 430, 433, 436, 437, 438, 439, 440, 469, 470, 480, 481, 482, 483,
            484, 485, 486, 487, 488, 489, 491, 493, 494, 500, 501, 502, 503, 504, 505, 513, 555,
            580, 600, 603, 604, 606, 607, 608,
        ];
        // How far the dialog is driven before the measured response arrives.
        // The empty warmup is where the old sweep stopped.
        const WARMUPS: [&[u16]; 3] = [&[], &[180], &[180, 200]];

        // Parsed once and cloned: 14 x 3 x 6 x 75 coordinates would otherwise
        // re-parse the same few hundred messages tens of thousands of times.
        let responses: Vec<(u16, &str, SipMessage)> = CODES
            .iter()
            .flat_map(|&code| {
                CSEQ_METHODS.iter().map(move |&m| -> Result<_, TestError> {
                    Ok((code, m, make_response(code, "x", m)?))
                })
            })
            .collect::<Result<_, _>>()?;
        let warm_responses: Vec<(u16, SipMessage)> = [180u16, 200]
            .iter()
            .map(|&code| -> Result<_, TestError> {
                Ok((code, make_response(code, "x", "INVITE")?))
            })
            .collect::<Result<_, _>>()?;
        let warm = |code: u16| -> Result<&SipMessage, TestError> {
            Ok(&warm_responses
                .iter()
                .find(|(c, _)| *c == code)
                .ok_or("warmup response built above")?
                .1)
        };

        /// Does this state mean the dialog still has no outcome?
        fn undecided(state: &DialogState) -> bool {
            matches!(
                state,
                DialogState::Trying | DialogState::Ringing | DialogState::Pending
            )
        }

        let mut cells = 0usize;
        let mut warmed_past_setup = 0usize;
        for method in METHODS {
            let req = if method == "INVITE" {
                make_invite()?
            } else {
                make_request(method)?
            };
            if SipDialog::new(&req).is_none() {
                continue;
            }
            for warmup in WARMUPS {
                // What `DialogStore::process_message` does at creation: the
                // creating message's own transition is applied, so a
                // BYE-seeded dialog starts Completed and a CANCEL-seeded one
                // starts Canceled.
                let mut seeded = SipDialog::new(&req).ok_or("the seed just constructed")?;
                update_state(&mut seeded, &req);
                for &code in warmup {
                    update_state(&mut seeded, warm(code)?);
                }
                let start = seeded.state.clone();
                if !undecided(&start) {
                    warmed_past_setup += 1;
                }
                for (code, cseq_method, response) in &responses {
                    let mut dialog = SipDialog::new(&req).ok_or("the seed just constructed")?;
                    update_state(&mut dialog, &req);
                    for &code in warmup {
                        update_state(&mut dialog, warm(code)?);
                    }
                    update_state(&mut dialog, response);
                    let class = response_class(*code);
                    let got = dialog.state.clone();
                    let seen = format!(
                        "a {method} dialog in {start:?} received {code} ({class:?}) on a \
                         {cseq_method} transaction and became {got:?}"
                    );

                    // A decided dialog is never returned to setup: the
                    // property that makes the live store's answer independent
                    // of the order a parallel reader delivers packets in.
                    if !undecided(&start) {
                        assert!(
                            !matches!(got, DialogState::Trying | DialogState::Ringing),
                            "{seen} — a decided call went back to setup"
                        );
                    }

                    // A provisional or a challenge is intermediate by
                    // definition, so neither may reach an outcome.
                    if matches!(class, ResponseClass::Provisional | ResponseClass::Challenge) {
                        assert!(
                            got == start || got == DialogState::Ringing,
                            "{seen} — an intermediate response decided the dialog"
                        );
                    }

                    // The rule the four `cseq_method == "INVITE"` comparisons
                    // were each expressing separately: in an INVITE dialog
                    // only the INVITE transaction says how the call was
                    // answered. The one exception is named rather than
                    // excused — a 2xx to a BYE proves the session ended (RFC
                    // 3261 §15.1.2) — and everything else must change nothing.
                    // This is the cell a family-only dispatch gets wrong, and
                    // it gets it wrong by reporting a dead call as a live
                    // channel.
                    if matches!(method, "INVITE" | "ACK" | "BYE" | "CANCEL" | "PRACK")
                        && *cseq_method != "INVITE"
                    {
                        if *cseq_method == "BYE" && class == ResponseClass::Success {
                            assert!(
                                matches!(got, DialogState::Completed) || got == start,
                                "{seen} — a 2xx to a BYE may only end the call"
                            );
                        } else {
                            assert_eq!(got, start, "{seen} — but it answers no INVITE");
                        }
                    }
                    cells += 1;
                }
            }
        }
        assert_eq!(
            cells,
            METHODS.len() * WARMUPS.len() * CODES.len() * CSEQ_METHODS.len(),
            "swept {cells} cells — a method stopped constructing a dialog and its \
             whole row went unchecked"
        );
        assert!(
            warmed_past_setup > 0,
            "every coordinate started in a pre-answer state — the state axis is \
             not being exercised, which is the gap this sweep was widened to close"
        );
        Ok(())
    }

    /// A 3xx moves the dialog to `Redirected`, not `Failed` and not `Trying`.
    ///
    /// [RFC 3261 section 21.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-21.3): a redirect names a Contact the UAC should try instead.
    /// The dialog ended, the call did not fail, and the retry is a new dialog
    /// with a new Call-ID. Before `Redirected` existed, no handler matched 3xx
    /// at all and the dialog kept its pre-answer state — a redirected call was
    /// indistinguishable from one nobody answered.
    #[test]
    fn invite_redirect_is_redirected() -> Result<(), TestError> {
        for code in [300u16, 301, 302, 305, 380] {
            let invite = make_invite()?;
            let mut d = SipDialog::new(&invite).ok_or("dialog")?;
            update_state(&mut d, &make_response(180, "Ringing", "INVITE")?);
            update_state(&mut d, &make_response(code, "Redirect", "INVITE")?);
            assert_eq!(
                d.state,
                DialogState::Redirected,
                "{code} should redirect the dialog, not fail or stall it"
            );
        }
        Ok(())
    }

    /// A 3xx after the call is answered changes nothing.
    ///
    /// Guarded on the pre-answer states like every other final-response
    /// transition: a late or spurious redirect must not un-answer a live call.
    #[test]
    fn invite_redirect_after_answer_does_not_redirect() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut d = SipDialog::new(&invite).ok_or("dialog")?;
        update_state(&mut d, &make_response(200, "OK", "INVITE")?);
        update_state(&mut d, &make_response(302, "Moved Temporarily", "INVITE")?);
        assert_eq!(d.state, DialogState::InCall);
        Ok(())
    }

    /// REGISTER, SUBSCRIBE and the generic machine redirect too.
    #[test]
    fn other_machines_redirect() -> Result<(), TestError> {
        for (method, _) in [("REGISTER", ()), ("SUBSCRIBE", ()), ("OPTIONS", ())] {
            let req = make_request(method)?;
            let mut d = SipDialog::new(&req).ok_or("dialog")?;
            update_state(&mut d, &make_response(302, "Moved Temporarily", method)?);
            assert_eq!(
                d.state,
                DialogState::Redirected,
                "{method} should redirect on a 3xx"
            );
        }
        Ok(())
    }

    /// An INVITE that carries a `To` tag before the call has any answer is
    /// still the call's own INVITE, not a re-INVITE: a re-INVITE is sent in
    /// an established dialog ([RFC 3261 section 14](https://www.rfc-editor.org/rfc/rfc3261.html#section-14)). Initial requests should
    /// not carry the tag (8.1.1.2), but some do, and reading this one as a
    /// re-INVITE left its 2xx, 486 or BYE deciding nothing.
    #[test]
    fn a_to_tag_on_the_calls_own_invite_does_not_make_it_a_reinvite() -> Result<(), TestError> {
        let tagged_invite = || -> Result<SipMessage, TestError> {
            let raw = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: \"Alice\" <sip:alice@example.com>;tag=t1",
                    "To: \"Bob\" <sip:bob@example.com>;tag=t2",
                    "Call-ID: dialog-test@example.com",
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            Ok(parse_sip(
                &raw,
                ts()?,
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )?)
        };
        for (code, outcome) in [
            (200, DialogState::InCall),
            (486, DialogState::Failed),
            (302, DialogState::Redirected),
        ] {
            let mut store = crate::sip::dialog_store::DialogStore::new(16, false);
            store.process_message(tagged_invite()?);
            store.process_message(make_tagged_response(code, "1 INVITE", "t1", "t2")?);
            let dialog = store
                .get("dialog-test@example.com")
                .ok_or("the store holds the call")?;
            assert_eq!(
                dialog.state(),
                &outcome,
                "a {code} to the call's own INVITE decides the call, To tag or not"
            );
        }
        Ok(())
    }

    /// A 503 error response to the initial INVITE moves the dialog to Failed.
    #[test]
    fn invite_failed() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let error = make_response(503, "Service Unavailable", "INVITE")?;
        update_state(&mut dialog, &error);
        assert_eq!(dialog.state, DialogState::Failed);
        Ok(())
    }

    /// A REGISTER dialog starts in Trying and moves to Registered on 200 OK.
    #[test]
    fn register_success() -> Result<(), TestError> {
        let raw = build_sip(
            "REGISTER sip:registrar.example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=r1",
                "To: <sip:alice@example.com>",
                "Call-ID: register-test@example.com",
                "CSeq: 1 REGISTER",
                "Content-Length: 0",
            ],
            b"",
        );
        let register = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;

        let mut dialog = SipDialog::new(&register).ok_or("should create dialog")?;
        assert_eq!(dialog.state, DialogState::Trying);
        assert_eq!(dialog.method, SipMethod::Register);

        let ok = make_response(200, "OK", "REGISTER")?;
        update_state(&mut dialog, &ok);
        assert_eq!(dialog.state, DialogState::Registered);
        Ok(())
    }

    /// A 200 OK to INVITE that races a CANCEL — the UAS answered before the
    /// CANCEL arrived — establishes the call per RFC 3261 (the CANCEL has no
    /// effect once a final 2xx exists), overriding the Canceled state.
    #[test]
    fn invite_200_after_cancel_becomes_incall() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        update_state(&mut dialog, &make_response(180, "Ringing", "INVITE")?);
        // RFC 3261 9.1: the CANCEL only asks; the call keeps its label.
        update_state(&mut dialog, &make_request("CANCEL")?);
        assert_eq!(dialog.state, DialogState::Ringing);

        // The 200 races the CANCEL and wins — the call was established.
        update_state(&mut dialog, &make_response(200, "OK", "INVITE")?);
        assert_eq!(dialog.state, DialogState::InCall);
        Ok(())
    }

    /// A REGISTER for `state_at`: the request, then each response in turn
    /// through `update_state`, every message kept as the store keeps it.
    fn register_with(responses: &[SipMessage]) -> Result<SipDialog, TestError> {
        let raw = build_sip(
            "REGISTER sip:registrar.example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=r1",
                "To: <sip:alice@example.com>",
                "Call-ID: register-at@example.com",
                "CSeq: 1 REGISTER",
                "Content-Length: 0",
            ],
            b"",
        );
        let register = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;
        let mut dialog = SipDialog::new(&register).ok_or("should create dialog")?;
        dialog.messages.push(register);
        for r in responses {
            update_state(&mut dialog, r);
            dialog.messages.push(r.clone());
        }
        Ok(dialog)
    }

    /// The auth loop: a REGISTER answered only by challenges stays
    /// `Trying` in the machine, but it is over -- `state_at` says `Failed`.
    /// A `2xx` after the challenge makes it `Registered` again.
    #[test]
    fn state_at_a_register_never_answered_2xx_after_a_challenge_is_failed() -> Result<(), TestError>
    {
        let now = ts()?;
        let looped = register_with(&[make_response(401, "Unauthorized", "REGISTER")?])?;
        assert_eq!(
            looped.state(),
            &DialogState::Trying,
            "the machine itself is unchanged"
        );
        assert_eq!(
            looped.state_at(now),
            DialogState::Failed,
            "a challenge never answered is a failed registration"
        );
        assert!(looped.state_at(now).is_final(), "Failed is a final state");
        let fresh = register_with(&[])?;
        assert_eq!(
            fresh.state_at(now),
            DialogState::Trying,
            "no answer yet is not over"
        );
        let answered = register_with(&[
            make_response(401, "Unauthorized", "REGISTER")?,
            make_response(200, "OK", "REGISTER")?,
        ])?;
        assert_eq!(
            answered.state_at(now),
            DialogState::Registered,
            "a 2xx after the challenge registers"
        );
        Ok(())
    }

    /// A registration whose granted interval ran out with no further message
    /// is `Expired` by the capture's clock; before that it is
    /// `Registered`. The interval is the 2xx's Contact `expires`.
    #[test]
    fn state_at_a_registration_past_its_expiry_is_expired() -> Result<(), TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: <sip:alice@example.com>;tag=r1",
                "To: <sip:alice@example.com>;tag=t2",
                "Call-ID: register-at@example.com",
                "CSeq: 1 REGISTER",
                "Contact: <sip:alice@192.0.2.1:5060>;expires=60",
                "Content-Length: 0",
            ],
            b"",
        );
        let ok = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;
        let dialog = register_with(&[ok])?;
        assert_eq!(
            dialog.state(),
            &DialogState::Registered,
            "the 200 registers"
        );
        let t0 = dialog.latest_message_at;
        assert_eq!(
            dialog.state_at(t0 + chrono::TimeDelta::seconds(59)),
            DialogState::Registered,
            "inside expires=60 it is registered"
        );
        assert_eq!(
            dialog.state_at(t0 + chrono::TimeDelta::seconds(61)),
            DialogState::Expired,
            "past expires=60 it is expired"
        );
        // No Contact/Expires: RFC 3261's default 3600 s.
        let plain = register_with(&[make_response(200, "OK", "REGISTER")?])?;
        assert_eq!(
            plain.state_at(t0 + chrono::TimeDelta::seconds(61)),
            DialogState::Registered,
            "the 3600 s default still holds at 61 s"
        );
        assert_eq!(
            plain.state_at(t0 + chrono::TimeDelta::seconds(3601)),
            DialogState::Expired,
            "past the 3600 s default it is expired"
        );
        Ok(())
    }

    /// A REGISTER request of the `register_with` dialog with CSeq `cseq`,
    /// with credentials when `authorized`.
    fn register_request(cseq: u32, authorized: bool) -> Result<SipMessage, TestError> {
        let cseq_line = format!("CSeq: {cseq} REGISTER");
        let mut headers = vec![
            "From: <sip:alice@example.com>;tag=r1",
            "To: <sip:alice@example.com>",
            "Call-ID: register-at@example.com",
            cseq_line.as_str(),
        ];
        if authorized {
            headers.push("Authorization: Digest username=\"alice\", realm=\"example.com\"");
        }
        headers.push("Content-Length: 0");
        let raw = build_sip("REGISTER sip:registrar.example.com SIP/2.0", &headers, b"");
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// A final answer to the REGISTER with CSeq `cseq`.
    fn register_answer(status: u16, reason: &str, cseq: u32) -> Result<SipMessage, TestError> {
        let cseq_line = format!("CSeq: {cseq} REGISTER");
        let raw = build_sip(
            &format!("SIP/2.0 {status} {reason}"),
            &[
                "From: <sip:alice@example.com>;tag=r1",
                "To: <sip:alice@example.com>;tag=t2",
                "Call-ID: register-at@example.com",
                cseq_line.as_str(),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Regression (review of the `d` filter): the client answered the 401
    /// with a credentialed REGISTER that has no answer yet. The registration
    /// is in flight, not over: `state_at` agrees with the machine (`Trying`).
    #[test]
    fn state_at_a_challenge_answered_by_a_later_register_is_trying() -> Result<(), TestError> {
        let now = ts()?;
        let in_flight = register_with(&[
            register_answer(401, "Unauthorized", 1)?,
            register_request(2, true)?,
        ])?;
        assert_eq!(
            in_flight.state(),
            &DialogState::Trying,
            "the machine says Trying"
        );
        assert_eq!(
            in_flight.state_at(now),
            DialogState::Trying,
            "a credentialed retry in flight is not a failed registration"
        );
        Ok(())
    }

    /// Success: the credentialed retry is answered `200`, so the dialog is
    /// `Registered` by both the machine and `state_at`.
    #[test]
    fn state_at_a_challenge_then_an_accepted_retry_is_registered() -> Result<(), TestError> {
        let now = ts()?;
        let done = register_with(&[
            register_answer(401, "Unauthorized", 1)?,
            register_request(2, true)?,
            register_answer(200, "OK", 2)?,
        ])?;
        assert_eq!(
            done.state_at(now),
            DialogState::Registered,
            "a retry answered 200 is a registration"
        );
        Ok(())
    }

    /// Failure: the retry is challenged again and nothing follows. The
    /// newest challenge was never answered, so the registration failed.
    #[test]
    fn state_at_a_retry_challenged_again_and_left_is_failed() -> Result<(), TestError> {
        let now = ts()?;
        let looped = register_with(&[
            register_answer(401, "Unauthorized", 1)?,
            register_request(2, true)?,
            register_answer(401, "Unauthorized", 2)?,
        ])?;
        assert_eq!(
            looped.state_at(now),
            DialogState::Failed,
            "the newest challenge has no later REGISTER"
        );
        Ok(())
    }

    /// Edge: a retransmission of the challenged REGISTER (same CSeq) is not
    /// an answer to the challenge, so the dialog is still `Failed`.
    #[test]
    fn state_at_a_retransmitted_challenged_register_is_still_failed() -> Result<(), TestError> {
        let now = ts()?;
        let retx = register_with(&[
            register_answer(401, "Unauthorized", 1)?,
            register_request(1, false)?,
        ])?;
        assert_eq!(
            retx.state_at(now),
            DialogState::Failed,
            "the same CSeq again is a retransmission, not a new REGISTER"
        );
        Ok(())
    }

    /// Edge: the capture holds the retry before the challenge (packets
    /// reordered). The retry's higher CSeq still answers the challenge.
    #[test]
    fn state_at_a_retry_captured_before_its_challenge_is_trying() -> Result<(), TestError> {
        let now = ts()?;
        let reordered = register_with(&[
            register_request(2, true)?,
            register_answer(401, "Unauthorized", 1)?,
        ])?;
        assert_eq!(
            reordered.state_at(now),
            DialogState::Trying,
            "the order of capture does not decide which REGISTER came later"
        );
        Ok(())
    }

    /// A 401/407 auth challenge to REGISTER is intermediate — the client
    /// re-registers with credentials — so it must not mark the dialog Failed.
    #[test]
    fn register_auth_challenge_is_not_failure() -> Result<(), TestError> {
        let raw = build_sip(
            "REGISTER sip:registrar.example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=r1",
                "To: <sip:alice@example.com>",
                "Call-ID: register-chal@example.com",
                "CSeq: 1 REGISTER",
                "Content-Length: 0",
            ],
            b"",
        );
        let register = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;

        for code in [401u16, 407] {
            let mut dialog = SipDialog::new(&register).ok_or("should create dialog")?;
            update_state(
                &mut dialog,
                &make_response(code, "Auth Required", "REGISTER")?,
            );
            assert_ne!(
                dialog.state,
                DialogState::Failed,
                "{code} auth challenge must not mark REGISTER Failed"
            );
        }
        Ok(())
    }

    /// A genuine 4xx failure (403 Forbidden) moves a REGISTER dialog to
    /// Failed. (401/407 auth challenges are intermediate — see
    /// `register_auth_challenge_is_not_failure`.)
    #[test]
    fn register_failure() -> Result<(), TestError> {
        let raw = build_sip(
            "REGISTER sip:registrar.example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=r1",
                "To: <sip:alice@example.com>",
                "Call-ID: register-fail@example.com",
                "CSeq: 1 REGISTER",
                "Content-Length: 0",
            ],
            b"",
        );
        let register = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;

        let mut dialog = SipDialog::new(&register).ok_or("should create dialog")?;

        let error = make_response(403, "Forbidden", "REGISTER")?;
        update_state(&mut dialog, &error);
        assert_eq!(dialog.state, DialogState::Failed);
        Ok(())
    }

    /// A SUBSCRIBE dialog starts in Pending and moves to Active on 200 OK.
    #[test]
    fn subscribe_lifecycle() -> Result<(), TestError> {
        let raw = build_sip(
            "SUBSCRIBE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=s1",
                "To: <sip:bob@example.com>",
                "Call-ID: subscribe-test@example.com",
                "CSeq: 1 SUBSCRIBE",
                "Event: presence",
                "Content-Length: 0",
            ],
            b"",
        );
        let subscribe = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;

        let mut dialog = SipDialog::new(&subscribe).ok_or("should create dialog")?;
        assert_eq!(dialog.state, DialogState::Pending);
        assert_eq!(dialog.method, SipMethod::Subscribe);

        let ok = make_response(200, "OK", "SUBSCRIBE")?;
        update_state(&mut dialog, &ok);
        assert_eq!(dialog.state, DialogState::Active);
        Ok(())
    }

    /// An in-dialog NOTIFY activates a Pending SUBSCRIBE dialog even
    /// before any 200 OK arrives.
    #[test]
    fn subscribe_notify_activates() -> Result<(), TestError> {
        let raw = build_sip(
            "SUBSCRIBE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=s1",
                "To: <sip:bob@example.com>",
                "Call-ID: sub-notify@example.com",
                "CSeq: 1 SUBSCRIBE",
                "Content-Length: 0",
            ],
            b"",
        );
        let subscribe = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;

        let mut dialog = SipDialog::new(&subscribe).ok_or("should create dialog")?;
        assert_eq!(dialog.state, DialogState::Pending);

        let notify = make_request("NOTIFY")?;
        update_state(&mut dialog, &notify);
        assert_eq!(dialog.state, DialogState::Active);
        Ok(())
    }

    /// An ACK after the 200 OK leaves the dialog in InCall (no transition).
    #[test]
    fn ack_does_not_change_state() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let ok = make_response(200, "OK", "INVITE")?;
        update_state(&mut dialog, &ok);
        assert_eq!(dialog.state, DialogState::InCall);

        let ack = make_request("ACK")?;
        update_state(&mut dialog, &ack);
        assert_eq!(dialog.state, DialogState::InCall); // Unchanged
        Ok(())
    }

    /// The remote To tag, absent on the initial INVITE, is captured from
    /// the first response that carries one (180 Ringing here).
    #[test]
    fn to_tag_captured_from_response() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;
        // Initial INVITE has no to_tag
        assert!(dialog.to_tag.is_none());

        let ringing = make_response(180, "Ringing", "INVITE")?;
        update_state(&mut dialog, &ringing);
        assert_eq!(dialog.to_tag.as_deref(), Some("t2"));
        Ok(())
    }

    /// SipDialog::new returns None for a message without a Call-ID header.
    #[test]
    fn missing_call_id_returns_none() -> Result<(), TestError> {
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
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;

        assert!(SipDialog::new(&msg).is_none());
        Ok(())
    }

    /// 183 Session Progress triggers the Ringing state just like 180.
    #[test]
    fn session_progress_triggers_ringing() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        // 183 Session Progress should also trigger Ringing state
        let progress = make_response(183, "Session Progress", "INVITE")?;
        update_state(&mut dialog, &progress);
        assert_eq!(dialog.state, DialogState::Ringing);
        Ok(())
    }

    // ── Transfer detection tests ────────────────────────────────────────

    /// Build and parse an in-dialog REFER (CSeq 3) with a Refer-To header
    /// targeting carol.
    fn make_refer() -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "REFER sip:bob@example.com SIP/2.0",
            &[
                "From: \"Alice\" <sip:alice@example.com>;tag=t1",
                "To: \"Bob\" <sip:bob@example.com>;tag=t2",
                "Call-ID: dialog-test@example.com",
                "CSeq: 3 REFER",
                "Refer-To: <sip:carol@example.com>",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Build and parse a NOTIFY with `Subscription-State: terminated`
    /// (signals the end of a REFER-initiated transfer subscription).
    fn make_notify_terminated() -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "NOTIFY sip:alice@example.com SIP/2.0",
            &[
                "From: \"Bob\" <sip:bob@example.com>;tag=t2",
                "To: \"Alice\" <sip:alice@example.com>;tag=t1",
                "Call-ID: dialog-test@example.com",
                "CSeq: 4 NOTIFY",
                "Subscription-State: terminated;reason=noresource",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// Build and parse a NOTIFY with `Subscription-State: active` (transfer
    /// still in progress).
    fn make_notify_active() -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "NOTIFY sip:alice@example.com SIP/2.0",
            &[
                "From: \"Bob\" <sip:bob@example.com>;tag=t2",
                "To: \"Alice\" <sip:alice@example.com>;tag=t1",
                "Call-ID: dialog-test@example.com",
                "CSeq: 4 NOTIFY",
                "Subscription-State: active",
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// A REFER received while InCall moves the dialog to Transferring.
    #[test]
    fn refer_during_incall_transitions_to_transferring() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let ok = make_response(200, "OK", "INVITE")?;
        update_state(&mut dialog, &ok);
        assert_eq!(dialog.state, DialogState::InCall);

        let refer = make_refer()?;
        update_state(&mut dialog, &refer);
        assert_eq!(dialog.state, DialogState::Transferring);
        Ok(())
    }

    /// A NOTIFY with `Subscription-State: terminated` while Transferring
    /// returns the dialog to InCall.
    #[test]
    fn notify_terminated_returns_to_incall() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let ok = make_response(200, "OK", "INVITE")?;
        update_state(&mut dialog, &ok);
        let refer = make_refer()?;
        update_state(&mut dialog, &refer);
        assert_eq!(dialog.state, DialogState::Transferring);

        let notify = make_notify_terminated()?;
        update_state(&mut dialog, &notify);
        assert_eq!(dialog.state, DialogState::InCall);
        Ok(())
    }

    /// A REFER received while still Trying does not start a transfer —
    /// only InCall dialogs can transition to Transferring.
    #[test]
    fn refer_outside_incall_no_transition() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;
        assert_eq!(dialog.state, DialogState::Trying);

        let refer = make_refer()?;
        update_state(&mut dialog, &refer);
        // Should remain Trying — REFER only triggers transfer from InCall
        assert_eq!(dialog.state, DialogState::Trying);
        Ok(())
    }

    /// A NOTIFY with `Subscription-State: active` keeps a Transferring
    /// dialog in Transferring (only "terminated" ends the transfer).
    #[test]
    fn notify_active_does_not_change_transferring() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let ok = make_response(200, "OK", "INVITE")?;
        update_state(&mut dialog, &ok);
        let refer = make_refer()?;
        update_state(&mut dialog, &refer);
        assert_eq!(dialog.state, DialogState::Transferring);

        // NOTIFY with Subscription-State: active should NOT transition back
        let notify = make_notify_active()?;
        update_state(&mut dialog, &notify);
        assert_eq!(dialog.state, DialogState::Transferring);
        Ok(())
    }

    /// Build a NOTIFY carrying an arbitrary `Subscription-State` value.
    fn make_notify_sub_state(value: &str) -> Result<SipMessage, TestError> {
        let sub_state = format!("Subscription-State: {value}");
        let raw = build_sip(
            "NOTIFY sip:alice@example.com SIP/2.0",
            &[
                "From: \"Bob\" <sip:bob@example.com>;tag=t2",
                "To: \"Alice\" <sip:alice@example.com>;tag=t1",
                "Call-ID: dialog-test@example.com",
                "CSeq: 4 NOTIFY",
                sub_state.as_str(),
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?)
    }

    /// A NOTIFY whose `Subscription-State` merely *starts with* "terminated"
    /// (e.g. `terminatedfoo`) must NOT end the transfer — only the exact
    /// `terminated` value token does ([RFC 6665 section 8.4](https://www.rfc-editor.org/rfc/rfc6665.html#section-8.4)).
    #[test]
    fn notify_terminatedfoo_does_not_return_to_incall() -> Result<(), TestError> {
        let invite = make_invite()?;
        let mut dialog = SipDialog::new(&invite).ok_or("should create dialog")?;

        let ok = make_response(200, "OK", "INVITE")?;
        update_state(&mut dialog, &ok);
        let refer = make_refer()?;
        update_state(&mut dialog, &refer);
        assert_eq!(dialog.state, DialogState::Transferring);

        let notify = make_notify_sub_state("terminatedfoo")?;
        update_state(&mut dialog, &notify);
        assert_eq!(
            dialog.state,
            DialogState::Transferring,
            "a Subscription-State prefixed with 'terminated' must not end the transfer"
        );
        Ok(())
    }

    /// A response with no CSeq creates no dialog, and — the point of the change
    /// — the real INVITE that follows still creates one with the RIGHT method.
    ///
    /// `method` is set once in `new()` and never corrected afterwards, so
    /// fabricating `UNKNOWN` here did not merely mislabel one malformed
    /// message: the dialog it created was keyed by Call-ID, so the genuine
    /// INVITE arriving later matched that entry instead of creating its own,
    /// and the wrong method survived for the rest of the capture. The second
    /// half of this test is what distinguishes a fix from a rename.
    #[test]
    fn a_response_without_cseq_does_not_poison_the_dialog_its_invite_creates()
    -> Result<(), TestError> {
        let raw = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: \"Alice\" <sip:alice@example.com>;tag=t1",
                "To: \"Bob\" <sip:bob@example.com>;tag=t2",
                "Call-ID: dialog-test@example.com",
                "Content-Length: 0",
            ],
            b"",
        );
        let orphan = parse_sip(
            &raw,
            ts()?,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )?;
        assert!(orphan.cseq().is_none(), "fixture must have no CSeq");

        assert!(
            SipDialog::new(&orphan).is_none(),
            "a response whose method cannot be determined must not create a \
             dialog — it would be keyed by Call-ID and permanently labeled"
        );

        // The genuine INVITE, same Call-ID, is unaffected and correct.
        let invite = make_request("INVITE")?;
        let dialog = SipDialog::new(&invite).ok_or("INVITE creates a dialog")?;
        assert_eq!(
            dialog.method,
            SipMethod::Invite,
            "the INVITE's own method must be recorded, not inherited from an \
             earlier malformed message"
        );
        Ok(())
    }
    /// Every surface spells a state the same way, for every variant.
    ///
    /// There were five tables: `Display`, the filter DSL's `state_to_str`, the
    /// report writer's `state_str`, an inline match in the TUI statistics
    /// view, and the call list's `state_display_labeled`. Adding a variant was
    /// compiler-caught in all five. CHANGING A SPELLING was caught in none,
    /// and `Redirected` was asserted in none of them — so renaming it in the
    /// DSL alone would have left `--filter "state == 'Redirected'"` silently
    /// returning zero rows against a capture full of 3xx.
    ///
    /// Drives every variant through `ALL`, so a new state is covered the day
    /// it is added rather than the day someone remembers to extend a list.
    #[test]
    fn every_surface_spells_every_state_the_same_way() -> Result<(), TestError> {
        for state in DialogState::ALL {
            let canonical = state.as_str();
            assert!(
                !canonical.is_empty(),
                "{state:?} has no name, so every surface would print nothing"
            );
            assert_eq!(
                state.to_string(),
                canonical,
                "Display disagrees with as_str for {state:?}"
            );
            assert_eq!(
                crate::sip::dsl::state_to_str_for_test(&state),
                canonical,
                "the filter DSL compares against a different spelling for \
                 {state:?}, so a filter naming it would match nothing"
            );
        }
        Ok(())
    }

    /// `is_final` names exactly the states a dialog ends in, over every state.
    ///
    /// Walks `ALL` rather than a hand-picked sample, so a new variant is
    /// classified the day it is added. The live vCon export writes a
    /// container for a final dialog and never for a running one: a state
    /// wrongly counted final exports a call mid-conversation, and one wrongly
    /// counted running is never exported while the capture runs.
    #[test]
    fn is_final_names_exactly_the_states_a_dialog_ends_in() -> Result<(), TestError> {
        let expected_final = [
            DialogState::Completed,
            DialogState::Canceled,
            DialogState::Failed,
            DialogState::Redirected,
            DialogState::Expired,
            DialogState::Terminated,
        ];
        for state in DialogState::ALL {
            assert_eq!(
                state.is_final(),
                expected_final.contains(&state),
                "{state:?} is classified the wrong way by is_final"
            );
        }
        Ok(())
    }

    /// `ALL` really is all of them.
    ///
    /// The list above is hand-written, so it can fall behind the enum. The
    /// compiler's exhaustiveness check on `as_str` is the only thing that
    /// knows the true set: matching every variant here and looking each up in
    /// `ALL` fails to compile when a variant is added and fails at runtime
    /// when `ALL` forgets one.
    #[test]
    fn every_state_is_listed_in_all() -> Result<(), TestError> {
        let named: Vec<&'static str> = DialogState::ALL.iter().map(|s| s.as_str()).collect();
        for state in [
            DialogState::Trying,
            DialogState::Ringing,
            DialogState::InCall,
            DialogState::Completed,
            DialogState::Canceled,
            DialogState::Failed,
            DialogState::Redirected,
            DialogState::Registered,
            DialogState::Expired,
            DialogState::Pending,
            DialogState::Active,
            DialogState::Terminated,
            DialogState::Transferring,
        ] {
            assert!(
                named.contains(&state.as_str()),
                "{state:?} is not in DialogState::ALL, so every gate that \
                 iterates ALL silently skips it"
            );
        }
        assert_eq!(
            named.len(),
            13,
            "ALL holds {} entries; a duplicate or a missing variant makes \
             every ALL-driven gate cover the wrong set",
            named.len()
        );
        Ok(())
    }

    /// An answered call and a busy one differ in state and outcome code, but
    /// share method set and message count — so the comparison names the two
    /// that moved and stays silent on the two that did not. The whole point of
    /// the shared rule is that neither surface diffs the pair itself and reports
    /// a difference that is not there.
    #[test]
    fn compare_names_only_the_fields_that_differ() -> Result<(), TestError> {
        // Build each dialog the way ingest does: advance state on the message
        // and then record it, so `state()` and the message-scanning accessors
        // (`final_status_code`, method set, count) agree.
        let mut answered = SipDialog::new(&make_invite()?).ok_or("dialog")?;
        let ok = make_response(200, "OK", "INVITE")?;
        update_state(&mut answered, &ok);
        answered.messages.push(ok);

        let mut busy = SipDialog::new(&make_invite()?).ok_or("dialog")?;
        let busy_resp = make_response(486, "Busy Here", "INVITE")?;
        update_state(&mut busy, &busy_resp);
        busy.messages.push(busy_resp);

        let a = dialog_side(&answered);
        assert_eq!(a.state, "InCall");
        assert_eq!(a.final_status_code, Some(200));
        assert_eq!(a.msg_count, 2);
        assert_eq!(a.methods, vec!["INVITE".to_string()]);

        let cmp = compare_dialogs(&answered, &busy);
        // The busy leg's own summary, so the diff is grounded in both sides.
        assert_eq!(cmp.b.state, "Failed");
        assert_eq!(cmp.b.final_status_code, Some(486));
        // Message count (2 vs 2) and method set ([INVITE] vs [INVITE]) match, so
        // only state and the outcome code are named — in that order.
        assert_eq!(
            cmp.differences,
            vec!["state".to_string(), "final_status_code".to_string()]
        );
        Ok(())
    }
}

/// [`seen_cseq_key`] spells the same key it always has, and builds it in one
/// allocation: it runs for every SIP message a dialog takes in.
#[cfg(test)]
mod seen_cseq_key_tests {
    use super::*;
    use crate::net::TransportProto;
    use crate::sip::parser::parse_sip;
    use crate::test_utils::build_sip_message as build_sip;
    use std::net::{IpAddr, Ipv4Addr};

    type TestError = Box<dyn std::error::Error>;

    /// The key as `format!` spelled it before it was built by hand: the
    /// reference every case is compared with.
    fn reference_key(msg: &SipMessage) -> Option<String> {
        let (seq, method) = msg.cseq()?;
        let branch = msg.top_via_branch().unwrap_or("");
        Some(if msg.is_request {
            format!("R {seq} {method}\n{branch}")
        } else {
            format!(
                "r{} {seq} {method}\n{branch}\n{}",
                msg.status_code.unwrap_or(0),
                msg.to_tag().unwrap_or("")
            )
        })
    }

    /// Parse a message with `first_line` and `headers`.
    fn parse(first_line: &str, headers: &[&str]) -> Result<SipMessage, TestError> {
        let raw = build_sip(first_line, headers, b"");
        let ts = chrono::TimeZone::with_ymd_and_hms(&Utc, 2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("invalid fixture timestamp")?;
        let host = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        Ok(
            parse_sip(&raw, ts, host, host, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("fixture should parse: {e:?}"))?,
        )
    }

    /// A request with the given CSeq and Via rows.
    fn request(cseq: &str, vias: &[&str]) -> Result<SipMessage, TestError> {
        let mut headers: Vec<&str> = vias.to_vec();
        headers.extend([
            "From: <sip:a@example.com>;tag=f1",
            "To: <sip:b@example.com>",
            "Call-ID: key@example.com",
        ]);
        headers.push(cseq);
        headers.push("Content-Length: 0");
        parse("INVITE sip:b@example.com SIP/2.0", &headers)
    }

    /// A response with the given status line, CSeq, To and Via rows.
    fn response(
        status: &str,
        cseq: &str,
        to: &str,
        vias: &[&str],
    ) -> Result<SipMessage, TestError> {
        let mut headers: Vec<&str> = vias.to_vec();
        headers.extend([
            "From: <sip:a@example.com>;tag=f1",
            "Call-ID: key@example.com",
        ]);
        headers.push(to);
        headers.push(cseq);
        headers.push("Content-Length: 0");
        parse(status, &headers)
    }

    /// Every case's key, next to the reference's.
    fn cases() -> Result<Vec<SipMessage>, TestError> {
        let via = "Via: SIP/2.0/UDP a.example.com;branch=z9hG4bKone";
        Ok(vec![
            request("CSeq: 1 INVITE", &[via])?,
            request("CSeq: 0 INVITE", &[via])?,
            request("CSeq: 4294967295 INVITE", &[via])?,
            request("CSeq: 42 INVITE", &[])?,
            request(
                "CSeq: 7 INVITE",
                &["Via: SIP/2.0/UDP a.example.com;branch="],
            )?,
            request("CSeq: 9 X-VERY-LONG-EXTENSION-METHOD-NAME", &[via])?,
            request("CSeq:   12    INVITE   trailing", &[via])?,
            response(
                "SIP/2.0 100 Trying",
                "CSeq: 1 INVITE",
                "To: <sip:b@example.com>",
                &[via],
            )?,
            response(
                "SIP/2.0 180 Ringing",
                "CSeq: 1 INVITE",
                "To: <sip:b@example.com>;tag=leg1",
                &[via],
            )?,
            response(
                "SIP/2.0 200 OK",
                "CSeq: 1 INVITE",
                "To: <sip:b@example.com>;tag=leg2",
                &[via],
            )?,
            response(
                "SIP/2.0 486 Busy Here",
                "CSeq: 3000000000 INVITE",
                "To: <sip:b@example.com>;tag=x",
                &[],
            )?,
            response(
                "SIP/2.0 699 Whatever",
                "CSeq: 2 BYE",
                "To: <sip:b@example.com>;tag=y",
                &[via],
            )?,
        ])
    }

    #[test]
    fn every_key_is_spelled_as_before() -> Result<(), TestError> {
        for msg in cases()? {
            assert_eq!(
                seen_cseq_key(&msg),
                reference_key(&msg),
                "key of {:?}",
                msg.cseq()
            );
        }
        Ok(())
    }

    #[test]
    fn a_request_key_names_its_sequence_method_and_branch() -> Result<(), TestError> {
        let msg = request(
            "CSeq: 5 INVITE",
            &["Via: SIP/2.0/UDP a.example.com;branch=z9hG4bKr"],
        )?;
        assert_eq!(
            seen_cseq_key(&msg).as_deref(),
            Some("R 5 INVITE\nz9hG4bKr"),
            "request key"
        );
        Ok(())
    }

    #[test]
    fn a_response_key_names_its_code_and_to_tag() -> Result<(), TestError> {
        let msg = response(
            "SIP/2.0 183 Session Progress",
            "CSeq: 5 INVITE",
            "To: <sip:b@example.com>;tag=t9",
            &["Via: SIP/2.0/UDP a.example.com;branch=z9hG4bKr"],
        )?;
        assert_eq!(
            seen_cseq_key(&msg).as_deref(),
            Some("r183 5 INVITE\nz9hG4bKr\nt9"),
            "response key"
        );
        Ok(())
    }

    #[test]
    fn a_response_with_no_to_tag_or_branch_keeps_its_empty_fields() -> Result<(), TestError> {
        let msg = response(
            "SIP/2.0 100 Trying",
            "CSeq: 1 INVITE",
            "To: <sip:b@example.com>",
            &[],
        )?;
        assert_eq!(
            seen_cseq_key(&msg).as_deref(),
            Some("r100 1 INVITE\n\n"),
            "empty branch and tag"
        );
        Ok(())
    }

    #[test]
    fn a_message_without_a_parseable_cseq_has_no_key() -> Result<(), TestError> {
        for cseq in [
            "CSeq: INVITE",
            "CSeq: 99999999999 INVITE",
            "CSeq: 1",
            "X-No-CSeq: 1",
        ] {
            let msg = request(cseq, &[])?;
            assert_eq!(seen_cseq_key(&msg), None, "{cseq} has no key");
            assert_eq!(reference_key(&msg), None, "{cseq} had no key before either");
        }
        Ok(())
    }

    #[test]
    fn a_key_is_built_in_one_allocation() -> Result<(), TestError> {
        for msg in cases()? {
            let (allocations, key) = crate::test_alloc::allocations_during(|| seen_cseq_key(&msg));
            assert!(key.is_some(), "every case has a key");
            assert_eq!(
                allocations,
                1,
                "the key of {:?} is one allocation",
                msg.cseq()
            );
        }
        Ok(())
    }

    #[test]
    fn a_key_holds_no_spare_capacity() -> Result<(), TestError> {
        for msg in cases()? {
            let key = seen_cseq_key(&msg).ok_or("every case has a key")?;
            assert_eq!(
                key.capacity(),
                key.len(),
                "the key of {:?} is sized exactly",
                msg.cseq()
            );
        }
        Ok(())
    }
}
