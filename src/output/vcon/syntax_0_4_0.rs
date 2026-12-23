// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The vCon `0.4.0` syntax of draft-ietf-vcon-vcon-core-04, as sipnab
//! 0.5.295 wrote it. **Deprecated**: written only under
//! `[vcon] syntax = "0.4.0"`, for a store that refuses `0.5.0`.
//!
//! Everything the two syntaxes build differently is here, so that removing
//! the setting is removing this file, the places in the parent module that
//! name `syntax_0_4_0` or `is_0_4_0`, the members of
//! [`super::Dialog`] documented "0.4.0 only", and
//! [`REQUEST_SCHEMA_0_4_0`](crate::app::vcon_enrich::REQUEST_SCHEMA_0_4_0).
//!
//! What 0.4.0 says that 0.5.0 says elsewhere:
//!
//! | 0.4.0 | 0.5.0 |
//! |---|---|
//! | `redacted`, `amended` | `redacted_from`, `amended_from` |
//! | `dialog[].session_id`, `dialog[].originator` | `sessions[]` |
//! | `dialog[0].party_history`, with `event` | `events[]`, with `type` |
//! | a `transfer` Dialog Object for the first REFER, and a placeholder `recording` for its consultative call | a transfer event for each accepted REFER, and placeholder Session Objects |
//! | a `recording-set` around a recording whose ring wrapped | the Session Object's `start` and `duration` |
//! | text `parties`: sender, receiver; `incomplete` `parties`: both ends | the contributors only |
//!
//! `tests/vcon_syntax_0_4_0_test.rs` holds this module to the bytes the
//! released 0.5.295 binary wrote for every committed capture.

use chrono::{DateTime, Utc};
use serde::Serialize;

use super::{
    Dialog, Event, MediaVerdict, ObjectModel, ObservedAudio, Party, RECORDING_TYPE, SessionIdPair,
    Vcon,
};
use crate::rtp::audio_export::DialogAudio;
use crate::sip::dialog::SipDialog;

/// `dialog.type` of an observed transfer, one of the five values core-04
/// section 4.3.1 defines.
pub const TRANSFER_TYPE: &str = "transfer";

/// `dialog.type` of the wrapper carrying the CALL's clock around a recording
/// whose payload ring wrapped (core-04 section 4.3.3).
pub const RECORDING_SET_TYPE: &str = "recording-set";

/// `redacted.type` of a container a deny header withheld, as sipnab 0.5.295
/// and earlier wrote it: the deprecated syntax keeps what it wrote.
pub const CONTENT_WITHHELD: &str = "content-withheld";

/// One Party_History Object of core-04 section 4.3.13.1.
#[derive(Debug, Clone, Serialize)]
pub struct PartyEvent {
    /// Index into [`Vcon::parties`] of the party the event is about.
    pub party: usize,
    /// When the capture shows it, RFC 3339.
    pub time: String,
    /// One of `join`, `drop`, `hold`, `unhold`, `keydown`, `keyup`.
    pub event: &'static str,
    /// The DTMF digit, on `keydown` and `keyup` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub button: Option<String>,
}

impl From<Event> for PartyEvent {
    fn from(e: Event) -> Self {
        Self {
            party: e.party,
            time: e.time,
            event: e.kind,
            button: e.button,
        }
    }
}

/// `history` with every party index passed through `party`, for
/// [`super::merge_call_legs`].
pub(super) fn moved(history: Vec<PartyEvent>, party: &impl Fn(usize) -> usize) -> Vec<PartyEvent> {
    history
        .into_iter()
        .map(|e| PartyEvent {
            party: party(e.party),
            ..e
        })
        .collect()
}

/// Redact the two members only a 0.4.0 Dialog Object holds: the key events
/// go, as they do from `events`, and each half of the `session_id` that is
/// not the nil UUID becomes a token.
pub(super) fn redact(
    session_id: &mut Option<SessionIdPair>,
    party_history: &mut Option<Vec<PartyEvent>>,
    r: &crate::output::redact::Redactor<'_>,
) {
    if let Some(events) = party_history.as_mut() {
        events.retain(|e| !matches!(e.event, "keydown" | "keyup"));
        if events.is_empty() {
            *party_history = None;
        }
    }
    if let Some(pair) = session_id.as_mut() {
        for half in [&mut pair.local, &mut pair.remote] {
            if half.as_str() != super::NIL_SESSION_UUID {
                *half = r.opaque(half.as_str());
            }
        }
    }
}

/// The signaling Dialog Object: both ends in `parties` whatever the outcome,
/// and the `Session-ID` pair on the object.
pub(super) fn signaling_object(dialog: &SipDialog, start: String) -> Dialog {
    Dialog {
        parties: Some(vec![0, 1]),
        session_id: super::session_id_of(dialog),
        ..super::dialog_object(dialog, start, 0)
    }
}

/// What the first REFER in the ladder says about a transfer, answered or
/// not.
struct ObservedTransfer {
    /// The `Refer-To` target as a bare SIP URI, when one could be read.
    target: Option<String>,
    /// Whether the `Refer-To` carried a `Replaces` parameter.
    attended: bool,
}

/// The first REFER in the ladder.
fn observed_transfer(dialog: &SipDialog) -> Option<ObservedTransfer> {
    let refer = dialog.messages.iter().find(|m| {
        m.is_request && m.method.as_ref() == Some(&crate::sip::method::SipMethod::Refer)
    })?;
    let raw = refer.header("Refer-To").unwrap_or_default();
    Some(ObservedTransfer {
        target: super::refer_to_uri(raw),
        attended: raw
            .split_once('?')
            .is_some_and(|(_, q)| q.to_ascii_lowercase().contains("replaces=")),
    })
}

/// The decoded audio a carried or referenced recording came from.
fn decoded<'a>(audio: ObservedAudio<'a>) -> Option<&'a DialogAudio> {
    match audio {
        ObservedAudio::Decoded(d)
        | ObservedAudio::Encoded(d, _)
        | ObservedAudio::Referenced(d, _) => Some(d),
        ObservedAudio::NotConsidered
        | ObservedAudio::NothingToDecode(_)
        | ObservedAudio::WithheldByRedaction => None,
    }
}

/// Put a `recording-set` at index 0 around a recording whose ring wrapped.
///
/// `objects[0]` is the recording the shared media code filled in place. It
/// moves to the end as the member, holding the file's clock, its channel
/// parties and the media and nothing of the signaling; the set takes index 0
/// with the call's clock, measured from the first media packet to the last.
fn wrap_in_recording_set(dialog: &SipDialog, audio: &DialogAudio, objects: &mut Vec<Dialog>) {
    let span = audio
        .media_end
        .signed_duration_since(audio.media_start)
        .num_milliseconds()
        .max(0);
    let member = objects.len();
    let set = Dialog {
        start: Some(audio.media_start.to_rfc3339()),
        duration: Some(span as f64 / 1000.0),
        dialogs: Some(vec![member]),
        ..Dialog::bare(RECORDING_SET_TYPE, dialog.sip_call_id().to_owned())
    };
    let Some(first) = objects.first_mut() else {
        return;
    };
    let filled = std::mem::replace(first, set);
    objects.push(Dialog {
        start: filled.start,
        duration: filled.duration,
        recording_set: Some(0),
        parties: filled.parties,
        mediatype: filled.mediatype,
        encoding: filled.encoding,
        body: filled.body,
        url: filled.url,
        content_hash: filled.content_hash,
        ..Dialog::bare(RECORDING_TYPE, dialog.sip_call_id().to_owned())
    });
}

/// The 0.4.0 object model of one leg, in place of [`super::object_model`].
///
/// Appends to `parties` the first REFER's target, the unknown originator
/// when there is one, and the observer last.
pub(super) fn object_model(
    dialog: &SipDialog,
    audio: ObservedAudio<'_>,
    budget: usize,
    parties: &mut Vec<Party>,
    recorded: Option<&crate::output::vcon_siprec::Placed>,
    started: &str,
) -> ObjectModel {
    let transfer = observed_transfer(dialog);
    let target_party = transfer
        .as_ref()
        .and_then(|t| t.target.as_deref())
        .map(|uri| {
            parties.push(super::transfer_target_party(uri));
            parties.len() - 1
        });
    let caller = super::caller_party(dialog, parties);
    parties.push(super::observer_party());

    let mut objects = vec![signaling_object(dialog, started.to_string())];
    let media: MediaVerdict =
        super::media_objects(dialog, audio, &mut objects, budget, recorded, parties);
    if media.call_end.is_some()
        && let Some(audio) = decoded(audio)
    {
        wrap_in_recording_set(dialog, audio, &mut objects);
    }
    // `originator` on each object whose `parties` does not list the caller
    // first (core-04 section 4.3.5). The objects added below get none.
    for object in &mut objects {
        if let Some(listed) = &object.parties {
            object.originator = (listed.first() != Some(&caller)).then_some(caller);
        }
    }
    // On index 0 after the media is placed, because a ring-wrapped recording
    // replaces that object with its recording-set.
    let mut timed = super::party_events_of(dialog, 0);
    timed.sort_by_key(|(at, _)| *at);
    if let Some(first) = objects.first_mut() {
        first.party_history =
            (!timed.is_empty()).then(|| timed.into_iter().map(|(_, e)| e.into()).collect());
    }

    if let Some(observed) = transfer {
        // The consultative call of an attended transfer: the placeholder of
        // core-04 section 4.3, `{"type": "recording"}` and nothing else.
        let consultation = observed.attended.then(|| {
            objects.push(Dialog::bare(RECORDING_TYPE, String::new()));
            objects.len() - 1
        });
        objects.push(Dialog {
            start: Some(started.to_string()),
            transferor: Some(0),
            transferee: Some(1),
            transfer_target: target_party,
            original: Some(0),
            consultation,
            ..Dialog::bare(TRANSFER_TYPE, dialog.sip_call_id().to_owned())
        });
    }

    // A text names its sender, then the other party.
    objects.extend(super::text_dialogs_of(dialog).into_iter().map(|mut text| {
        if let Some(&[sender]) = text.parties.as_deref() {
            text.parties = Some(vec![sender, 1 - sender]);
        }
        text
    }));

    ObjectModel {
        sessions: Vec::new(),
        events: Vec::new(),
        dialog: objects,
        media,
        clause: String::new(),
    }
}

/// Merge the key events `added` into the signaling object's `party_history`,
/// in time order, in place of the merge into [`Vcon::events`].
pub(super) fn add_key_events(container: &mut Vcon, added: Vec<(DateTime<Utc>, Event)>) {
    let Some(signaling) = container.dialog.first_mut() else {
        return;
    };
    let mut timed: Vec<(DateTime<Utc>, PartyEvent)> = signaling
        .party_history
        .take()
        .unwrap_or_default()
        .into_iter()
        .map(|e| {
            let at = DateTime::parse_from_rfc3339(&e.time)
                .map_or(DateTime::<Utc>::MIN_UTC, |t| t.with_timezone(&Utc));
            (at, e)
        })
        .collect();
    timed.extend(added.into_iter().map(|(at, e)| (at, e.into())));
    timed.sort_by_key(|(at, _)| *at);
    signaling.party_history = Some(timed.into_iter().map(|(_, e)| e).collect());
}
