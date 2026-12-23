// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Two calls with one Call-ID.
//!
//! [RFC 3261 section 8.1.1.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-8.1.1.4)
//! asks for a Call-ID that is "globally unique identifier over space and
//! time". Load generators, PBXs that count from a process number and replayed
//! captures use one again. The second call is a call of its own: its own
//! dialog, its own media and its own vCon.
//!
//! This module holds the rules, as functions of the dialogs and one message:
//! [`starts_new_call`] says whether an INVITE opens another call under a
//! Call-ID already held, and [`owner`] says which of several calls with one
//! Call-ID a message belongs to. `DialogStore` applies them to the message
//! path and to a `--cores` merge alike.
//!
//! A later call is identified by its Call-ID and [`MARK`] with its place:
//! `a84b4c76e66710@192.0.2.10;call=2`. A `;` cannot be in a Call-ID
//! ([RFC 3261 section 25.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-25.1),
//! `callid`), and it needs no escape in a URL path.

use chrono::TimeDelta;

use super::SipMessage;
use super::dialog::{CANCEL_TIMEOUT, SipDialog, seen_cseq_key};
use super::dialog_state_machine::{Family, family_of_seed};
use super::method::SipMethod;

/// What stands between a Call-ID and the place of a later call that uses it.
pub const MARK: &str = ";call=";

/// The longest a request is sent again: 64*T1, timer B of
/// [RFC 3261 section 17.1.1.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.1.2).
/// The same bytes after it are not a retransmission.
const TRANSACTION_LIFE: TimeDelta = CANCEL_TIMEOUT;

/// The longest pause between two copies of one request that a client leaves: a
/// slow link's T1 of 2 s puts the last two copies of an INVITE 64 s apart.
const LONGEST_RESEND_GAP: TimeDelta = TimeDelta::seconds(64);

/// The identity of the `occurrence`-th call that uses `sip_call_id`: the
/// Call-ID itself for the first.
#[must_use]
pub(crate) fn identity(sip_call_id: &str, occurrence: u32) -> String {
    if occurrence <= 1 {
        sip_call_id.to_owned()
    } else {
        format!("{sip_call_id}{MARK}{occurrence}")
    }
}

/// The place of the call `key` identifies among the calls with its Call-ID.
#[must_use]
pub(crate) fn occurrence_of(key: &str) -> u32 {
    key.rsplit_once(MARK)
        .and_then(|(_, place)| place.parse().ok())
        .unwrap_or(1)
}

/// The Call-ID the messages of the call `key` identifies carry: `key` without
/// a later call's place.
#[must_use]
pub fn sip_call_id_of(key: &str) -> &str {
    match key.rsplit_once(MARK) {
        Some((wire, place)) if place.parse::<u32>().is_ok() => wire,
        _ => key,
    }
}

/// Whether `msg` is an INVITE that asks for a new call: a request without a
/// `To` tag. A re-INVITE carries one.
#[must_use]
pub(crate) fn is_opening_invite(msg: &SipMessage) -> bool {
    msg.is_request && msg.method.as_ref() == Some(&SipMethod::Invite) && msg.to_tag().is_none()
}

/// Whether the opening INVITE `msg` starts another call than `dialog`, which
/// carries the same Call-ID.
///
/// In doubt it does not: one call told as two loses its end, and two told as
/// one are both still there. So three things must hold.
///
/// 1. The dialog has an opening INVITE of its own. One a capture joined in the
///    middle may be given its INVITE later, from another file.
/// 2. The dialog has been quiet for [`TRANSACTION_LIFE`]. A proxy that hunts
///    over several targets, a client that answers a challenge or follows a
///    redirect, a retransmission and a copy of the INVITE seen at another hop
///    or behind a NAT all come sooner after the last message.
/// 3. One of these:
///    * The call ended with a BYE.
///    * `msg` is the dialog's own INVITE again, its CSeq and its branch, after
///      more than [`LONGEST_RESEND_GAP`]. No client leaves that long between
///      two copies, so the end of the first call was not captured, or it
///      failed and the client was started again.
///    * The call ended without an answer, and `msg` names a caller (`From`
///      tag) the dialog never saw.
///
/// `false` for any other message and for a dialog no INVITE opened: a REGISTER
/// or OPTIONS keeps one Call-ID for as long as the client runs.
#[must_use]
pub(crate) fn starts_new_call(dialog: &SipDialog, msg: &SipMessage) -> bool {
    if !is_opening_invite(msg)
        || !dialog.opening_invite_seen
        || family_of_seed(&dialog.method) != Family::Invite
    {
        return false;
    }
    let quiet = msg.timestamp - dialog.latest_message_at;
    if quiet < TRANSACTION_LIFE {
        return false;
    }
    let ended = dialog.state_at(msg.timestamp).is_final();
    (ended && dialog.bye_seen)
        || (quiet > LONGEST_RESEND_GAP
            && seen_cseq_key(msg).is_some_and(|key| dialog.seen_cseq.contains(&key)))
        || (ended && !knows_caller(dialog, msg))
}

/// Whether the dialog saw `msg`'s `From` tag on one of its two ends or on an
/// INVITE it stored. A B2BUA can keep the Call-ID and change the tags, so one
/// dialog can hold more than one caller tag.
fn knows_caller(dialog: &SipDialog, msg: &SipMessage) -> bool {
    let Some(tag) = msg.from_tag() else {
        return true;
    };
    dialog.from_tag.as_deref() == Some(tag)
        || dialog.to_tag.as_deref() == Some(tag)
        || dialog
            .messages
            .iter()
            .filter(|m| is_opening_invite(m))
            .any(|m| m.from_tag() == Some(tag))
}

/// The most calls with one Call-ID a message is compared with, the newest
/// ones. So a flood on one Call-ID costs a fixed amount for each message,
/// however many calls it made. A message of an older call goes to the newest
/// one that had begun.
pub(crate) const NEWEST_CALLS: usize = 8;

/// Which of `calls` a message belongs to, and whether its tags say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner {
    /// The call's index in the slice given.
    pub(crate) index: usize,
    /// The message's two tags are the call's.
    pub(crate) named: bool,
}

/// Which of `calls`, the calls with one Call-ID in the order they opened,
/// `msg` belongs to. `None` for no calls.
///
/// The newest call that [`claims`] it; else the newest that had begun when it
/// was sent.
#[must_use]
pub(crate) fn owner(calls: &[&SipDialog], msg: &SipMessage) -> Option<Owner> {
    if let Some(index) = calls.iter().rposition(|d| claims(d, msg)) {
        return Some(Owner { index, named: true });
    }
    let index = calls
        .iter()
        .rposition(|d| d.earliest_message_at <= msg.timestamp)
        .or(if calls.is_empty() { None } else { Some(0) })?;
    Some(Owner {
        index,
        named: false,
    })
}

/// Whether the two tags of `msg` are those of `dialog`: the caller's and an
/// answer's, in either order.
///
/// A call no answer reached yet claims an answer to its caller's INVITE,
/// whatever its `To` tag. Asked newest first, that keeps the answer from an
/// earlier call with the same tags: a proxy that answers without keeping state
/// gives every run of one INVITE the same `To` tag, and so does a replayed
/// capture.
fn claims(dialog: &SipDialog, msg: &SipMessage) -> bool {
    let (Some(from), Some(to), Some(caller)) =
        (msg.from_tag(), msg.to_tag(), dialog.from_tag.as_deref())
    else {
        return false;
    };
    let Some(callee) = dialog.to_tag.as_deref() else {
        return caller == from
            && !msg.is_request
            && dialog.earliest_message_at <= msg.timestamp
            && msg.cseq().is_some_and(|(_, method)| method == "INVITE");
    };
    let answered_as = |tag: &str| callee == tag || dialog.forked_answers.iter().any(|t| t == tag);
    (caller == from && answered_as(to)) || (caller == to && answered_as(from))
}

#[cfg(test)]
mod tests;
