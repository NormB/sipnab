// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! When a live run writes a call's vCon again, and when it does not.
//!
//! A live run writes a call once it has ended, or once it has been idle for
//! two minutes. Messages can arrive after that: the BYE of a call whose media
//! stopped long before, a late answer, a retransmission. [`Extent`] is what a
//! container held of its call when it was written; [`Extent::later`] compares
//! the call as it is now with it:
//!
//! - Nothing a reader would miss ([`Later::Nothing`]): no new container.
//! - More to say ([`Later::Amend`]): a new version, which says it replaces
//!   the first and why.
//! - More to say, and part of what the first version holds is gone
//!   ([`Extent::lacks`]): no new container. The first one stays, and what the
//!   new one would hold is written beside it ([`WITHHELD_SUFFIX`]).
//!
//! A `live = true` rule writes versions from a call's first message on, and
//! each takes the place of the one before. Only the version of an ended call
//! is compared here: whatever came before it, that one is written.
//!
//! The audio of a written call is what goes first, because the run releases
//! it. [`audio_may_go`] says when: not before nothing more is to be expected
//! of the call.

use chrono::{DateTime, TimeDelta, Utc};

use crate::rtp::stream::RtpStream;
use crate::sip::dialog::{DialogState, SipDialog};

/// How long after a call's end a message of it can still arrive: 64*T1, the
/// longest a request or a response is sent again
/// ([RFC 3261 section 17](https://www.rfc-editor.org/rfc/rfc3261.html#section-17),
/// timers B, F and H).
const LATE_MESSAGES: TimeDelta = TimeDelta::seconds(32);

/// Later versions this process withheld, for [`withheld`].
static WITHHELD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Count a later version that was not written because it would hold less than
/// the written one.
pub(crate) fn note_withheld() {
    WITHHELD.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// How many calls changed after their container was written and were not
/// written again, because the new container would have held less.
#[must_use]
pub fn withheld() -> u64 {
    WITHHELD.load(std::sync::atomic::Ordering::Relaxed)
}

/// Changes of a written call that brought nothing new, for [`unchanged`].
static UNCHANGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Count a change of a written call that brought nothing its container lacks.
pub(crate) fn note_unchanged() {
    UNCHANGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// How many times messages arrived for a call whose vCon was written and all
/// were ones it holds, so nothing was written.
#[must_use]
pub fn unchanged() -> u64 {
    UNCHANGED.load(std::sync::atomic::Ordering::Relaxed)
}

/// What the name of a withheld version ends with, after the container's. Not
/// `.json`, so no spool reader takes it for a container.
pub const WITHHELD_SUFFIX: &str = ".withheld";

/// What a container written now would hold of a call.
#[derive(Debug, Clone, PartialEq)]
pub struct Extent {
    /// The call's state.
    state: DialogState,
    /// The final response that decided it.
    final_status: Option<u16>,
    /// The answers it drew: the first and every other fork's.
    answers: usize,
    /// Distinct messages seen, retransmissions left out.
    distinct: usize,
    /// Messages compaction dropped from the trace.
    compacted: usize,
    /// Streams linked to the call.
    streams: usize,
    /// RTP packets on them.
    packets: u64,
    /// Audio frames retained.
    held: u64,
    /// Audio frames no longer retained, whatever took them.
    lost: u64,
}

/// What a call has to say after its container was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Later {
    /// Nothing the container does not say.
    Nothing,
    /// More, for this reason: a new version is due.
    Amend(&'static str),
}

impl Extent {
    /// What a container of `dialog` with its `streams` would hold now. With
    /// `audio` false the rule writes no audio, so what was retained of it
    /// does not count.
    #[must_use]
    pub fn of<'a>(
        dialog: &SipDialog,
        streams: impl IntoIterator<Item = &'a RtpStream>,
        audio: bool,
    ) -> Self {
        let mut extent = Self {
            state: dialog.state().clone(),
            final_status: dialog.final_status_code(),
            answers: usize::from(dialog.to_tag.is_some()) + dialog.forked_answers().len(),
            distinct: dialog.seen_cseq.len(),
            compacted: dialog.messages_compacted,
            streams: 0,
            packets: 0,
            held: 0,
            lost: 0,
        };
        for s in streams {
            extent.streams += 1;
            extent.packets = extent.packets.saturating_add(s.packet_count);
            if audio {
                extent.held = extent.held.saturating_add(s.payload_buffer.len() as u64);
                extent.lost = extent
                    .lost
                    .saturating_add(s.payload_frames_dropped)
                    .saturating_add(s.payload_frames_released)
                    .saturating_add(s.payload_frames_released_after_export);
            }
        }
        extent
    }

    /// What the call has to say now, `self`, that a container written at
    /// `written` does not.
    #[must_use]
    pub fn later(&self, written: &Self) -> Later {
        let ended = self.state.is_final();
        let reason = if ended && !written.state.is_final() {
            "the call ended"
        } else if self.state != written.state {
            "the call's state changed"
        } else if self.final_status != written.final_status || self.answers > written.answers {
            "another answer arrived"
        } else if self.distinct > written.distinct {
            "more messages arrived"
        } else if !ended && self.packets > written.packets {
            // Of a call that has not ended. Packets after the end are a
            // sender that had not yet seen the BYE.
            "more media arrived"
        } else {
            return Later::Nothing;
        };
        Later::Amend(reason)
    }

    /// What a container of the call as it is now, `self`, would lack that the
    /// one written at `written` holds; `None` when it would hold all of it.
    #[must_use]
    pub fn lacks(&self, written: &Self) -> Option<&'static str> {
        if self.held < written.held || (written.held > 0 && self.lost > written.lost) {
            Some("audio")
        } else if self.streams < written.streams {
            Some("media streams")
        } else if self.compacted > written.compacted {
            Some("messages")
        } else {
            None
        }
    }
}

/// Whether the audio a written call retains may be released at `now`.
///
/// Once the call has ended and both its signaling and its media have been
/// quiet for 32 seconds, after which no late message can make a new
/// version due. A call that has not ended keeps
/// its audio, because its BYE makes one due, until it has been quiet for
/// `idle_window` ([`crate::sip::dialog_store::active_idle_window`]), after
/// which no surface counts it as a call in progress. `[limits]
/// max_audio_bytes` bounds what is kept either way.
#[must_use]
pub fn audio_may_go<'a>(
    dialog: &SipDialog,
    streams: impl IntoIterator<Item = &'a RtpStream>,
    now: DateTime<Utc>,
    idle_window: TimeDelta,
) -> bool {
    let quiet_since = streams
        .into_iter()
        .map(|s| s.last_seen)
        .fold(dialog.latest_message_at, std::cmp::max);
    if dialog.state_at(now).is_final() {
        // Media that goes on belongs to a call sipnab took for this one, or to
        // a sender that never saw the BYE; the window ends the wait for both.
        let silent = now - dialog.latest_message_at;
        return silent >= idle_window
            || (silent >= LATE_MESSAGES && now - quiet_since >= LATE_MESSAGES);
    }
    now - quiet_since >= idle_window
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A container's extent, from the fields the rules compare.
    fn extent(state: DialogState, distinct: usize, held: u64, lost: u64) -> Extent {
        Extent {
            state,
            final_status: Some(200),
            answers: 1,
            distinct,
            compacted: 0,
            streams: 1,
            packets: held + lost,
            held,
            lost,
        }
    }

    /// A BYE after an idle call was written makes a new version due while the
    /// audio is retained, and none once it was released: that version would
    /// hold less than the first.
    #[test]
    fn a_late_bye_amends_only_with_the_audio_still_held() {
        let written = extent(DialogState::InCall, 4, 479, 0);
        let ended = extent(DialogState::Completed, 6, 479, 0);
        assert_eq!(
            ended.later(&written),
            Later::Amend("the call ended"),
            "the BYE is news"
        );
        assert_eq!(ended.lacks(&written), None, "the audio is held");
        let released = extent(DialogState::Completed, 6, 0, 479);
        assert_eq!(
            released.lacks(&written),
            Some("audio"),
            "the audio was released"
        );
        // As many frames as before, and not the same ones.
        let refilled = extent(DialogState::Completed, 6, 479, 479);
        assert_eq!(
            refilled.lacks(&written),
            Some("audio"),
            "other frames are not the first ones"
        );
    }

    /// Retransmissions, and media after the end, are nothing new.
    #[test]
    fn a_retransmission_makes_no_version_due() {
        let written = extent(DialogState::Completed, 6, 100, 0);
        let mut again = written.clone();
        again.packets += 5;
        assert_eq!(
            again.later(&written),
            Later::Nothing,
            "no distinct message arrived"
        );
    }

    /// Media that resumes on a call written while it was on hold does.
    #[test]
    fn resumed_media_of_a_call_in_progress_makes_a_version_due() {
        let written = extent(DialogState::InCall, 4, 100, 0);
        let resumed = extent(DialogState::InCall, 4, 300, 0);
        assert_eq!(
            resumed.later(&written),
            Later::Amend("more media arrived"),
            "the hold ended"
        );
    }

    /// Messages that idle compaction dropped are not written over.
    #[test]
    fn a_compacted_call_is_not_written_over_its_whole_trace() {
        let written = extent(DialogState::InCall, 40, 0, 0);
        let mut ended = extent(DialogState::Completed, 90, 0, 0);
        ended.compacted = 20;
        assert_eq!(
            ended.lacks(&written),
            Some("messages"),
            "compaction dropped part of the trace"
        );
    }
}
