// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What a vCon holds of a call, for telling which of two containers with one
//! uuid holds more.
//!
//! A store that already has a vCon answers `409` to another with its uuid.
//! The forwarder ([`crate::app::vcon_forward`]) then has to know whether the
//! stored one says everything the refused one does, whether it is the other
//! way round, or neither: [`Contents::covers`]. Everything is counted from
//! the containers themselves, a container another program added to included,
//! so an answer is a proof and not a guess from the dates.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How far apart the starts or the ends of one recording may be in two
/// versions of it: less than five G.711 packets.
const RECORDING_SLACK: TimeDelta = TimeDelta::milliseconds(100);

/// One recording that carries media, inline or by URL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Recording {
    /// Its `content_hash`, when it has one.
    hash: Option<String>,
    /// When it begins.
    start: Option<DateTime<Utc>>,
    /// How long it is, in seconds.
    seconds: f64,
    /// How many channels its `parties` gives it.
    channels: usize,
}

impl Recording {
    /// Whether this recording holds all of `other`: the same file, or one
    /// that begins no later, ends no earlier and has no fewer channels.
    fn covers(&self, other: &Self) -> bool {
        if self.hash.is_some() && self.hash == other.hash {
            return true;
        }
        let (Some(start), Some(theirs)) = (self.start, other.start) else {
            return false;
        };
        let end = |at: DateTime<Utc>, seconds: f64| {
            at + TimeDelta::milliseconds((seconds * 1000.0).round() as i64)
        };
        start <= theirs + RECORDING_SLACK
            && end(start, self.seconds) + RECORDING_SLACK >= end(theirs, other.seconds)
            && self.channels >= other.channels
    }
}

/// What a vCon holds of a call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Contents {
    /// The SIP messages of its traces.
    messages: BTreeSet<String>,
    /// Its recordings that carry media.
    recordings: Vec<Recording>,
    /// How many of each other thing it holds: attachments by `purpose`,
    /// analyses by `type` and `vendor`, dialogs and events.
    counts: BTreeMap<String, usize>,
    /// Whether a completeness note says the call had ended.
    ended: bool,
    /// Whether a `live = true` rule wrote it of a call in progress, for its
    /// next version to take its place.
    in_progress: bool,
    /// When it was last written: `updated_at`.
    updated_at: Option<DateTime<Utc>>,
}

impl Contents {
    /// The contents of the container `bytes` hold: unsigned, signed or gzip.
    /// `None` for bytes that are not a vCon and for an encrypted one, which
    /// says nothing without its key.
    #[must_use]
    pub fn read(bytes: &[u8]) -> Option<Self> {
        use crate::capture::vcon_input::{MAX_CONTAINER_BYTES, Opened, open_bytes_reporting};
        match open_bytes_reporting(bytes, MAX_CONTAINER_BYTES).ok()? {
            Opened::Vcon { value, .. } if value.is_object() => Some(Self::of(&value)),
            _ => None,
        }
    }

    /// The contents of the unsigned vCon `vcon`.
    #[must_use]
    pub fn of(vcon: &Value) -> Self {
        let mut out = Self {
            messages: BTreeSet::new(),
            recordings: Vec::new(),
            counts: BTreeMap::new(),
            ended: false,
            in_progress: false,
            updated_at: moment(&vcon["updated_at"]),
        };
        let list = |name: &str| vcon[name].as_array().map(Vec::as_slice).unwrap_or_default();
        for attachment in list("attachments") {
            let purpose = attachment["purpose"].as_str().unwrap_or_default();
            out.count(format!("attachment {purpose}"));
            let body = json_body(attachment);
            match purpose {
                crate::output::vcon::MESSAGE_TRACE_PURPOSE => {
                    for m in body["messages"].as_array().into_iter().flatten() {
                        out.messages.insert(message_key(m));
                    }
                }
                crate::output::vcon::COMPLETENESS_PURPOSE => {
                    out.ended |= body["call_ended"].as_bool().unwrap_or_default();
                    out.in_progress |= body["in_progress"].as_bool().unwrap_or_default();
                }
                _ => {}
            }
        }
        for analysis in list("analysis") {
            out.count(format!(
                "analysis {} of {}",
                analysis["type"].as_str().unwrap_or_default(),
                analysis["vendor"].as_str().unwrap_or_default()
            ));
        }
        for _ in list("events") {
            out.count("event".to_owned());
        }
        for dialog in list("dialog") {
            out.count("dialog".to_owned());
            if dialog["type"] == "recording"
                && (dialog["body"].is_string() || dialog["url"].is_string())
            {
                out.recordings.push(Recording {
                    hash: dialog["content_hash"].as_str().map(str::to_owned),
                    start: moment(&dialog["start"]),
                    seconds: dialog["duration"].as_f64().unwrap_or_default(),
                    channels: dialog["parties"].as_array().map_or(1, Vec::len),
                });
            }
        }
        out
    }

    /// Count one more `what`.
    fn count(&mut self, what: String) {
        *self.counts.entry(what).or_insert(0) += 1;
    }

    /// Whether these contents hold everything `other` holds.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        other.messages.is_subset(&self.messages)
            && other
                .recordings
                .iter()
                .all(|theirs| self.recordings.iter().any(|ours| ours.covers(theirs)))
            && other
                .counts
                .iter()
                .all(|(what, n)| self.counts.get(what).copied().unwrap_or(0) >= *n)
            && (self.ended || !other.ended)
    }

    /// Whether these contents are a later version of `other`, one a
    /// `live = true` rule wrote while the call was in progress. Such a rule
    /// writes a call from its first message on, and each version takes the
    /// place of the one before: the last one has the audio, and can have fewer
    /// of the messages of a long call.
    #[must_use]
    pub fn takes_over(&self, other: &Self) -> bool {
        other.in_progress && other.updated_at.is_some() && self.updated_at > other.updated_at
    }

    /// The contents in a few words, for a refusal's reason.
    #[must_use]
    pub fn in_words(&self) -> String {
        // From 0.0: the sum of no numbers is -0.0.
        let seconds = self.recordings.iter().fold(0.0, |all, r| all + r.seconds);
        format!(
            "{} SIP message(s), {seconds:.1} s of audio, {} analysis and {} attachment object(s)",
            self.messages.len(),
            self.counted("analysis "),
            self.counted("attachment "),
        )
    }

    /// How many things whose name starts with `prefix` these contents hold.
    fn counted(&self, prefix: &str) -> usize {
        self.counts
            .iter()
            .filter(|(what, _)| what.starts_with(prefix))
            .map(|(_, n)| n)
            .sum()
    }
}

/// The RFC 3339 time a member holds.
fn moment(value: &Value) -> Option<DateTime<Utc>> {
    let at = DateTime::parse_from_rfc3339(value.as_str()?).ok()?;
    Some(at.with_timezone(&Utc))
}

/// The JSON of an object's `body`, which an `encoding` of `json` may hold as
/// a value or as its text.
fn json_body(object: &Value) -> Value {
    match &object["body"] {
        Value::String(text) => serde_json::from_str(text).unwrap_or_default(),
        body => body.clone(),
    }
}

/// What tells one message of a trace from the others: when it was captured,
/// from which socket, and what it is.
fn message_key(message: &Value) -> String {
    let of = |name: &str| match &message[name] {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    format!(
        "{} {}:{} {}{} {}",
        of("timestamp"),
        of("src"),
        of("src_port"),
        of("method"),
        of("status_code"),
        message["cseq"]["number"]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A vCon of `messages` SIP messages with `seconds` of audio.
    fn vcon(messages: u32, seconds: f64, ended: bool) -> Value {
        let trace: Vec<Value> = (0..messages)
            .map(|n| json!({"timestamp": format!("2026-01-01T00:00:{n:02}Z"), "cseq": {"number": 1}}))
            .collect();
        let mut dialog = json!({"type": "recording", "start": "2026-01-01T00:00:00Z"});
        if seconds > 0.0 {
            dialog["body"] = json!("AAAA");
            dialog["duration"] = json!(seconds);
            dialog["content_hash"] = json!(format!("sha512-{seconds}"));
        }
        json!({
            "vcon": "0.5.0",
            "dialog": [dialog],
            "attachments": [
                {"purpose": "sip-message-trace", "body": {"messages": trace}},
                {"purpose": "sipnab-capture-completeness", "body": {"call_ended": ended}},
            ],
            "analysis": [{"type": "report", "vendor": "sipnab"}],
        })
    }

    /// More messages, the BYE among them, with all of the audio is more.
    #[test]
    fn a_version_with_the_bye_and_the_audio_covers_the_first() {
        let first = Contents::of(&vcon(4, 9.58, false));
        let second = Contents::of(&vcon(6, 9.58, true));
        assert!(second.covers(&first), "it has the BYE and the audio");
        assert!(!first.covers(&second), "the first lacks the BYE");
    }

    /// The BYE without the audio is neither more nor less.
    #[test]
    fn a_version_without_the_audio_covers_nothing() {
        let first = Contents::of(&vcon(4, 9.58, false));
        let second = Contents::of(&vcon(6, 0.0, true));
        assert!(!second.covers(&first), "it lacks the audio");
        assert!(!first.covers(&second), "it lacks the BYE");
    }

    /// What another program added to the stored vCon counts.
    #[test]
    fn a_stored_transcript_is_not_covered_by_a_later_version() {
        let mut stored = vcon(4, 9.58, false);
        if let Some(list) = stored["analysis"].as_array_mut() {
            list.push(json!({"type": "transcript", "vendor": "example"}));
        }
        let later = Contents::of(&vcon(6, 9.58, true));
        assert!(
            !later.covers(&Contents::of(&stored)),
            "it lacks the transcript"
        );
    }

    /// A trace held as JSON text is the trace.
    #[test]
    fn a_body_of_json_text_is_read() {
        let mut text = vcon(4, 0.0, true);
        let body = text["attachments"][0]["body"].to_string();
        text["attachments"][0]["body"] = json!(body);
        assert_eq!(
            Contents::of(&text),
            Contents::of(&vcon(4, 0.0, true)),
            "the text of a body is its JSON"
        );
    }
}
