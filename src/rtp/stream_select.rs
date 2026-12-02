// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which ONE RTP stream an audio export carries.
//!
//! A call's audio export writes the whole call by default. A
//! [`StreamSelector`] narrows it to one stream: by its SSRC, and when an SSRC
//! is not unique in the call (a conference bridge, a forked call, a test tool
//! that replays one recording per call), by its source socket, destination
//! socket and session as well. The stream key is all four
//! ([`crate::rtp::stream::StreamKey`]).
//!
//! [`select`] is the one rule every surface applies: `--export-audio-ssrc`
//! on the CLI, `GET /v1/dialogs/{call_id}/audio?ssrc=` on REST, the MCP
//! `export_audio` tool's `ssrc` argument, and the TUI's one-stream save
//! (issue #969), which selects by the whole key. [`StreamSelector::from_parts`]
//! is the one parse of the four parts, so each surface refuses the same
//! input with the same sentence.

use std::fmt;
use std::net::SocketAddr;

use crate::rtp::stream::{RtpStream, StreamKey};

/// The most candidate streams a refusal lists; past it, the refusal says
/// how many more there are.
pub const MAX_LISTED: usize = 16;

/// Which one stream of a call an audio export carries: the SSRC, and
/// optionally the parts of the stream key that tell apart streams sharing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSelector {
    /// The stream's SSRC.
    pub ssrc: u32,
    /// The sender's socket, when given.
    pub src: Option<SocketAddr>,
    /// The receiver's socket, when given.
    pub dst: Option<SocketAddr>,
    /// The stream's session on its SSRC and socket pair, when given.
    pub session: Option<u32>,
}

/// Why a selector names no single stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectError {
    /// One part of the selector is malformed, or a narrowing part was given
    /// without the SSRC. REST answers 400; MCP refuses the argument.
    Invalid {
        /// The part at fault: `ssrc`, `src`, `dst` or `session`.
        param: &'static str,
        /// The sentence saying what is wrong and what is accepted.
        message: String,
    },
    /// No stream in scope matches. REST answers 404.
    NotFound(String),
    /// More than one stream in scope matches, and the refusal lists them.
    /// REST answers 400.
    Ambiguous(String),
}

impl fmt::Display for SelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { message, .. } | Self::NotFound(message) | Self::Ambiguous(message) => {
                f.write_str(message)
            }
        }
    }
}

impl std::error::Error for SelectError {}

/// Parse an SSRC given in hex, with or without a `0x` or `0X` prefix.
///
/// The rule `GET /v1/streams/{id}` reads its id by too.
///
/// # Errors
///
/// A sentence naming the text when it is empty, holds a character that is
/// not a hex digit (a sign among them), or is larger than `0xFFFFFFFF`.
pub fn parse_ssrc(text: &str) -> Result<u32, String> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    // `from_str_radix` alone takes a leading `+`, so every character is
    // checked to be a hex digit first.
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "ssrc '{text}' is not an SSRC: give it in hex, with or without 0x, \
             such as 0x1A2B3C4D"
        ));
    }
    u32::from_str_radix(digits, 16)
        .map_err(|_| format!("ssrc '{text}' is larger than the largest SSRC, 0xFFFFFFFF"))
}

/// Parse `text` as the socket `param` names.
fn parse_socket(param: &'static str, text: &str) -> Result<SocketAddr, SelectError> {
    text.parse().map_err(|_| SelectError::Invalid {
        param,
        message: format!(
            "{param} '{text}' is not a socket address: give IP:port, such as \
             192.0.2.10:40000, or [IPv6]:port"
        ),
    })
}

impl StreamSelector {
    /// The selector that matches exactly `key`.
    #[must_use]
    pub fn exact(key: &StreamKey) -> Self {
        Self {
            ssrc: key.ssrc,
            src: Some(key.src),
            dst: Some(key.dst),
            session: Some(key.session),
        }
    }

    /// Build a selector from the parts a surface was given, each as its text.
    ///
    /// # Returns
    ///
    /// `None` when no part was given: the export carries the whole call.
    ///
    /// # Errors
    ///
    /// [`SelectError::Invalid`] naming the part, when the SSRC or a socket
    /// does not parse, or when `src`, `dst` or `session` is given without
    /// the SSRC.
    pub fn from_parts(
        ssrc: Option<&str>,
        src: Option<&str>,
        dst: Option<&str>,
        session: Option<u32>,
    ) -> Result<Option<Self>, SelectError> {
        let Some(ssrc) = ssrc else {
            let given: Vec<&str> = [
                src.map(|_| "src"),
                dst.map(|_| "dst"),
                session.map(|_| "session"),
            ]
            .into_iter()
            .flatten()
            .collect();
            if given.is_empty() {
                return Ok(None);
            }
            return Err(SelectError::Invalid {
                param: "ssrc",
                message: format!(
                    "{} only narrows the stream an ssrc names: give the ssrc too",
                    given.join(", ")
                ),
            });
        };
        let ssrc = parse_ssrc(ssrc).map_err(|message| SelectError::Invalid {
            param: "ssrc",
            message,
        })?;
        Ok(Some(Self {
            ssrc,
            src: src.map(|t| parse_socket("src", t)).transpose()?,
            dst: dst.map(|t| parse_socket("dst", t)).transpose()?,
            session,
        }))
    }

    /// Whether `key` is a stream this selector names: the SSRC, and every
    /// other part that was given.
    #[must_use]
    pub fn matches(&self, key: &StreamKey) -> bool {
        key.ssrc == self.ssrc
            && self.src.is_none_or(|a| a == key.src)
            && self.dst.is_none_or(|a| a == key.dst)
            && self.session.is_none_or(|n| n == key.session)
    }
}

impl fmt::Display for StreamSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ssrc 0x{:08X}", self.ssrc)?;
        if let Some(src) = self.src {
            write!(f, ", src {src}")?;
        }
        if let Some(dst) = self.dst {
            write!(f, ", dst {dst}")?;
        }
        if let Some(session) = self.session {
            write!(f, ", session {session}")?;
        }
        Ok(())
    }
}

/// One stream's key as every refusal and status line writes it.
#[must_use]
pub fn describe_key(key: &StreamKey) -> String {
    format!(
        "0x{:08X} {} -> {} session {}",
        key.ssrc, key.src, key.dst, key.session
    )
}

/// `keys`, sorted, as a refusal lists them: at most [`MAX_LISTED`], then how
/// many more there are.
fn list(mut keys: Vec<&StreamKey>) -> String {
    keys.sort_by_key(|k| (k.ssrc, k.src, k.dst, k.session));
    let mut out = keys
        .iter()
        .take(MAX_LISTED)
        .map(|k| describe_key(k))
        .collect::<Vec<_>>()
        .join("; ");
    if keys.len() > MAX_LISTED {
        out.push_str(&format!("; and {} more", keys.len() - MAX_LISTED));
    }
    out
}

/// The one stream of `streams` that `selector` names.
///
/// `scope` names where the streams came from, for the refusal: `call
/// 'abc@example.com'`, say.
///
/// # Errors
///
/// [`SelectError::NotFound`] when no stream matches, listing the streams in
/// scope; [`SelectError::Ambiguous`] when more than one does, listing those.
pub fn select<'s>(
    selector: &StreamSelector,
    streams: impl IntoIterator<Item = &'s RtpStream>,
    scope: &str,
) -> Result<&'s RtpStream, SelectError> {
    let all: Vec<&RtpStream> = streams.into_iter().collect();
    let hits: Vec<&RtpStream> = all
        .iter()
        .copied()
        .filter(|s| selector.matches(&s.key))
        .collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] if all.is_empty() => Err(SelectError::NotFound(format!(
            "no stream matches {selector}: {scope} holds no RTP streams"
        ))),
        [] => Err(SelectError::NotFound(format!(
            "no stream of {scope} matches {selector}; its streams: {}",
            list(all.iter().map(|s| &s.key).collect())
        ))),
        many => Err(SelectError::Ambiguous(format!(
            "{} streams of {scope} match {selector}: {}. Give src, dst or session \
             to pick one",
            many.len(),
            list(many.iter().map(|s| &s.key).collect())
        ))),
    }
}

#[cfg(test)]
#[path = "stream_select_tests.rs"]
mod tests;

// Read only by tests of `output` (the CLI's core and REST) and `mcp`, all
// behind `native`, so it is built where they are.
#[cfg(all(test, feature = "native"))]
pub(crate) mod fixture;
