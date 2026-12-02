// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! One call's decoded RTP audio, written to a WAV file.
//!
//! The decode is [`crate::rtp::audio_export::decode_dialog_audio`]:
//! `GET /v1/dialogs/{call_id}/audio` serves its bytes, the MCP `export_audio`
//! tool writes them, and [`export_audio`] writes them for `--export-audio`,
//! through [`crate::rtp::audio_export::write_dialog_audio`], the same writer
//! and the same summary the tool's file gets. A Call-ID is found the way REST
//! finds it: by its streams, so a media-relay host that carries the streams
//! under the relay's Call-ID and never saw the dialog still exports them.

use std::path::{Path, PathBuf};

use crate::output::ReportFormat;
use crate::rtp::stream::RtpStream;
use crate::rtp::stream_select::{SelectError, StreamSelector, select};
use crate::rtp::stream_store::StreamStore;
use crate::sip::dialog_store::DialogStore;

/// The written file and what it holds: the path and summary MCP's
/// `export_audio` answers with, and the facts REST sends as headers
/// (`sipnab-audio-partial`, `sipnab-dialog-seen`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct AudioExport {
    /// Version of this answer's shape.
    pub schema_version: u32,
    /// Where the WAV was written.
    pub path: String,
    /// The export summary: the file, and every way it falls short of the
    /// call. The same text a note inside the WAV carries.
    pub summary: String,
    /// True when the file falls short of the call (a retention cap, a
    /// direction with no payload), as REST's `sipnab-audio-partial` says.
    pub partial: bool,
    /// Whether the capture held the SIP dialog, or only its streams, as
    /// REST's `sipnab-dialog-seen` says.
    pub dialog_seen: bool,
    /// How long the file plays, in seconds.
    pub duration_secs: f64,
    /// Samples per second per channel.
    pub sample_rate: u32,
    /// 1 for mono, 2 for stereo.
    pub channels: u16,
    /// The file's size in bytes.
    pub bytes: usize,
}

/// The file name of `call_id`'s WAV: the Call-ID made safe for a file name,
/// then, when `selector` picks one stream, `_0x` and its SSRC, then `.wav`.
///
/// The name REST offers in its `Content-Disposition` and the one
/// `--export-audio` writes when no path is named.
#[must_use]
pub fn wav_file_name(call_id: &str, selector: Option<&StreamSelector>) -> String {
    let stem = crate::rtp::audio_export::wav_filename_stem(call_id);
    match selector {
        Some(s) => format!("{stem}_0x{:08X}.wav", s.ssrc),
        None => format!("{stem}.wav"),
    }
}

/// Where `--export-audio` writes `call_id`'s WAV when no path is named:
/// [`wav_file_name`], in the current directory.
#[must_use]
pub fn default_path(call_id: &str, selector: Option<&StreamSelector>) -> PathBuf {
    PathBuf::from(wav_file_name(call_id, selector))
}

/// Why a call's audio export has no streams to decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Neither a dialog nor any RTP stream carries the Call-ID: REST's 404.
    NotCarried(String),
    /// The selector names no single stream of the call.
    Select(SelectError),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCarried(why) => f.write_str(why),
            Self::Select(e) => write!(f, "{e}"),
        }
    }
}

/// The streams a call's audio export decodes, and whether the dialog is held.
#[derive(Debug)]
pub struct CallStreams<'s> {
    /// The call's streams, or the one `selector` picked.
    pub streams: Vec<&'s RtpStream>,
    /// Every stream of the call, which the file's note judges the call's
    /// directions by.
    pub call: Vec<&'s RtpStream>,
    /// Whether the dialog store holds the call's SIP dialog.
    pub dialog_seen: bool,
}

impl CallStreams<'_> {
    /// Decode [`Self::streams`], judged against [`Self::call`].
    ///
    /// # Errors
    ///
    /// The decoder's, when nothing in the streams can be decoded.
    pub fn decode(&self) -> anyhow::Result<crate::rtp::audio_export::DialogAudio> {
        crate::rtp::audio_export::decode_selected_audio(&self.streams, &self.call)
    }
}

/// The streams of `call_id` that its audio export decodes: every stream of
/// the call, or with `selector`, the one stream [`select`] picks from them.
///
/// The one lookup the CLI, REST and MCP exports make. A Call-ID is found by
/// its streams as well as its dialog, so a media-relay host that never saw
/// the dialog still exports them.
///
/// # Errors
///
/// [`Refusal::NotCarried`] when neither store holds `call_id`;
/// [`Refusal::Select`] when `selector` names no single stream of the call.
pub fn call_streams<'s>(
    ds: &DialogStore,
    ss: &'s StreamStore,
    call_id: &'s str,
    selector: Option<&StreamSelector>,
) -> Result<CallStreams<'s>, Refusal> {
    let streams: Vec<&RtpStream> = ss.streams_for(call_id).collect();
    let dialog_seen = ds.get(call_id).is_some();
    if !dialog_seen && streams.is_empty() {
        return Err(Refusal::NotCarried(
            crate::rtp::stream_store::call_not_carried(call_id),
        ));
    }
    let picked = match selector {
        Some(selector) => vec![
            select(
                selector,
                streams.iter().copied(),
                &format!("call '{call_id}'"),
            )
            .map_err(Refusal::Select)?,
        ],
        None => streams.clone(),
    };
    Ok(CallStreams {
        streams: picked,
        call: streams,
        dialog_seen,
    })
}

/// Decode `call_id`'s audio, or the one stream `selector` picks, and write
/// it to `path`, which must not exist.
///
/// # Errors
///
/// The message REST's 404 carries when neither store holds `call_id`, the
/// selector's refusal when it names no single stream, the decoder's when
/// nothing can be decoded (REST's 422), and the open's or the write's, an
/// existing file among them, which is never replaced.
pub fn export_audio(
    ds: &DialogStore,
    ss: &StreamStore,
    call_id: &str,
    selector: Option<&StreamSelector>,
    path: &Path,
) -> Result<AudioExport, String> {
    let picked = call_streams(ds, ss, call_id, selector).map_err(|e| e.to_string())?;
    let dialog_seen = picked.dialog_seen;
    let audio = picked.decode().map_err(|e| e.to_string())?;
    let summary = crate::rtp::audio_export::write_dialog_audio(
        &audio,
        path,
        crate::new_file::CreateMode::NewOnly,
    )
    .map_err(|e| format!("{e:#}"))?;
    Ok(AudioExport {
        schema_version: 1,
        path: path.display().to_string(),
        summary,
        partial: !audio.partial.is_empty(),
        dialog_seen,
        duration_secs: audio.duration_secs,
        sample_rate: audio.sample_rate,
        channels: audio.channels,
        bytes: audio.wav.len(),
    })
}

/// The export as text: the summary line, then where a capture held only
/// the call's streams and not its dialog, a line saying so.
#[must_use]
pub fn render(answer: &AudioExport, _format: ReportFormat) -> String {
    let mut out = format!("{}\n", super::clean(&answer.summary));
    if !answer.dialog_seen {
        out.push_str("The capture holds this call's RTP streams but not its SIP dialog.\n");
    }
    out
}

#[cfg(test)]
#[path = "audio_tests.rs"]
mod tests;
