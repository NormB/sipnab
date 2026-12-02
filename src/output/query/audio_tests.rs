// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `--export-audio` with one stream selected: the core the CLI calls, and
//! the lookup REST and MCP share with it.

use super::{Refusal, call_streams, default_path, export_audio, wav_file_name};
use crate::rtp::stream_select::fixture::{self, CALL, FixtureError};
use crate::rtp::stream_select::{SelectError, StreamSelector};
use crate::sip::dialog_store::DialogStore;

/// The selector the parts name, which must be one.
fn sel(ssrc: &str, src: Option<&str>) -> Result<StreamSelector, FixtureError> {
    Ok(StreamSelector::from_parts(Some(ssrc), src, None, None)?.ok_or("a selector")?)
}

/// An empty dialog store: the fixture call is held by its streams alone.
fn no_dialogs() -> DialogStore {
    DialogStore::new(16, false)
}

/// Export the fixture call with `selector` into a fresh directory.
fn export(
    retain: bool,
    selector: Option<&StreamSelector>,
) -> Result<(Result<super::AudioExport, String>, tempfile::TempDir), FixtureError> {
    let dir = tempfile::tempdir()?;
    let ss = fixture::store(retain)?;
    let r = export_audio(
        &no_dialogs(),
        &ss,
        CALL,
        selector,
        &dir.path().join("out.wav"),
    );
    Ok((r, dir))
}

// ── success ───────────────────────────────────────────────────────────

#[test]
fn one_ssrc_exports_that_stream_alone_in_mono() -> Result<(), FixtureError> {
    let b = fixture::legs()?[1];
    let (r, dir) = export(true, Some(&sel("0xB002", None)?))?;
    let answer = r?;
    let wav = std::fs::read(dir.path().join("out.wav"))?;
    assert_eq!(fixture::channels(&wav)?, 1, "one stream is mono");
    assert_eq!(
        fixture::values(&wav)?,
        std::iter::once(fixture::g711(b.pt, b.byte)).collect(),
        "only stream B's samples"
    );
    assert_eq!(answer.channels, 1, "the answer says mono");
    assert!(
        !answer.partial,
        "one whole stream is not partial: {answer:?}"
    );
    Ok(())
}

#[test]
fn src_picks_the_second_sender_of_a_shared_ssrc() -> Result<(), FixtureError> {
    let a2 = fixture::legs()?[2];
    let (r, dir) = export(true, Some(&sel("a001", Some("203.0.113.30:40002"))?))?;
    r?;
    let wav = std::fs::read(dir.path().join("out.wav"))?;
    assert_eq!(
        fixture::values(&wav)?,
        std::iter::once(fixture::g711(a2.pt, a2.byte)).collect(),
        "only the A-law sender's samples"
    );
    Ok(())
}

#[test]
fn no_selector_exports_the_whole_call_as_before() -> Result<(), FixtureError> {
    let (r, dir) = export(true, None)?;
    let answer = r?;
    let wav = std::fs::read(dir.path().join("out.wav"))?;
    assert_eq!(fixture::channels(&wav)?, 2, "the whole call is stereo");
    assert!(
        answer.partial,
        "four streams in a two-channel file are partial: {answer:?}"
    );
    Ok(())
}

#[test]
fn call_streams_with_a_selector_holds_exactly_that_stream() -> Result<(), FixtureError> {
    let ss = fixture::store(true)?;
    let picked = call_streams(&no_dialogs(), &ss, CALL, Some(&sel("b002", None)?))
        .map_err(|e| e.to_string())?;
    let keys: Vec<_> = picked.streams.iter().map(|s| s.key.clone()).collect();
    assert_eq!(keys, vec![fixture::legs()?[1].key()], "stream B only");
    assert!(!picked.dialog_seen, "no dialog in the store");
    Ok(())
}

#[test]
fn the_file_name_carries_the_selected_ssrc() -> Result<(), FixtureError> {
    assert_eq!(
        wav_file_name(CALL, Some(&sel("b002", None)?)),
        "one-stream_example.com_0x0000B002.wav",
        "the SSRC tells the one-stream file from the call's"
    );
    assert_eq!(
        default_path(CALL, Some(&sel("b002", None)?)),
        std::path::PathBuf::from("one-stream_example.com_0x0000B002.wav"),
        "the CLI's default path is the same name"
    );
    Ok(())
}

// ── failure ───────────────────────────────────────────────────────────

#[test]
fn an_unknown_ssrc_writes_nothing_and_lists_the_calls_streams() -> Result<(), FixtureError> {
    let (r, dir) = export(true, Some(&sel("0xD004", None)?))?;
    let why = r.err().ok_or("an unknown SSRC is refused")?;
    assert!(why.contains("0x0000D004"), "names the SSRC: {why}");
    assert!(
        why.contains("0x0000B002"),
        "lists the call's streams: {why}"
    );
    assert!(
        !dir.path().join("out.wav").exists(),
        "no file for a refusal"
    );
    Ok(())
}

#[test]
fn a_shared_ssrc_alone_writes_nothing_and_says_how_to_narrow() -> Result<(), FixtureError> {
    let (r, dir) = export(true, Some(&sel("0xA001", None)?))?;
    let why = r.err().ok_or("an ambiguous SSRC is refused")?;
    assert!(why.contains("2 streams"), "counts the matches: {why}");
    assert!(why.contains("src"), "says how to narrow: {why}");
    assert!(
        !dir.path().join("out.wav").exists(),
        "no file for a refusal"
    );
    Ok(())
}

#[test]
fn a_stream_with_no_retained_audio_is_refused_by_the_decoder() -> Result<(), FixtureError> {
    let (r, dir) = export(false, Some(&sel("0xB002", None)?))?;
    let why = r.err().ok_or("no retained payload is refused")?;
    assert!(
        why.contains("No audio payload retained"),
        "the decoder's measured reason: {why}"
    );
    assert!(
        !dir.path().join("out.wav").exists(),
        "no file for a refusal"
    );
    Ok(())
}

#[test]
fn an_undecodable_stream_is_refused_naming_its_codec() -> Result<(), FixtureError> {
    let (r, dir) = export(true, Some(&sel("0xC003", None)?))?;
    let why = r.err().ok_or("GSM is refused")?;
    assert!(
        why.contains("decodes to WAV"),
        "the decoder says no codec decodes: {why}"
    );
    assert!(
        !dir.path().join("out.wav").exists(),
        "no file for a refusal"
    );
    Ok(())
}

#[test]
fn a_call_no_store_holds_is_not_carried_even_with_a_selector() -> Result<(), FixtureError> {
    let ss = fixture::store(true)?;
    let r = call_streams(
        &no_dialogs(),
        &ss,
        "elsewhere@example.com",
        Some(&sel("b002", None)?),
    );
    assert!(
        matches!(r, Err(Refusal::NotCarried(ref why)) if why.contains("elsewhere@example.com")),
        "the call is unknown before any stream is: {r:?}"
    );
    Ok(())
}

#[test]
fn an_unknown_ssrc_is_a_select_refusal() -> Result<(), FixtureError> {
    let ss = fixture::store(true)?;
    let r = call_streams(&no_dialogs(), &ss, CALL, Some(&sel("d004", None)?));
    assert!(
        matches!(r, Err(Refusal::Select(SelectError::NotFound(_)))),
        "REST maps this to 404: {r:?}"
    );
    Ok(())
}

#[test]
fn a_shared_ssrc_is_an_ambiguous_select_refusal() -> Result<(), FixtureError> {
    let ss = fixture::store(true)?;
    let r = call_streams(&no_dialogs(), &ss, CALL, Some(&sel("a001", None)?));
    assert!(
        matches!(r, Err(Refusal::Select(SelectError::Ambiguous(_)))),
        "REST maps this to 400: {r:?}"
    );
    Ok(())
}

// ── edge ──────────────────────────────────────────────────────────────

#[test]
fn the_file_name_without_a_selector_is_unchanged() {
    assert_eq!(
        wav_file_name(CALL, None),
        "one-stream_example.com.wav",
        "the whole call keeps its name"
    );
}

#[test]
fn a_dialog_with_no_streams_and_a_selector_says_the_call_has_none() -> Result<(), FixtureError> {
    let ss = crate::rtp::stream_store::StreamStore::new(8);
    let ds = fixture::dialogs_with(CALL)?;
    let r = call_streams(&ds, &ss, CALL, Some(&sel("b002", None)?));
    assert!(
        matches!(r, Err(Refusal::Select(SelectError::NotFound(ref why))) if why.contains("no RTP streams")),
        "held dialog, no streams: {r:?}"
    );
    Ok(())
}

#[test]
fn one_stream_whose_reverse_was_not_captured_is_still_called_one_way() -> Result<(), FixtureError> {
    let (r, _dir) = export(true, Some(&sel("a001", Some("203.0.113.30:40002"))?))?;
    let answer = r?;
    assert!(
        answer.summary.contains("ONE direction"),
        "nothing goes back to 203.0.113.30, so the note stays: {answer:?}"
    );
    Ok(())
}

#[test]
fn an_existing_file_is_not_replaced_for_one_stream() -> Result<(), FixtureError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("taken.wav");
    std::fs::write(&path, b"keep me")?;
    let ss = fixture::store(true)?;
    let r = export_audio(&no_dialogs(), &ss, CALL, Some(&sel("b002", None)?), &path);
    assert!(r.is_err(), "an existing file is refused: {r:?}");
    assert_eq!(std::fs::read(&path)?, b"keep me", "the file is as it was");
    Ok(())
}
