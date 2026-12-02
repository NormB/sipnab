// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Which RTP streams a TUI RTP JSON save carries
//! (TUI-RTP-JSON-SAVE-IGNORES-SELECTION).
//!
//! The rule is the WAV save's (#969), from one function,
//! [`super::stream_export_scope`]: the RTP Streams list and Stream Detail save
//! the selected stream alone, the call flow its whole call, the call list
//! the highlighted call or, with none highlighted, every stream. With no
//! stream showing in a stream view nothing is saved. The status line, and
//! the Save dialog before the save, say which scope that is.
//!
//! The fixtures are the WAV tests' (`save_wav_tests.rs`): calls of one to
//! six streams on RFC 5737 addresses, under a Call-ID at example.com.

use super::wav_selection_tests::{
    CALL, GSM, Leg, PCMA, TestError, back, call_app, empty_app, feed, key_of, leg, select_in_list,
};
use super::{
    NO_STREAM_SELECTED, StreamScope, current_stream_scope, export_outcome, save_to_rtp_json_path,
    save_to_wav_path, scope_dialog_line, scope_lead, stream_export_scope,
};
use crate::rtp::stream::StreamKey;
use crate::tui::{SaveFormat, View};
use crossterm::event::KeyCode;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// One saved stream, as the file names it: (`ssrc`, `src`, `dst`).
type Row = (String, String, String);

/// The row a file holds for `key`.
fn row_of(key: &StreamKey) -> Row {
    (
        format!("0x{:08x}", key.ssrc),
        key.src.to_string(),
        key.dst.to_string(),
    )
}

/// An RTP JSON save's status message and the rows of the file it wrote.
struct Saved {
    /// The status line.
    msg: String,
    /// The file's rows, sorted; `None` when no file was written.
    rows: Option<Vec<Row>>,
}

/// The sorted rows of the RTP JSON file at `path`.
fn rows_at(path: &std::path::Path) -> Result<Vec<Row>, TestError> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let mut rows: Vec<Row> = v
        .as_array()
        .ok_or("the file holds one JSON array")?
        .iter()
        .map(|s| {
            (
                s["ssrc"].as_str().unwrap_or_default().to_string(),
                s["src"].as_str().unwrap_or_default().to_string(),
                s["dst"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    rows.sort();
    Ok(rows)
}

/// Save RTP JSON from `app`'s current view into a fresh temp directory.
fn save(app: &crate::tui::App) -> Result<Saved, TestError> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("out.rtp.json");
    let msg = save_to_rtp_json_path(app, path.to_str().ok_or("utf-8 temp path")?);
    let rows = if path.exists() {
        Some(rows_at(&path)?)
    } else {
        None
    };
    Ok(Saved { msg, rows })
}

/// Save, and require a file holding exactly `want`'s streams.
fn assert_saved(app: &crate::tui::App, want: &[&Leg], what: &str) -> Result<String, TestError> {
    let s = save(app)?;
    let rows = s
        .rows
        .ok_or_else(|| format!("{what}: no file written; status: {}", s.msg))?;
    let mut expected: Vec<Row> = want.iter().map(|l| row_of(&key_of(l))).collect();
    expected.sort();
    assert_eq!(
        rows, expected,
        "{what}: the file holds exactly these streams"
    );
    assert_eq!(export_outcome(&s.msg), "ok", "{what}: {}", s.msg);
    Ok(s.msg)
}

/// Save, and require that no file is written and the status says `needle`.
fn assert_refused(app: &crate::tui::App, needle: &str, what: &str) -> Result<(), TestError> {
    let s = save(app)?;
    assert!(s.rows.is_none(), "{what}: nothing may be written");
    assert!(s.msg.contains(needle), "{what}: status {:?}", s.msg);
    assert_eq!(
        export_outcome(&s.msg),
        "failed",
        "{what}: the trail says failed"
    );
    Ok(())
}

/// A call of `n` legs from party 0 up, each with its own byte.
fn conference(n: u8) -> Vec<Leg> {
    (0..n).map(|i| leg(i, 0x10 + i)).collect()
}

/// A leg on RFC 3849 documentation addresses.
fn v6_leg() -> Leg {
    let a = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
        40000,
    );
    let b = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20)),
        50000,
    );
    Leg {
        src: a,
        dst: b,
        ..leg(1, 0x33)
    }
}

// ── Success: the stream views save the selected stream ───────────────────

#[test]
fn list_select_a_saves_only_a() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    assert_saved(&app, &[&a], "list, A of two")?;
    Ok(())
}

#[test]
fn list_select_b_saves_only_b() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    assert_saved(&app, &[&b], "list, B of two")?;
    Ok(())
}

#[test]
fn conference_of_three_saves_each_stream_alone() -> Result<(), TestError> {
    let legs = conference(3);
    let mut app = call_app(&legs)?;
    for l in &legs {
        select_in_list(&mut app, &key_of(l))?;
        assert_saved(&app, &[l], "three-party conference")?;
    }
    Ok(())
}

#[test]
fn conference_of_six_saves_each_stream_alone() -> Result<(), TestError> {
    let legs = conference(6);
    let mut app = call_app(&legs)?;
    for l in &legs {
        select_in_list(&mut app, &key_of(l))?;
        assert_saved(&app, &[l], "six-party conference")?;
    }
    Ok(())
}

#[test]
fn stream_detail_saves_its_stream() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    app.current_view = View::StreamDetail(key_of(&b));
    assert_saved(&app, &[&b], "Stream Detail")?;
    Ok(())
}

#[test]
fn a_stream_that_joins_partway_saves_alone() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let late = Leg {
        start_ms: 3000,
        ..leg(2, 0x22)
    };
    let mut app = call_app(&[a, late])?;
    select_in_list(&mut app, &key_of(&late))?;
    assert_saved(&app, &[&late], "late joiner")?;
    Ok(())
}

#[test]
fn an_ssrc_change_mid_call_saves_only_the_selected_ssrc() -> Result<(), TestError> {
    let before = leg(1, 0x11);
    let after = Leg {
        ssrc: 0x0000_C001,
        start_ms: 400,
        ..before
    };
    let mut app = call_app(&[before, after])?;
    select_in_list(&mut app, &key_of(&after))?;
    assert_saved(&app, &[&after], "the new SSRC on the same sockets")?;
    Ok(())
}

#[test]
fn the_status_names_the_saved_stream() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    let msg = assert_saved(&app, &[&a], "status")?;
    let lead = format!("Stream 0x{:08X} ({} -> {}): ", a.ssrc, a.src, a.dst);
    assert!(msg.starts_with(&lead), "the status names the stream: {msg}");
    assert!(
        msg.contains("Saved 1 RTP stream"),
        "and what was saved: {msg}"
    );
    Ok(())
}

#[test]
fn f2_enter_from_the_stream_list_saves_the_highlighted_stream() -> Result<(), TestError> {
    let legs = conference(3);
    let mut app = call_app(&legs)?;
    select_in_list(&mut app, &key_of(&legs[2]))?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("keys.rtp.json");
    app.handle_key(KeyCode::F(2));
    app.save.format = SaveFormat::RtpJson;
    app.save.path = path.to_string_lossy().into_owned();
    app.save.cursor = app.save.path.len();
    app.handle_key(KeyCode::Enter);
    assert_eq!(
        rows_at(&path)?,
        vec![row_of(&key_of(&legs[2]))],
        "the keys save the highlighted stream"
    );
    Ok(())
}

// ── Success: the call views save the whole call ──────────────────────────

#[test]
fn call_flow_saves_the_whole_call() -> Result<(), TestError> {
    let legs = conference(3);
    let mut app = call_app(&legs)?;
    app.current_view = View::CallFlow(CALL.to_string());
    let want: Vec<&Leg> = legs.iter().collect();
    let msg = assert_saved(&app, &want, "call flow")?;
    assert!(msg.starts_with("Whole call: "), "names the scope: {msg}");
    Ok(())
}

#[test]
fn call_list_saves_the_highlighted_call_and_not_an_unlinked_stream() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    let stray = leg(5, 0x55);
    feed(&app, &stray)?;
    app.sync_caches();
    app.current_view = View::CallList;
    assert_saved(&app, &[&a, &b], "call list")?;
    Ok(())
}

#[test]
fn call_list_without_a_call_saves_every_stream() -> Result<(), TestError> {
    let mut app = empty_app(false)?;
    let legs = conference(2);
    for l in &legs {
        feed(&app, l)?;
    }
    app.sync_caches();
    app.current_view = View::CallList;
    let want: Vec<&Leg> = legs.iter().collect();
    let msg = assert_saved(&app, &want, "no call highlighted")?;
    assert!(msg.starts_with("Every stream: "), "names the scope: {msg}");
    Ok(())
}

// ── Failure: nothing to save, or the write fails ─────────────────────────

#[test]
fn an_empty_stream_list_saves_nothing() -> Result<(), TestError> {
    let mut app = empty_app(false)?;
    app.current_view = View::StreamList;
    app.sync_caches();
    assert_refused(&app, NO_STREAM_SELECTED, "empty list")
}

#[test]
fn a_search_that_hides_every_stream_saves_nothing() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    app.current_view = View::StreamList;
    app.search_query = "no-such-stream".to_string();
    app.sync_caches();
    assert!(
        app.stream_displayed.keys.is_empty(),
        "the search must hide every stream for this test"
    );
    assert_refused(&app, NO_STREAM_SELECTED, "search hides all")
}

#[test]
fn a_stream_no_longer_in_memory_saves_nothing() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    app.current_view = View::StreamDetail(key_of(&leg(4, 0x44)));
    assert_refused(&app, "Stream not found", "evicted stream")
}

#[test]
fn a_call_flow_without_streams_saves_nothing() -> Result<(), TestError> {
    let mut app = call_app(&[])?;
    app.current_view = View::CallFlow(CALL.to_string());
    assert_refused(
        &app,
        "No RTP streams associated with this dialog",
        "call flow",
    )
}

#[test]
fn a_call_list_call_without_streams_saves_nothing() -> Result<(), TestError> {
    let mut app = call_app(&[])?;
    app.current_view = View::CallList;
    assert_refused(
        &app,
        "No RTP streams associated with this dialog",
        "call list",
    )
}

#[test]
fn an_empty_store_saves_nothing() -> Result<(), TestError> {
    let mut app = empty_app(false)?;
    app.current_view = View::CallList;
    assert_refused(&app, "No RTP streams", "empty store")
}

#[test]
fn a_missing_directory_fails_the_stream_save() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    select_in_list(&mut app, &key_of(&a))?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("no-such-dir").join("x.rtp.json");
    let msg = save_to_rtp_json_path(&app, path.to_str().ok_or("utf-8")?);
    assert!(msg.contains("Save failed"), "got: {msg}");
    assert_eq!(export_outcome(&msg), "failed", "the trail says failed");
    Ok(())
}

#[test]
fn a_missing_directory_fails_the_call_save() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    app.current_view = View::CallFlow(CALL.to_string());
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("no-such-dir").join("x.rtp.json");
    let msg = save_to_rtp_json_path(&app, path.to_str().ok_or("utf-8")?);
    assert!(msg.contains("Save failed"), "got: {msg}");
    Ok(())
}

#[test]
fn a_directory_as_the_path_fails() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let mut app = call_app(&[a])?;
    select_in_list(&mut app, &key_of(&a))?;
    let dir = tempfile::tempdir()?;
    let msg = save_to_rtp_json_path(&app, dir.path().to_str().ok_or("utf-8")?);
    assert!(msg.contains("Save failed"), "got: {msg}");
    Ok(())
}

#[test]
fn nothing_to_save_leaves_an_existing_file_alone() -> Result<(), TestError> {
    let mut app = empty_app(false)?;
    app.current_view = View::StreamList;
    app.sync_caches();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("keep.rtp.json");
    std::fs::write(&path, b"earlier")?;
    let msg = save_to_rtp_json_path(&app, path.to_str().ok_or("utf-8")?);
    assert!(msg.contains(NO_STREAM_SELECTED), "got: {msg}");
    assert_eq!(
        std::fs::read(&path)?,
        b"earlier",
        "the earlier file is kept"
    );
    Ok(())
}

#[test]
fn a_stream_not_found_leaves_an_existing_file_alone() -> Result<(), TestError> {
    let mut app = call_app(&[leg(1, 0x11)])?;
    app.current_view = View::StreamDetail(key_of(&leg(4, 0x44)));
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("keep.rtp.json");
    std::fs::write(&path, b"earlier")?;
    let msg = save_to_rtp_json_path(&app, path.to_str().ok_or("utf-8")?);
    assert!(msg.contains("Stream not found"), "got: {msg}");
    assert_eq!(
        std::fs::read(&path)?,
        b"earlier",
        "the earlier file is kept"
    );
    Ok(())
}

#[test]
fn the_no_stream_message_is_the_wav_saves_message() -> Result<(), TestError> {
    let mut app = empty_app(false)?;
    app.current_view = View::StreamList;
    app.sync_caches();
    let dir = tempfile::tempdir()?;
    let wav = save_to_wav_path(&app, dir.path().join("x.wav").to_str().ok_or("utf-8")?);
    let json = save_to_rtp_json_path(&app, dir.path().join("x.json").to_str().ok_or("utf-8")?);
    assert_eq!(wav, json, "one rule, one message for both formats");
    Ok(())
}

// ── Edge: what is selected where ─────────────────────────────────────────

#[test]
fn a_stream_of_no_call_saves_from_the_list() -> Result<(), TestError> {
    let mut app = empty_app(false)?;
    let a = leg(1, 0x11);
    feed(&app, &a)?;
    app.sync_caches();
    select_in_list(&mut app, &key_of(&a))?;
    assert_saved(&app, &[&a], "a stream linked to no call")?;
    Ok(())
}

#[test]
fn a_codec_sipnab_does_not_decode_still_saves_its_numbers() -> Result<(), TestError> {
    let gsm = Leg {
        pt: GSM,
        ..leg(1, 0x11)
    };
    let mut app = call_app(&[gsm])?;
    select_in_list(&mut app, &key_of(&gsm))?;
    assert_saved(&app, &[&gsm], "GSM stream")?;
    Ok(())
}

#[test]
fn a_one_packet_stream_saves() -> Result<(), TestError> {
    let one = Leg {
        packets: 1,
        ..leg(1, 0x11)
    };
    let mut app = call_app(&[one, back(1, 0x22)])?;
    select_in_list(&mut app, &key_of(&one))?;
    assert_saved(&app, &[&one], "one packet")?;
    Ok(())
}

#[test]
fn an_ipv6_stream_saves_alone() -> Result<(), TestError> {
    let v6 = v6_leg();
    let other = leg(2, 0x22);
    let mut app = empty_app(false)?;
    feed(&app, &v6)?;
    feed(&app, &other)?;
    app.sync_caches();
    select_in_list(&mut app, &key_of(&v6))?;
    assert_saved(&app, &[&v6], "IPv6")?;
    Ok(())
}

#[test]
fn the_lowest_and_highest_ssrc_save() -> Result<(), TestError> {
    let low = Leg {
        ssrc: 0,
        ..leg(1, 0x11)
    };
    let high = Leg {
        ssrc: u32::MAX,
        ..leg(2, 0x22)
    };
    let mut app = call_app(&[low, high])?;
    select_in_list(&mut app, &key_of(&low))?;
    assert_saved(&app, &[&low], "SSRC 0")?;
    select_in_list(&mut app, &key_of(&high))?;
    assert_saved(&app, &[&high], "SSRC 0xFFFFFFFF")?;
    Ok(())
}

#[test]
fn one_ssrc_on_two_socket_pairs_saves_the_selected_pair() -> Result<(), TestError> {
    let a = leg(1, 0x11);
    let twin = Leg {
        src: leg(2, 0).src,
        dst: leg(2, 0).dst,
        ..a
    };
    let mut app = call_app(&[a, twin])?;
    select_in_list(&mut app, &key_of(&twin))?;
    assert_saved(&app, &[&twin], "same SSRC, other sockets")?;
    Ok(())
}

#[test]
fn the_list_highlight_wins_over_the_call_list_highlight() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    assert!(
        crate::tui::controllers::get_selected_call_id(&app).is_some(),
        "the call list still highlights the call"
    );
    assert_saved(&app, &[&b], "stream view")?;
    Ok(())
}

#[test]
fn stream_detail_wins_over_the_list_highlight() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    app.current_view = View::StreamDetail(key_of(&b));
    assert_saved(&app, &[&b], "detail over list")?;
    Ok(())
}

#[test]
fn call_flow_wins_over_the_list_highlight() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    app.current_view = View::CallFlow(CALL.to_string());
    assert_saved(&app, &[&a, &b], "call flow over list")?;
    Ok(())
}

#[test]
fn a_second_save_replaces_the_first_with_the_new_selection() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("same.rtp.json");
    let p = path.to_str().ok_or("utf-8")?;
    select_in_list(&mut app, &key_of(&a))?;
    save_to_rtp_json_path(&app, p);
    select_in_list(&mut app, &key_of(&b))?;
    save_to_rtp_json_path(&app, p);
    assert_eq!(
        rows_at(&path)?,
        vec![row_of(&key_of(&b))],
        "only the second"
    );
    Ok(())
}

#[test]
fn a_conference_of_twelve_saves_the_last_stream() -> Result<(), TestError> {
    let legs = conference(12);
    let mut app = call_app(&legs)?;
    select_in_list(&mut app, &key_of(&legs[11]))?;
    assert_saved(&app, &[&legs[11]], "twelfth stream")?;
    Ok(())
}

#[test]
fn an_alaw_stream_beside_mulaw_saves_alone() -> Result<(), TestError> {
    let alaw = Leg {
        pt: PCMA,
        ..back(1, 0x22)
    };
    let mut app = call_app(&[leg(1, 0x11), alaw])?;
    select_in_list(&mut app, &key_of(&alaw))?;
    assert_saved(&app, &[&alaw], "A-law")?;
    Ok(())
}

// ── The scope the status line and the Save dialog state ──────────────────

/// A key for the pure text tests.
fn some_key() -> StreamKey {
    key_of(&leg(1, 0x11))
}

#[test]
fn the_lead_names_a_stream() {
    let k = some_key();
    assert_eq!(
        scope_lead(&StreamScope::Stream(k.clone())),
        format!("Stream 0x{:08X} ({} -> {}): ", k.ssrc, k.src, k.dst),
        "a stream's lead"
    );
}

#[test]
fn the_lead_names_a_whole_call() {
    assert_eq!(
        scope_lead(&StreamScope::Call("c1@example.com".to_string())),
        "Whole call: ",
        "a call's lead"
    );
}

#[test]
fn a_call_id_holding_error_still_reads_as_saved() {
    let lead = scope_lead(&StreamScope::Call("error-failed@example.com".to_string()));
    let msg = format!("{lead}Saved 2 RTP streams (JSON) to out.json");
    assert_eq!(
        export_outcome(&msg),
        "ok",
        "the trail must not read the Call-ID: {msg}"
    );
}

#[test]
fn every_failure_message_reads_as_failed() {
    for msg in [
        NO_STREAM_SELECTED,
        "Stream not found: it is no longer in memory. Nothing saved.",
        "No RTP streams associated with this dialog",
        "No RTP streams captured",
    ] {
        assert_eq!(export_outcome(msg), "failed", "{msg}");
    }
}

#[test]
fn every_success_lead_reads_as_saved() {
    for scope in [
        StreamScope::Stream(some_key()),
        StreamScope::Call("c1@example.com".to_string()),
        StreamScope::All,
    ] {
        let msg = format!(
            "{}Saved 1 RTP stream (JSON) to out.json",
            scope_lead(&scope)
        );
        assert_eq!(export_outcome(&msg), "ok", "{msg}");
    }
}

#[test]
fn the_lead_names_every_stream() {
    assert_eq!(
        scope_lead(&StreamScope::All),
        "Every stream: ",
        "the store's lead"
    );
}

#[test]
fn no_stream_has_no_lead() {
    assert_eq!(scope_lead(&StreamScope::NoStream), "", "nothing is saved");
}

#[test]
fn the_dialog_line_names_a_stream() {
    let k = some_key();
    let line = scope_dialog_line(&StreamScope::Stream(k.clone()));
    assert!(
        line.contains(&format!("stream 0x{:08X}", k.ssrc)) && line.contains("only"),
        "the dialog says one stream: {line}"
    );
}

#[test]
fn the_dialog_line_names_a_call() {
    let line = scope_dialog_line(&StreamScope::Call("c1@example.com".to_string()));
    assert!(
        line.contains("c1@example.com"),
        "the dialog names the call: {line}"
    );
}

#[test]
fn the_dialog_line_names_every_stream() {
    let line = scope_dialog_line(&StreamScope::All);
    assert!(
        line.contains("every stream"),
        "the dialog says every stream: {line}"
    );
}

#[test]
fn the_dialog_line_says_nothing_will_be_saved() {
    let line = scope_dialog_line(&StreamScope::NoStream);
    assert!(line.contains("nothing"), "the dialog warns first: {line}");
}

#[test]
fn the_current_scope_follows_the_view() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&b))?;
    assert_eq!(
        current_stream_scope(&app),
        StreamScope::Stream(key_of(&b)),
        "the list's highlight"
    );
    app.current_view = View::CallFlow(CALL.to_string());
    assert_eq!(
        current_stream_scope(&app),
        StreamScope::Call(CALL.to_string()),
        "the call flow's call"
    );
    Ok(())
}

#[test]
fn the_current_scope_is_the_one_the_rule_gives() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    assert_eq!(
        current_stream_scope(&app),
        stream_export_scope(
            &app.current_view,
            crate::tui::controllers::get_selected_stream_key(&app),
            crate::tui::controllers::get_selected_call_id(&app),
        ),
        "one rule for the dialog and both saves"
    );
    Ok(())
}

#[test]
fn wav_and_json_save_the_same_stream() -> Result<(), TestError> {
    let legs = conference(4);
    let mut app = call_app(&legs)?;
    select_in_list(&mut app, &key_of(&legs[1]))?;
    let dir = tempfile::tempdir()?;
    let wav = save_to_wav_path(&app, dir.path().join("x.wav").to_str().ok_or("utf-8")?);
    let json = dir.path().join("x.json");
    let msg = save_to_rtp_json_path(&app, json.to_str().ok_or("utf-8")?);
    let lead = scope_lead(&StreamScope::Stream(key_of(&legs[1])));
    assert!(wav.starts_with(&lead), "the WAV status: {wav}");
    assert!(msg.starts_with(&lead), "the JSON status: {msg}");
    assert_eq!(
        rows_at(&json)?,
        vec![row_of(&key_of(&legs[1]))],
        "the same stream"
    );
    Ok(())
}

#[test]
fn every_save_of_a_view_names_the_same_scope_in_the_dialog() -> Result<(), TestError> {
    let (a, b) = (leg(1, 0x11), back(1, 0x22));
    let mut app = call_app(&[a, b])?;
    select_in_list(&mut app, &key_of(&a))?;
    let line = scope_dialog_line(&current_stream_scope(&app));
    assert!(
        line.contains(&format!("0x{:08X}", a.ssrc)),
        "the dialog names the stream the save will write: {line}"
    );
    Ok(())
}
