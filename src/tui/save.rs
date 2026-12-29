// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Save/export: pcap, txt, mermaid, json, ndjson, csv, markdown,
//! wav, sipp scenario, rtp-json.
//!
//! Each `save_to_*_path` function takes the shared `App`, resolves which
//! dialogs or streams to export (multi-select checkboxes, the current call
//! flow, or everything), writes one output file at the given path, and
//! returns a human-readable status string for the TUI status line —
//! `"Saved ..."` on success, or a `"No ... to save"` / `"Save failed ..."`
//! style message otherwise. None of these functions return `Result`; all
//! error conditions are folded into the returned status text. Existing
//! files at the target path are overwritten without prompting; the
//! buffer-then-write exporters (txt, mermaid, json, ndjson, csv,
//! markdown, sipp, rtp-json) do so atomically via
//! [`crate::capture::atomic::write_atomic`] — a failed write leaves any
//! prior file intact, and a failed directory sync after the rename is
//! reported as a failed save — while the streaming pcap writer and the WAV
//! exporter still write in place.

use super::{App, ColorMode, PathBuf, SdpDisplayMode, TimestampMode, View, call_flow};

// ── Save functionality ─────────────────────────────────────────────

/// Whether an exporter's status message describes a file that was written.
///
/// The eleven `save_to_*_path` functions below all answer with a HUMAN
/// message and nothing else, and the action trail has to say `ok` or `failed`
/// about the same event. Classified here, beside the functions that produce
/// the strings, rather than at the call site: a new exporter is one file away
/// from the rule it has to satisfy, and this is where its message is written.
///
/// The rule keys on FAILURE markers, not on a whitelist of success prefixes.
/// Successes are worded per format ("Saved 12 packets…", "Exported 4.3s of
/// audio…"), so a whitelist would silently reclassify the next exporter's
/// wording as a failure; the failure vocabulary is small, closed and stated
/// in every one of those functions' `# Returns` sections. An unrecognized
/// message therefore reads as a successful export, which is the direction
/// that cannot invent a refusal that never happened — the trail's own
/// `refused` outcome is set by the caller, from the guard that refused.
///
/// # Arguments
///
/// * `msg` — the string a `save_to_*_path` function returned.
///
/// # Returns
///
/// `"ok"` or `"failed"`, the action trail's own vocabulary.
pub(super) fn export_outcome(msg: &str) -> &'static str {
    // "Save failed", "JSON serialization failed", "WAV export failed";
    // "Write error after N packets"; "No messages to save", "No dialogs to
    // save", "No RTP streams captured", "No dialog to export".
    // "Stream not found: ... Nothing saved." (a stream save whose stream left
    // memory) is the one refusal worded without those markers.
    if msg.contains("failed")
        || msg.contains("error")
        || msg.starts_with("No ")
        || msg.contains("Nothing saved")
    {
        "failed"
    } else {
        "ok"
    }
}

/// Save all dialogs to a pcap or pcap-ng file.
///
/// Re-synthesizes an Ethernet/IP/UDP-or-TCP packet for every SIP message
/// of every exported dialog (checked rows, or all when none are checked).
/// In pcapng mode the section comment says the frames were rebuilt (the
/// same paragraph MCP's `export_capture` writes), and, when name resolution
/// is active, a Name Resolution Block with the resolver's validated names is
/// written before the packets (DNS-derived names only in DNS mode).
///
/// # Arguments
///
/// * `app` — application state (dialog store, resolver, selection).
/// * `path_str` — destination file path.
/// * `pcapng` — `true` writes pcap-ng, `false` writes classic pcap.
///
/// # Returns
///
/// `"Saved N packets (fmt) to path"` on success; `"No messages to
/// save"` when nothing is exportable; `"Save failed ..."` when the
/// writer cannot be created or the NRB write fails; `"Write error after
/// N packets ..."` when a packet write, or the closing flush, fails.
///
/// # Side effects
///
/// Takes a read lock on `app.dialog_store` for the whole export.
/// Creates or truncates the file at `path_str`; on a mid-stream write
/// error the partially written file is left on disk.
pub(super) fn save_to_pcap_path(app: &App, path_str: &str, pcapng: bool) -> String {
    let path = PathBuf::from(path_str);
    let store = app.dialog_store.read();

    // Collect all messages across all dialogs
    let messages: Vec<&crate::sip::SipMessage> = app
        .dialogs_to_export(&store)
        .into_iter()
        .flat_map(|d| d.messages.iter())
        .collect();

    if messages.is_empty() {
        return "No messages to save".to_string();
    }

    // The operator's notes on these messages, one comment per noted message.
    // Each names the ORIGINAL frame, because the frame written here is rebuilt
    // and its bytes are not the ones the note was typed against.
    let mut comments: Vec<Option<crate::annotate::pcapng::EpbComment>> =
        Vec::with_capacity(messages.len());
    for msg in &messages {
        let noted = msg
            .frame
            .as_ref()
            .and_then(|frame| app.notes.get(frame).map(|note| (frame, note)));
        comments.push(match noted {
            Some((frame, note)) => {
                match crate::annotate::pcapng::EpbComment::on_rebuilt_frame(note, frame) {
                    Ok(comment) => Some(comment),
                    Err(e) => return format!("Save failed: {e}"),
                }
            }
            None => None,
        });
    }
    let note_count = comments.iter().flatten().count();
    // Refused, never dropped: a classic file written without the notes would
    // look annotated to the operator who saved it, and not be.
    if note_count > 0 && !pcapng {
        return format!(
            "Save failed: {note_count} operator note(s) are on these messages, and classic \
             pcap has no field for them. Save as PCAP-NG to keep them."
        );
    }
    let mut provenance =
        crate::output::synthetic::rebuilt_frames_note("the TUI save dialog", messages.len());
    if note_count > 0 {
        provenance.push_str("\n\n");
        provenance.push_str(&crate::annotate::pcapng::section_sentence(note_count));
    }

    // Create writer (DLT_EN10MB = 1). The section comment says the frames
    // were rebuilt: this file is what gets forwarded, and whoever opens it has
    // no other way to learn that everything below the SIP layer was invented.
    // Classic pcap has nowhere to put it, which the writer documents.
    let mut writer = match crate::capture::PcapWriter::with_provenance(
        &path,
        1,
        crate::capture::PcapWriterOptions {
            max_file_bytes: None,
            max_file_duration: None,
            pcapng,
            export_mode: crate::capture::PcapExportMode::Raw,
            interface: None,
            provenance: Some(provenance),
            create: crate::new_file::CreateMode::Replace,
        },
    ) {
        Ok(w) => w,
        Err(e) => {
            return format!(
                "Save failed: {}",
                crate::capture::writer::describe_output_error(&e, crate::privilege::dropped_to())
            );
        }
    };

    // Embed name resolution (NRB) before the packets, when name resolution is
    // active (opt-in via the mode). DNS-derived names are included only in DNS
    // mode. No-op for plain pcap or when there are no validated names.
    if pcapng && app.name_mode() != crate::names::NameMode::Off {
        let include_dns = app.name_mode() == crate::names::NameMode::Dns;
        let entries = app.resolver().nrb_entries(include_dns);
        if let Err(e) = writer.write_name_resolution_block(&entries) {
            return format!("Save failed writing name resolution: {e:#}");
        }
    }

    let fmt_label = if pcapng { "pcapng" } else { "pcap" };
    let mut count = 0;
    for (msg, comment) in messages.iter().zip(&comments) {
        let pkt = crate::output::synthetic::build_synthetic_packet(msg);
        if let Err(e) = writer.write_annotated(&pkt, comment.as_slice()) {
            return format!("Write error after {count} packets: {e:#}");
        }
        count += 1;
    }
    // Flush explicitly. The writer buffers, and a buffer dropped instead of
    // flushed discards its error: a disk that filled at the tail of the save
    // left a short file behind a status line reading "Saved".
    if let Err(e) = writer.finish() {
        return format!("Write error after {count} packets: {e:#}");
    }

    format!("Saved {count} packets ({fmt_label}) to {}", path.display())
}

/// Save the exported dialogs with their audio: each call's own SIP, RTP and
/// RTCP packets, copied out of the capture file into a pcapng.
///
/// # Arguments
///
/// * `app` — application state (stores, selection, the capture's files).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved N call(s) to ..."` with the packets of each kind, and what the file
/// lacks; `"Save failed: ..."` when the session reads no file, no call is
/// exportable, or the file cannot be read again or written.
///
/// # Side effects
///
/// Reads the whole capture file, holding read locks on both stores. Creates or
/// truncates the file at `path_str`.
pub(super) fn save_with_audio(app: &App, path_str: &str) -> String {
    let Some(source) = app.second_read.lock().clone() else {
        return "Save failed: the audio is read from the capture file, and this session has \
                none to read again. Start sipnab with -I <FILE>"
            .to_string();
    };
    let dialogs = app.dialog_store.read();
    let streams = app.stream_store.read();
    let by_call = streams.by_call();
    let chosen: Vec<_> = app
        .dialogs_to_export(&dialogs)
        .into_iter()
        .map(|d| (d, by_call.of(&d.call_id).to_vec()))
        .collect();
    let saved = crate::app::save_calls::save(
        &crate::app::save_calls::Target {
            path: std::path::Path::new(path_str),
            via: "the TUI save dialog",
            create: crate::new_file::CreateMode::Replace,
            notes: Some(&app.notes),
        },
        &source,
        &chosen,
        &streams,
    );
    match saved {
        Ok(saved) => match saved.gap() {
            Some(gap) => format!("{saved}; {gap}"),
            None => saved.to_string(),
        },
        Err(e) => format!("Save failed: {e:#}"),
    }
}

/// The dialogs a save as `format` writes from the view on screen: a ladder
/// page and a SIPp scenario write the call flow's own call, the other formats
/// what the call list shows or has checked.
pub(super) fn dialogs_saved_as<'a>(
    app: &App,
    store: &'a crate::sip::dialog_store::DialogStore,
    format: super::SaveFormat,
) -> Vec<&'a crate::sip::dialog::SipDialog> {
    use super::SaveFormat;
    match (&app.current_view, format) {
        (View::CallFlow(call_id), SaveFormat::Html | SaveFormat::SippXml) => {
            let mut dialogs: Vec<_> = store.get(call_id).into_iter().collect();
            if format == SaveFormat::Html && app.flow.extended && !dialogs.is_empty() {
                dialogs.extend(store.find_correlated(call_id));
            }
            dialogs
        }
        (_, SaveFormat::SippXml) => app.dialogs_to_export(store).into_iter().take(1).collect(),
        _ => app.dialogs_to_export(store),
    }
}

/// Save the operator's notes as the notes file `--notes` resumes from.
///
/// # Arguments
///
/// * `app` — application state; its notes are marked saved on success.
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved N note(s) (notes) to path"` on success; `"No notes to save"` when
/// there are none; `"Save failed ..."` when the write fails.
///
/// # Side effects
///
/// Atomically replaces the file at `path_str`, mode `0600` (temp file +
/// rename); a failed write leaves any prior file intact and the notes still
/// marked unsaved.
pub(super) fn save_to_notes_path(app: &mut App, path_str: &str) -> String {
    if app.notes.is_empty() {
        return "No notes to save".to_string();
    }
    let n = app.notes.len();
    match app.notes.save(std::path::Path::new(path_str)) {
        Ok(()) => format!("Saved {n} note(s) (notes) to {path_str}"),
        Err(e) => format!("Save failed: {e}"),
    }
}

/// Save all dialogs as plain text SIP messages.
///
/// Each exported message is preceded by a `# Message N | timestamp |
/// transport src -> dst` header line and separated by `---` dividers;
/// non-UTF-8 bodies are replaced with a `(binary: N bytes)` note.
///
/// # Arguments
///
/// * `app` — application state (dialog store, selection).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved N messages (txt) to path"` on success; `"No messages to
/// save"` when nothing is exportable; `"Save failed ..."` when the
/// atomic write fails.
///
/// # Side effects
///
/// Takes a read lock on `app.dialog_store`. Atomically replaces the file
/// at `path_str` (temp file + rename); a failed write leaves any prior
/// file intact.
pub(super) fn save_to_txt_path(app: &App, path_str: &str) -> String {
    let path = PathBuf::from(path_str);
    let store = app.dialog_store.read();

    let messages: Vec<&crate::sip::SipMessage> = app
        .dialogs_to_export(&store)
        .into_iter()
        .flat_map(|d| d.messages.iter())
        .collect();

    if messages.is_empty() {
        return "No messages to save".to_string();
    }

    let mut output = String::new();
    for (i, msg) in messages.iter().enumerate() {
        if i > 0 {
            output.push_str("\n---\n\n");
        }
        // Header with timestamp, source, destination, and transport
        output.push_str(&format!(
            "# Message {} | {} | {} {}:{} -> {}:{}\n",
            i + 1,
            msg.timestamp.format("%Y-%m-%d %H:%M:%S%.3f UTC"),
            msg.transport,
            msg.src_addr,
            msg.src_port,
            msg.dst_addr,
            msg.dst_port,
        ));
        // Raw SIP message
        match std::str::from_utf8(&msg.raw) {
            Ok(text) => output.push_str(text),
            Err(_) => output.push_str(&format!("(binary: {} bytes)", msg.raw.len())),
        }
        if !output.ends_with('\n') {
            output.push('\n');
        }
    }

    match crate::capture::atomic::write_atomic(&path, |w| w.write_all(output.as_bytes())) {
        Ok(()) => format!(
            "Saved {} messages (txt) to {}",
            messages.len(),
            path.display()
        ),
        Err(e) => format!("Save failed: {e}"),
    }
}

/// Save current call flow as a Mermaid sequence diagram.
///
/// In the call-flow view, exports that dialog (plus correlated legs when
/// extended mode is on, merged in timestamp order); in the call list,
/// exports the checked dialogs (or all when none are checked). The
/// output is a self-contained HTML page embedding the Mermaid diagram.
///
/// # Arguments
///
/// * `app` — application state (current view, dialog store, flow options).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved Mermaid diagram (N messages) to path"` on success (N counts
/// real messages, not spacers); `"No messages to export"` when nothing
/// is exportable; `"Save failed ..."` when the write fails.
///
/// # Side effects
///
/// Takes a read lock on `app.dialog_store`. Clones the exported
/// messages out of the store, then atomically replaces the file at
/// `path_str` (temp file + rename); a failed write leaves any prior
/// file intact.
pub(super) fn save_to_mermaid_path(app: &App, path_str: &str) -> String {
    let path = std::path::PathBuf::from(path_str);
    let store = app.dialog_store.read();

    // Collect messages based on current view
    let messages: Vec<crate::sip::SipMessage> =
        if let View::CallFlow(ref call_id) = app.current_view {
            // In call flow: export just this dialog (+ correlated if extended)
            if app.flow.extended {
                if let Some(dialog) = store.get(call_id) {
                    let mut all: Vec<&crate::sip::SipMessage> = dialog.messages.iter().collect();
                    let correlated = store.find_correlated(call_id);
                    for leg in &correlated {
                        all.extend(leg.messages.iter());
                    }
                    crate::sort::sort_by_dyn(&mut all, &mut |a, b| a.timestamp.cmp(&b.timestamp));
                    all.into_iter().cloned().collect()
                } else {
                    Vec::new()
                }
            } else if let Some(dialog) = store.get(call_id) {
                dialog.messages.clone()
            } else {
                Vec::new()
            }
        } else {
            // In call list: export the selected dialogs (or all if none checked)
            app.dialogs_to_export(&store)
                .into_iter()
                .flat_map(|d| d.messages.clone())
                .collect()
        };

    if messages.is_empty() {
        return "No messages to export".to_string();
    }

    let ft = messages[0].timestamp;
    let flow_opts = call_flow::FlowDisplayOptions {
        sdp_mode: SdpDisplayMode::None,
        ts_mode: TimestampMode::Absolute,
        color_mode: ColorMode::Method,
        show_rtp: false,
        selected_msg: None,
        theme: &app.theme,
        resolver: app.resolver.as_ref(),
        name_mode: app.name_mode,
        rtp_streams: &[],
        fold: app.flow.fold,
    };
    let (participants, msgs) = call_flow::prepare_messages(
        &messages,
        ft,
        None,
        &flow_opts,
        &std::collections::HashSet::new(),
    );

    let mermaid = call_flow::export::export_mermaid_html(&participants, &msgs);

    match crate::capture::atomic::write_atomic(&path, |w| w.write_all(mermaid.as_bytes())) {
        Ok(()) => format!(
            "Saved Mermaid diagram ({} messages) to {}",
            msgs.iter().filter(|m| !m.is_spacer).count(),
            path.display()
        ),
        Err(e) => format!("Save failed: {e}"),
    }
}

/// Format a `DialogState` as a display string for export (pure mapping
/// to a `&'static str`; unlike the call list it renders Failed as
/// `"Failed"`, not `"FAILED"`).
///
/// Shares the 12-arm mapping with the call list via
/// [`crate::tui::call_list::state_display_labeled`], passing the
/// export-flavored `"Failed"` label.
pub(super) fn format_dialog_state(state: &crate::sip::dialog::DialogState) -> &'static str {
    crate::tui::call_list::state_display_labeled(state, "Failed")
}

/// Export all dialogs as pretty-printed JSON with parsed headers, timing, and state.
///
/// Each dialog serializes as the canonical `DialogSummary` object
/// extended with `src_addr`, `dst_addr`, and a `messages` array of
/// per-message metadata (timestamp, direction, method/status,
/// endpoints, retransmission flag); the file holds one JSON array.
///
/// # Arguments
///
/// * `app` — application state (dialog store, selection).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved N dialogs (JSON) to path"` on success; `"No dialogs to
/// save"` when nothing is exportable; `"JSON serialization failed ..."`
/// or `"Save failed ..."` on serialization or write errors.
///
/// # Side effects
///
/// Takes a read lock on `app.dialog_store`. Atomically replaces the file
/// at `path_str` (temp file + rename); a failed write leaves any prior
/// file intact.
pub(super) fn save_to_json_path(app: &App, path_str: &str) -> String {
    let path = PathBuf::from(path_str);
    let store = app.dialog_store.read();
    let dialogs: Vec<&crate::sip::dialog::SipDialog> = app.dialogs_to_export(&store);

    if dialogs.is_empty() {
        return "No dialogs to save".to_string();
    }

    let json_dialogs: Vec<serde_json::Value> = dialogs
        .iter()
        .map(|d| {
            let messages: Vec<serde_json::Value> = d
                .messages
                .iter()
                .map(|m| {
                    serde_json::json!({
                        "timestamp": m.timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        "is_request": m.is_request,
                        "method": m.method.as_ref().map(|m| m.as_str()),
                        "status_code": m.status_code,
                        "src": format!("{}:{}", m.src_addr, m.src_port),
                        "dst": format!("{}:{}", m.dst_addr, m.dst_port),
                        "is_retransmission": m.is_retransmission,
                    })
                })
                .collect();

            // Canonical summary (WS3: `msg_count`, not `message_count`) plus
            // the save-specific extras (addresses and the full message list).
            let mut obj =
                match serde_json::to_value(crate::output::model::DialogSummary::from(*d)) {
                    Ok(serde_json::Value::Object(map)) => map,
                    _ => serde_json::Map::new(),
                };
            obj.insert("src_addr".into(), d.src_addr.to_string().into());
            obj.insert("dst_addr".into(), d.dst_addr.to_string().into());
            obj.insert("messages".into(), serde_json::Value::Array(messages));
            serde_json::Value::Object(obj)
        })
        .collect();

    match serde_json::to_string_pretty(&json_dialogs) {
        Ok(json_str) => {
            match crate::capture::atomic::write_atomic(&path, |w| w.write_all(json_str.as_bytes()))
            {
                Ok(()) => format!(
                    "Saved {} dialogs (JSON) to {}",
                    dialogs.len(),
                    path.display()
                ),
                Err(e) => format!("Save failed: {e}"),
            }
        }
        Err(e) => format!("JSON serialization failed: {e}"),
    }
}

/// Export all dialogs as newline-delimited JSON (one JSON object per line).
///
/// Each line carries the dialog identity, endpoints, state, a `timing`
/// object (`pdd_ms`, `setup_ms`, `duration_ms` where `duration_ms` is
/// answered-to-BYE), and a compact `messages` array.
///
/// # Arguments
///
/// * `app` — application state (dialog store, selection).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved N dialogs (NDJSON) to path"` on success; `"No dialogs to
/// save"` when nothing is exportable; `"JSON serialization failed ..."`
/// (aborting before any file is created) or `"Save failed ..."` on a
/// write error.
///
/// # Side effects
///
/// Takes a read lock on `app.dialog_store`. Atomically replaces the file
/// at `path_str` (temp file + rename) after all lines serialize cleanly;
/// a failed write leaves any prior file intact.
pub(super) fn save_to_ndjson_path(app: &App, path_str: &str) -> String {
    let path = PathBuf::from(path_str);
    let store = app.dialog_store.read();
    let dialogs: Vec<&crate::sip::dialog::SipDialog> = app.dialogs_to_export(&store);

    if dialogs.is_empty() {
        return "No dialogs to save".to_string();
    }

    let mut output = String::new();
    for d in &dialogs {
        let messages: Vec<serde_json::Value> = d
            .messages
            .iter()
            .map(|m| {
                serde_json::json!({
                    "timestamp": m.timestamp.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    "is_request": m.is_request,
                    "method": m.method.as_ref().map(|m| m.as_str()),
                    "status_code": m.status_code,
                    "src": format!("{}:{}", m.src_addr, m.src_port),
                    "dst": format!("{}:{}", m.dst_addr, m.dst_port),
                })
            })
            .collect();

        let duration_ms = d.timing.bye_sent.and_then(|bye| {
            d.timing
                .answered_at
                .map(|ans| (bye - ans).num_milliseconds())
        });
        let timing = serde_json::json!({
            "pdd_ms": d.timing.pdd_ms(),
            "setup_ms": d.timing.setup_ms(),
            "duration_ms": duration_ms,
        });

        let obj = serde_json::json!({
            "call_id": d.call_id,
            "method": d.method.as_str(),
            "state": format_dialog_state(d.state()),
            "from_user": d.from_user,
            "to_user": d.to_user,
            "src_addr": d.src_addr.to_string(),
            "dst_addr": d.dst_addr.to_string(),
            "created_at": d.created_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            // Canonical field name shared with the JSON exporter and
            // `DialogSummary` (MCP/REST/filter DSL all say `msg_count`).
            "msg_count": d.messages.len(),
            "timing": timing,
            "messages": messages,
        });

        match serde_json::to_string(&obj) {
            Ok(line) => {
                output.push_str(&line);
                output.push('\n');
            }
            Err(e) => return format!("JSON serialization failed: {e}"),
        }
    }

    match crate::capture::atomic::write_atomic(&path, |w| w.write_all(output.as_bytes())) {
        Ok(()) => format!(
            "Saved {} dialogs (NDJSON) to {}",
            dialogs.len(),
            path.display()
        ),
        Err(e) => format!("Save failed: {e}"),
    }
}

/// Export dialog summaries as CSV (one row per dialog).
///
/// Columns: `[display] csv_columns` picks them
/// ([`super::csv_columns`]). The default, `fixed`, is
/// `call_id,method,state,from,to,src_ip,dst_ip,messages,pdd_ms,setup_ms,created_at`;
/// `call-list` is `call_id`, then the call list's visible columns in display
/// order. Text fields go through [`crate::csv::escape_field`]; missing
/// PDD/setup values render as empty cells.
///
/// # Arguments
///
/// * `app` — application state (dialog store, selection).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved N dialogs (CSV) to path"` on success; `"No dialogs to
/// save"` when nothing is exportable;
/// [`super::csv_columns::NO_VISIBLE_COLUMNS`] when `call-list` is set and
/// every call-list column is hidden; `"Save failed ..."` when the write
/// fails.
///
/// # Side effects
///
/// Takes a read lock on `app.dialog_store`. Atomically replaces the file
/// at `path_str` (temp file + rename); a failed write leaves any prior
/// file intact.
pub(super) fn save_to_csv_path(app: &App, path_str: &str) -> String {
    let path = PathBuf::from(path_str);
    let store = app.dialog_store.read();
    let dialogs: Vec<&crate::sip::dialog::SipDialog> = app.dialogs_to_export(&store);

    if dialogs.is_empty() {
        return "No dialogs to save".to_string();
    }

    let Some(fields) = super::csv_columns::csv_fields(
        app.csv_columns,
        &app.call_list.column_order,
        &app.call_list.visible_columns,
    ) else {
        return super::csv_columns::NO_VISIBLE_COLUMNS.to_string();
    };
    let output = super::csv_columns::csv_text(&fields, &dialogs);

    match crate::capture::atomic::write_atomic(&path, |w| w.write_all(output.as_bytes())) {
        Ok(()) => format!(
            "Saved {} dialogs (CSV) to {}",
            dialogs.len(),
            path.display()
        ),
        Err(e) => format!("Save failed: {e}"),
    }
}

/// Export a Markdown call summary suitable for tickets and incident docs.
///
/// Writes one `## Dialog:` section per exported dialog: a field/value
/// table (state, From/To, endpoints from the first message, counts,
/// PDD/setup when known, creation time) followed by a numbered
/// message-flow table with direction arrows.
///
/// # Arguments
///
/// * `app` — application state (dialog store, selection).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved N dialogs (Markdown) to path"` on success; `"No dialogs to
/// save"` when nothing is exportable; `"Save failed ..."` when the
/// write fails.
///
/// # Side effects
///
/// Takes a read lock on `app.dialog_store`. Atomically replaces the file
/// at `path_str` (temp file + rename); a failed write leaves any prior
/// file intact.
pub(super) fn save_to_markdown_path(app: &App, path_str: &str) -> String {
    let path = PathBuf::from(path_str);
    let store = app.dialog_store.read();
    let dialogs: Vec<&crate::sip::dialog::SipDialog> = app.dialogs_to_export(&store);

    if dialogs.is_empty() {
        return "No dialogs to save".to_string();
    }

    let mut md = String::from("# Call Summary\n\nGenerated by sipnab v0.3.1\n\n");

    for d in &dialogs {
        md.push_str(&format!(
            "## Dialog: {} ({})\n\n",
            d.call_id,
            d.method.as_str(),
        ));

        md.push_str("| Field | Value |\n|-------|-------|\n");
        md.push_str(&format!("| State | {} |\n", format_dialog_state(d.state())));
        md.push_str(&format!(
            "| From | {} |\n",
            d.from_user.as_deref().unwrap_or("-")
        ));
        md.push_str(&format!(
            "| To | {} |\n",
            d.to_user.as_deref().unwrap_or("-")
        ));

        // Source/destination from first message if available
        if let Some(first) = d.messages.first() {
            md.push_str(&format!(
                "| Source | {}:{} |\n",
                first.src_addr, first.src_port
            ));
            md.push_str(&format!(
                "| Destination | {}:{} |\n",
                first.dst_addr, first.dst_port
            ));
        }

        md.push_str(&format!("| Messages | {} |\n", d.messages.len()));

        if let Some(pdd) = d.timing.pdd_ms() {
            md.push_str(&format!("| PDD | {pdd}ms |\n"));
        }
        if let Some(setup) = d.timing.setup_ms() {
            md.push_str(&format!("| Setup | {setup}ms |\n"));
        }

        md.push_str(&format!(
            "| Created | {} |\n\n",
            d.created_at.format("%Y-%m-%d %H:%M:%S UTC")
        ));

        // Message flow table
        if !d.messages.is_empty() {
            md.push_str("### Message Flow\n\n");
            md.push_str("| # | Time | Direction | Method/Status |\n");
            md.push_str("|---|------|-----------|---------------|\n");

            for (i, m) in d.messages.iter().enumerate() {
                let direction = if m.is_request {
                    "\u{2192}" // →
                } else {
                    "\u{2190}" // ←
                };
                let label = m.label();
                md.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    i + 1,
                    m.timestamp.format("%H:%M:%S%.3f"),
                    direction,
                    label,
                ));
            }
            md.push('\n');
        }
    }

    match crate::capture::atomic::write_atomic(&path, |w| w.write_all(md.as_bytes())) {
        Ok(()) => format!(
            "Saved {} dialogs (Markdown) to {}",
            dialogs.len(),
            path.display()
        ),
        Err(e) => format!("Save failed: {e}"),
    }
}

/// Export captured RTP audio to a WAV file.
///
/// What the file holds is [`stream_export_scope`]'s answer for the current
/// view: the selected stream alone from the RTP Streams list and Stream
/// Detail, the whole call from the call list and the call flow. Every scope
/// decodes through [`crate::rtp::audio_export::decode_selected_audio`], the
/// decoder the CLI, REST and MCP exports share; a single stream is handed to
/// it alone, so it writes a mono file of that stream, and its note judges
/// the call's directions by [`scope_peers`].
///
/// # Arguments
///
/// * `app` — application state (current view, selections, both stores).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// The status message from the audio exporter on success, led by the saved
/// stream's SSRC and sockets when one stream was saved; `"No RTP stream
/// selected ..."`, `"Stream not found ..."`, `"No RTP streams associated
/// with this dialog"` or `"No RTP streams captured"` when there is nothing
/// to export; `"WAV export failed ..."` on error.
///
/// # Side effects
///
/// May take a read lock on `app.dialog_store` (call-list selection) and
/// always takes a read lock on `app.stream_store`. The audio exporter
/// creates or truncates the file at `path_str`.
pub(super) fn save_to_wav_path(app: &App, path_str: &str) -> String {
    let path = PathBuf::from(path_str);
    let scope = current_stream_scope(app);
    let stream_store = app.stream_store.read();
    let streams = match scoped_streams(&scope, &stream_store) {
        Ok(streams) => streams,
        Err(why) => return why,
    };
    let lead = scope_lead(&scope);
    let seen = scope_peers(&scope, &stream_store, &streams);

    let written =
        crate::rtp::audio_export::decode_selected_audio(&streams, &seen).and_then(|audio| {
            crate::rtp::audio_export::write_dialog_audio(
                &audio,
                &path,
                crate::new_file::CreateMode::Replace,
            )
        });
    match written {
        Ok(msg) => format!("{lead}{msg}"),
        Err(e) => format!(
            "WAV export failed: {lead}{}",
            crate::capture::writer::describe_output_error(&e, crate::privilege::dropped_to())
        ),
    }
}

/// The status a stream save gives when a stream view shows no stream.
pub(super) const NO_STREAM_SELECTED: &str =
    "No RTP stream selected: the stream list shows no stream to save";

/// The status line's lead for a save of `scope`: which streams the file
/// holds, before what was written. Empty for [`StreamScope::NoStream`],
/// which writes nothing.
pub(super) fn scope_lead(scope: &StreamScope) -> String {
    match scope {
        StreamScope::Stream(key) => {
            format!("Stream 0x{:08X} ({} -> {}): ", key.ssrc, key.src, key.dst)
        }
        // Not the Call-ID: the action trail reads "error" or "failed" in a
        // status as a failure (`export_outcome`), and a Call-ID may hold
        // either word. The Save dialog names the call.
        StreamScope::Call(_) => "Whole call: ".to_string(),
        StreamScope::All => "Every stream: ".to_string(),
        StreamScope::NoStream => String::new(),
    }
}

/// The Save dialog's line for a WAV or RTP JSON save of `scope`: which
/// streams the file will hold, before the operator presses Enter.
pub(super) fn scope_dialog_line(scope: &StreamScope) -> String {
    match scope {
        StreamScope::Stream(key) => format!(
            "  Streams: only stream 0x{:08X} ({} -> {})",
            key.ssrc, key.src, key.dst
        ),
        StreamScope::Call(cid) => format!("  Streams: every stream of call {cid}"),
        StreamScope::All => "  Streams: every stream sipnab holds".to_string(),
        StreamScope::NoStream => {
            "  Streams: none highlighted, so nothing will be saved".to_string()
        }
    }
}

/// The streams a save of `scope` writes, from `store`.
///
/// # Errors
///
/// The status line when there is nothing to write: [`NO_STREAM_SELECTED`],
/// `"Stream not found ..."` for a stream no longer in memory, `"No RTP
/// streams associated with this dialog"` for a call without streams, or
/// `"No RTP streams captured"` for an empty store.
pub(super) fn scoped_streams<'s>(
    scope: &'s StreamScope,
    store: &'s crate::rtp::stream_store::StreamStore,
) -> Result<Vec<&'s crate::rtp::stream::RtpStream>, String> {
    let streams: Vec<&crate::rtp::stream::RtpStream> = match scope {
        StreamScope::NoStream => return Err(NO_STREAM_SELECTED.to_string()),
        // The rule the CLI, REST and MCP pick one stream by, with every
        // part of the key given, so it names at most one stream.
        StreamScope::Stream(key) => match crate::rtp::stream_select::select(
            &crate::rtp::stream_select::StreamSelector::exact(key),
            store.iter(),
            "memory",
        ) {
            Ok(stream) => vec![stream],
            Err(_) => {
                return Err(
                    "Stream not found: it is no longer in memory. Nothing saved.".to_string(),
                );
            }
        },
        StreamScope::Call(cid) => store.streams_for(cid).collect(),
        StreamScope::All => store.iter().collect(),
    };
    if streams.is_empty() {
        return Err(if matches!(scope, StreamScope::Call(_)) {
            "No RTP streams associated with this dialog".to_string()
        } else {
            "No RTP streams captured".to_string()
        });
    }
    Ok(streams)
}

/// The streams a WAV save of `scope` is judged against for the file's note
/// on directions: for one stream, every stream of its call, or every stream
/// held when no call claims it; otherwise `streams` themselves.
pub(super) fn scope_peers<'s>(
    scope: &StreamScope,
    store: &'s crate::rtp::stream_store::StreamStore,
    streams: &[&'s crate::rtp::stream::RtpStream],
) -> Vec<&'s crate::rtp::stream::RtpStream> {
    match (scope, streams) {
        (StreamScope::Stream(_), [one]) => match one.associated_dialog.as_deref() {
            Some(call_id) => store.streams_for(call_id).collect(),
            None => store.iter().collect(),
        },
        _ => streams.to_vec(),
    }
}

/// [`stream_export_scope`] for `app` as it is now: the one place the WAV
/// save, the RTP JSON save and the Save dialog read the scope from.
pub(super) fn current_stream_scope(app: &App) -> StreamScope {
    stream_export_scope(
        &app.current_view,
        crate::tui::controllers::get_selected_stream_key(app),
        crate::tui::controllers::get_selected_call_id(app),
    )
}

/// What a WAV save from the TUI carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum StreamScope {
    /// One RTP stream, by its key (SSRC, source and destination socket,
    /// session). Written mono, alone.
    Stream(crate::rtp::stream::StreamKey),
    /// Every stream of one call (Call-ID), as the CLI, REST and MCP exports
    /// write it: a WAV carries two channels, so a call of more than two
    /// streams is written PARTIAL and says how many it left out.
    Call(String),
    /// Every stream sipnab holds: the call list with no call highlighted.
    All,
    /// A stream view with no stream highlighted (the list is empty or a
    /// search hides every row). Nothing is saved.
    NoStream,
}

/// Which streams a WAV save from `view` carries (#969).
///
/// The one rule for the TUI's WAV save:
/// - Stream Detail: the stream it shows.
/// - RTP Streams list: the highlighted stream, `selected_stream`; with no
///   row highlighted, nothing. It never falls back to a call or to every
///   stream: a stream view names a stream, and a file holding other streams
///   would answer a question the operator did not ask.
/// - Call flow: its whole call.
/// - Any other view: the call list's highlighted call, `selected_call`, or
///   every stream when no call is highlighted.
///
/// Pure, so each side of the rule is driven by its arguments in tests.
///
/// # Arguments
///
/// * `view` — the view the save was started from.
/// * `selected_stream` — the RTP Streams list's highlighted stream.
/// * `selected_call` — the call list's highlighted Call-ID.
pub(super) fn stream_export_scope(
    view: &View,
    selected_stream: Option<crate::rtp::stream::StreamKey>,
    selected_call: Option<String>,
) -> StreamScope {
    match view {
        View::StreamDetail(key) => StreamScope::Stream(key.clone()),
        View::StreamList => selected_stream.map_or(StreamScope::NoStream, StreamScope::Stream),
        View::CallFlow(cid) => StreamScope::Call(cid.clone()),
        _ => selected_call.map_or(StreamScope::All, StreamScope::Call),
    }
}

/// Map the structural host and port of a SIP request-URI to the SIPp
/// `[remote_ip]` / `[remote_port]` placeholders.
///
/// Substitutes only the structural host and port components of the URI
/// (never digits that merely appear in the user part, parameters, or
/// headers): the host is replaced when it equals `dst_addr`, the port
/// when it equals `dst_port`. URI parameters/headers after the hostport
/// and non-SIP(S) URIs are returned unchanged.
fn sipp_placeholder_uri(ruri: &str, dst_addr: std::net::IpAddr, dst_port: u16) -> String {
    // scheme ":" — only sip/sips URIs have the user@host:port shape we map.
    let Some((scheme, rest)) = ruri.split_once(':') else {
        return ruri.to_string();
    };
    if !scheme.eq_ignore_ascii_case("sip") && !scheme.eq_ignore_ascii_case("sips") {
        return ruri.to_string();
    }

    // userinfo "@" hostport — '@' is not valid unescaped in userinfo or
    // hostport, so the last '@' (if any) is the separator.
    let (userinfo, hostpart) = match rest.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, rest),
    };

    // hostport ends at the first ';' (uri-parameters) or '?' (headers).
    let hostport_end = hostpart.find([';', '?']).unwrap_or(hostpart.len());
    let (hostport, tail) = hostpart.split_at(hostport_end);

    // host [":" port], with IPv6 references in brackets.
    let (host, port) = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(close) => match hostport[close + 1..].strip_prefix(':') {
                Some(p) => (&hostport[..=close], Some(p)),
                None => (hostport, None),
            },
            None => (hostport, None),
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };

    let host_matches = host.trim_start_matches('[').trim_end_matches(']') == dst_addr.to_string();

    let mut out = String::with_capacity(ruri.len() + 24);
    out.push_str(scheme);
    out.push(':');
    if let Some(user) = userinfo {
        out.push_str(user);
        out.push('@');
    }
    out.push_str(if host_matches { "[remote_ip]" } else { host });
    if let Some(p) = port {
        out.push(':');
        if p.parse::<u16>() == Ok(dst_port) {
            out.push_str("[remote_port]");
        } else {
            out.push_str(p);
        }
    }
    out.push_str(tail);
    out
}

/// Export a SIPp scenario XML from the current dialog's call flow.
///
/// Exports exactly one dialog: the current call-flow dialog, else the
/// first checked (or first overall) call-list dialog. The caller side is
/// inferred from the first message's source; caller messages become
/// `<send>` blocks with SIPp placeholder substitution (`[remote_ip]`,
/// `[call_id]`, `[branch]`, ...), remote messages become `<recv>` blocks
/// (provisional responses marked optional), and inter-message gaps over
/// 500 ms become `<pause>` elements.
///
/// # Arguments
///
/// * `app` — application state (current view, dialog store, selection).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"Saved SIPp scenario (N messages) to path"` on success; `"No dialog
/// to export"` / `"No messages in dialog"` when there is nothing usable;
/// `"Save failed ..."` when the write fails.
///
/// # Side effects
///
/// Takes a read lock on `app.dialog_store`. Atomically replaces the file
/// at `path_str` (temp file + rename); a failed write leaves any prior
/// file intact.
pub(super) fn save_to_sipp_path(app: &App, path_str: &str) -> String {
    let path = PathBuf::from(path_str);
    let store = app.dialog_store.read();

    // Pick dialog: current call flow view, else the first selected dialog
    // (or the first overall when nothing is checked).
    let dialog = if let View::CallFlow(ref call_id) = app.current_view {
        store.get(call_id)
    } else {
        app.dialogs_to_export(&store).into_iter().next()
    };

    let dialog = match dialog {
        Some(d) => d,
        None => return "No dialog to export".to_string(),
    };

    if dialog.messages.is_empty() {
        return "No messages in dialog".to_string();
    }

    // Determine the "caller" side from the first request
    let caller_addr = dialog.messages.first().map(|m| (m.src_addr, m.src_port));

    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<!-- Generated by sipnab v0.3.1 -->\n");
    xml.push_str(&format!(
        "<scenario name=\"sipnab_{}\">\n",
        dialog.method.as_str().to_lowercase()
    ));

    let mut prev_ts = dialog.messages[0].timestamp;
    for m in &dialog.messages {
        // Insert pause for gaps > 500ms
        let gap_ms = (m.timestamp - prev_ts).num_milliseconds();
        if gap_ms > 500 {
            xml.push_str(&format!("\n  <pause milliseconds=\"{}\"/>\n", gap_ms));
        }
        prev_ts = m.timestamp;

        let is_from_caller = caller_addr
            .map(|(addr, port)| m.src_addr == addr && m.src_port == port)
            .unwrap_or(false);

        if m.is_request {
            // A request whose method could not be parsed is skipped, not
            // invented. Both arms below write the method straight onto the
            // wire -- into a `<send>` request line and a `<recv request="...">`
            // -- so substituting the literal "UNKNOWN" (which is what this did)
            // emits a scenario SIPp will run and a peer will reject. Dropping
            // the message costs one line of an exported scenario; fabricating a
            // method costs the whole run, at the point someone is trying to
            // reproduce a fault.
            //
            // `parse_first_line` sets `Some(..)` for every request it accepts,
            // so this is unreachable today. It is written as a skip anyway
            // because the alternative is only safe for as long as that stays
            // true, and nothing here would notice if it stopped.
            let Some(method) = m.method.as_ref().map(|m| m.as_str()) else {
                continue;
            };
            if is_from_caller {
                // Caller sends request
                let ruri = m
                    .request_uri
                    .as_deref()
                    .unwrap_or("sip:[service]@[remote_ip]:[remote_port]");
                let ruri_sipp = sipp_placeholder_uri(ruri, m.dst_addr, m.dst_port);

                xml.push_str("\n  <send>\n    <![CDATA[\n");
                xml.push_str(&format!("      {} {} SIP/2.0\r\n", method, ruri_sipp));
                xml.push_str(
                    "      Via: SIP/2.0/[transport] [local_ip]:[local_port];branch=[branch]\r\n",
                );
                xml.push_str(&format!(
                    "      From: <sip:{}@[local_ip]>;tag=[call_number]\r\n",
                    dialog.from_user.as_deref().unwrap_or("user")
                ));
                xml.push_str(&format!(
                    "      To: <sip:{}@[remote_ip]>\r\n",
                    dialog.to_user.as_deref().unwrap_or("service")
                ));
                xml.push_str("      Call-ID: [call_id]\r\n");
                // Derive CSeq from the original message
                let cseq = m.cseq().map_or_else(
                    || format!("1 {method}"),
                    |(num, meth)| format!("{num} {meth}"),
                );
                xml.push_str(&format!("      CSeq: {cseq}\r\n"));
                xml.push_str("      Max-Forwards: 70\r\n");
                xml.push_str("      Content-Length: [len]\r\n");
                xml.push_str("    ]]>\n  </send>\n");
            } else {
                // Callee sends request (e.g., BYE from remote) — receive it
                xml.push_str(&format!("\n  <recv request=\"{method}\"/>\n"));
            }
        } else {
            // Response
            let code = m.status_code.unwrap_or(0);
            if is_from_caller {
                // Caller sending a response (unusual, but handle it)
                xml.push_str(&format!(
                    "\n  <send>\n    <![CDATA[\n      SIP/2.0 {} {}\r\n      [last_Via:]\r\n      [last_From:]\r\n      [last_To:]\r\n      [last_Call-ID:]\r\n      [last_CSeq:]\r\n      Content-Length: 0\r\n\n    ]]>\n  </send>\n",
                    code,
                    m.reason.as_deref().unwrap_or("OK"),
                ));
            } else {
                // Receive response from remote
                let optional = if (100..200).contains(&code) {
                    " optional=\"true\""
                } else {
                    ""
                };
                xml.push_str(&format!("\n  <recv response=\"{code}\"{optional}/>\n"));
            }
        }
    }

    xml.push_str("\n</scenario>\n");

    match crate::capture::atomic::write_atomic(&path, |w| w.write_all(xml.as_bytes())) {
        Ok(()) => format!(
            "Saved SIPp scenario ({} messages) to {}",
            dialog.messages.len(),
            path.display()
        ),
        Err(e) => format!("Save failed: {e}"),
    }
}

/// Export RTP/RTCP stream quality data as JSON.
///
/// Which streams the file holds is the WAV save's rule,
/// [`current_stream_scope`]: the selected stream alone from the RTP Streams
/// list and Stream Detail, the whole call from the call list and the call
/// flow, every stream from the call list with no call highlighted. Each
/// stream is the canonical `StreamSummary` object extended with
/// `duration_secs` (rounded to one decimal), `cn_frames`, and
/// `silence_periods`; the file holds one JSON array.
///
/// # Arguments
///
/// * `app` — application state (current view, selections, stream store).
/// * `path_str` — destination file path.
///
/// # Returns
///
/// `"<scope>: Saved N RTP stream(s) (JSON) to path"` on success, led by
/// [`scope_lead`]; [`scoped_streams`]'s message when there is nothing to
/// save; `"JSON serialization failed ..."` or `"Save failed ..."` on
/// serialization or write errors.
///
/// # Side effects
///
/// May take a read lock on `app.dialog_store` (call-list selection) and
/// takes a read lock on `app.stream_store`. Atomically replaces the file at
/// `path_str` (temp file + rename); a failed write, or nothing to save,
/// leaves any prior file intact.
pub(super) fn save_to_rtp_json_path(app: &App, path_str: &str) -> String {
    let path = PathBuf::from(path_str);
    let scope = current_stream_scope(app);
    let stream_store = app.stream_store.read();
    let streams = match scoped_streams(&scope, &stream_store) {
        Ok(streams) => streams,
        Err(why) => return why,
    };
    let lead = scope_lead(&scope);

    // The saved file must carry the same MOS the screen showed while it was
    // being saved, so the projection is handed the store's delay evidence
    // rather than falling back to the assumption a file cannot be corrected on.
    let delay = crate::rtp::quality::MosDelay::of_run(app.declared_one_way_delay_ms, &stream_store);
    let json_streams: Vec<serde_json::Value> = streams
        .iter()
        .map(|s| {
            let duration_secs = s
                .last_seen
                .signed_duration_since(s.first_seen)
                .num_milliseconds() as f64
                / 1000.0;

            // Canonical summary (WS3) — MOS comes from the single E-model in
            // rtp::quality (this path used to carry its own divergent copy) —
            // plus the save-specific media extras.
            let mut obj =
                match serde_json::to_value(crate::output::model::StreamSummary::of(s, delay)) {
                    Ok(serde_json::Value::Object(map)) => map,
                    _ => serde_json::Map::new(),
                };
            obj.insert(
                "duration_secs".into(),
                ((duration_secs * 10.0).round() / 10.0).into(),
            );
            obj.insert("cn_frames".into(), s.cn_frames.into());
            obj.insert("silence_periods".into(), s.silence_periods.len().into());
            serde_json::Value::Object(obj)
        })
        .collect();

    match serde_json::to_string_pretty(&json_streams) {
        Ok(json_str) => {
            match crate::capture::atomic::write_atomic(&path, |w| w.write_all(json_str.as_bytes()))
            {
                Ok(()) => format!(
                    "{lead}Saved {} RTP stream{} (JSON) to {}",
                    streams.len(),
                    if streams.len() == 1 { "" } else { "s" },
                    path.display()
                ),
                Err(e) => format!("Save failed: {e}"),
            }
        }
        Err(e) => format!("JSON serialization failed: {e}"),
    }
}

// ── Tests ───────────────────────────────────────────────────────────

/// Tests for every export format: happy paths that verify file content,
/// empty-store status messages, and write failures on unwritable paths.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::parse::{ParsedPacket, TransportProto};
    use crate::csv::escape_field as csv_escape;
    use crate::sip::SipMessage;
    use crate::sip::parser::parse_sip;
    use crate::tui::SaveFormat;
    use chrono::{DateTime, TimeDelta, TimeZone, Utc};
    use crossterm::event::KeyCode;
    use std::net::{IpAddr, Ipv4Addr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// Fixed caller-side test address 10.0.0.1.
    fn addr_a() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }
    /// Fixed callee-side test address 10.0.0.2.
    fn addr_b() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    }
    /// Fixed deterministic base timestamp shared by all fixtures.
    fn base_ts() -> Result<DateTime<Utc>, TestError> {
        Ok(Utc
            .with_ymd_and_hms(2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("valid fixture timestamp")?)
    }

    /// Assemble a raw SIP message from a first line and header lines,
    /// CRLF-terminated with an empty body.
    fn raw_sip(first_line: &str, headers: &[&str]) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(first_line.as_bytes());
        msg.extend_from_slice(b"\r\n");
        for h in headers {
            msg.extend_from_slice(h.as_bytes());
            msg.extend_from_slice(b"\r\n");
        }
        msg.extend_from_slice(b"\r\n");
        msg
    }

    /// Build a parsed INVITE from `from` to `to` at `ts`, sent A→B.
    fn make_invite(
        call_id: &str,
        from: &str,
        to: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = raw_sip(
            &format!("INVITE sip:{to}@example.com SIP/2.0"),
            &[
                &format!("From: \"{from}\" <sip:{from}@example.com>;tag=t1"),
                &format!("To: \"{to}\" <sip:{to}@example.com>"),
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
        );
        Ok(parse_sip(
            &raw,
            ts,
            addr_a(),
            addr_b(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse INVITE: {e:?}"))?)
    }

    /// Build a parsed 200 OK to the INVITE at `ts`, sent B→A.
    fn make_ok(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = raw_sip(
            "SIP/2.0 200 OK",
            &[
                "From: \"a\" <sip:a@example.com>;tag=t1",
                "To: \"b\" <sip:b@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
        );
        Ok(parse_sip(
            &raw,
            ts,
            addr_b(),
            addr_a(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse 200: {e:?}"))?)
    }

    /// App fixture holding two answered dialogs (call-1, call-2).
    fn app_with_dialogs() -> Result<App, TestError> {
        let t0 = base_ts()?;
        Ok(App::with_processed_messages(vec![
            make_invite("call-1@test", "1001", "1002", t0)?,
            make_ok("call-1@test", t0 + TimeDelta::seconds(1))?,
            make_invite("call-2@test", "1003", "1004", t0 + TimeDelta::seconds(5))?,
            make_ok("call-2@test", t0 + TimeDelta::seconds(6))?,
        ]))
    }

    /// Scan a pcapng file's Name Resolution Blocks for the names mapped to `ip`.
    fn nrb_names_for(path: &std::path::Path, ip: [u8; 4]) -> Result<Vec<String>, TestError> {
        use pcap_file::pcapng::PcapNgReader;
        use pcap_file::pcapng::blocks::name_resolution::Record;
        let bytes = std::fs::read(path)?;
        let mut reader = PcapNgReader::new(&bytes[..])?;
        let mut names = Vec::new();
        while let Some(Ok((block, _))) = reader.next_block() {
            if let Some(nrb) = block.into_name_resolution() {
                for rec in &nrb.records {
                    if let Record::Ipv4(r) = rec
                        && r.ip_addr.octets() == ip
                    {
                        names = r.names.iter().map(|n| n.to_string()).collect();
                    }
                }
            }
        }
        Ok(names)
    }

    /// Name resolution on + a manual mapping: the saved pcapng carries an
    /// NRB mapping the source IP to the operator name.
    #[test]
    fn pcapng_save_includes_name_resolution_block() -> Result<(), TestError> {
        // SUCCESS case: name resolution on + a mapping → the saved pcapng
        // carries an NRB that maps the source IP to the operator's name.
        let mut app = app_with_dialogs()?;
        app.resolver().set_manual(addr_a(), "sbc-edge".into());
        app.set_name_mode(crate::names::NameMode::Names);

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("named.pcapng");
        let msg = save_to_pcap_path(&app, path.to_str().ok_or("to_str() returned None")?, true);
        assert!(msg.starts_with("Saved"), "save failed: {msg}");

        assert_eq!(
            nrb_names_for(&path, [10, 0, 0, 1])?,
            vec!["sbc-edge".to_string()]
        );
        Ok(())
    }

    /// Name resolution Off: no NRB is written even when a mapping exists.
    #[test]
    fn pcapng_save_without_resolution_writes_no_nrb() -> Result<(), TestError> {
        // FAILURE/negative case: name resolution Off (default) → no NRB at all,
        // even if a mapping happens to exist.
        let mut app = app_with_dialogs()?;
        app.resolver().set_manual(addr_a(), "sbc-edge".into());
        app.set_name_mode(crate::names::NameMode::Off);

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("plain.pcapng");
        save_to_pcap_path(&app, path.to_str().ok_or("to_str() returned None")?, true);

        assert!(
            nrb_names_for(&path, [10, 0, 0, 1])?.is_empty(),
            "no NRB expected when name resolution is Off"
        );
        Ok(())
    }

    /// Build a minimal RTP packet (12-byte header + payload) and feed it to
    /// the app's stream store so RTP exports have something to serialize.
    /// Show [`add_rtp_stream`]'s stream in Stream Detail: it is linked to no
    /// call, so a stream view is where a save carries it.
    fn show_the_added_stream(app: &mut App) {
        app.current_view = View::StreamDetail(crate::rtp::stream::StreamKey {
            ssrc: 0x1234_5678,
            src: std::net::SocketAddr::new(addr_a(), 20000),
            dst: std::net::SocketAddr::new(addr_b(), 30000),
            session: 0,
        });
    }

    fn add_rtp_stream(app: &App) -> Result<(), TestError> {
        let mut data = vec![
            0x80, 0x00, // V=2, PT=0 (PCMU)
            0x00, 0x01, // seq
            0x00, 0x00, 0x00, 0x00, // timestamp
            0x12, 0x34, 0x56, 0x78, // ssrc
        ];
        data.extend_from_slice(&[0xAA; 160]); // payload
        let rtp = crate::rtp::parser::parse_rtp_header(&data)
            .map_err(|e| format!("rtp header: {e:?}"))?;
        let parsed = ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: base_ts()?,
            src_addr: addr_a(),
            dst_addr: addr_b(),
            src_port: 20000,
            dst_port: 30000,
            transport: TransportProto::Udp,
            payload: bytes::Bytes::from(data),
            ip_id: None,
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: None,
            more_fragments: false,
            ip_protocol: 17,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        };
        app.stream_store
            .write()
            .process_rtp(&parsed, &rtp, base_ts()?);
        Ok(())
    }

    /// A temp-dir-backed path. Owns the `TempDir`, so the destination stays
    /// valid for as long as the guard is held and the directory is removed on
    /// drop — no per-call tempdir leak. Derefs to `Path` and is `AsRef<Path>`,
    /// so callers use it exactly like the `PathBuf` it replaced.
    struct TmpPath {
        // Held only for its Drop, which deletes the temp directory.
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
    }

    impl std::ops::Deref for TmpPath {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl AsRef<std::path::Path> for TmpPath {
        fn as_ref(&self) -> &std::path::Path {
            &self.path
        }
    }

    /// Path to `name` inside a fresh temp directory. The returned guard owns
    /// the directory and removes it on drop, so bind it for the test's
    /// lifetime (`let p = tmp_path(...)`).
    fn tmp_path(name: &str) -> Result<TmpPath, TestError> {
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let path = dir.path().join(name);
        Ok(TmpPath { _dir: dir, path })
    }

    // ── Happy-path: each format writes a file ────────────────────────

    /// pcap export reports success and creates the file.
    #[test]
    fn pcap_saves_packets() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.pcap")?;
        let msg = save_to_pcap_path(&app, p.to_str().ok_or("to_str() returned None")?, false);
        assert!(msg.contains("Saved"), "got: {msg}");
        assert!(p.exists());
        Ok(())
    }

    /// pcapng export reports the pcapng format label and creates the file.
    #[test]
    fn pcapng_saves_packets() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.pcapng")?;
        let msg = save_to_pcap_path(&app, p.to_str().ok_or("to_str() returned None")?, true);
        assert!(msg.contains("pcapng"), "got: {msg}");
        assert!(p.exists());
        Ok(())
    }

    /// Every `opt_comment` in a pcapng's Section Header Block.
    ///
    /// Read the way the writer's own metadata tests read it: the reader parses
    /// the SHB in `new()` and exposes it through `section()`.
    fn section_comments(path: &std::path::Path) -> Result<Vec<String>, TestError> {
        use pcap_file::pcapng::PcapNgReader;
        use pcap_file::pcapng::blocks::section_header::SectionHeaderOption;
        let bytes = std::fs::read(path).map_err(|e| format!("read the saved pcapng: {e:?}"))?;
        let reader = PcapNgReader::new(&bytes[..])
            .map_err(|e| format!("a pcapng the reader accepts: {e:?}"))?;
        Ok(reader
            .section()
            .options
            .iter()
            .filter_map(|o| match o {
                SectionHeaderOption::Common(
                    pcap_file::pcapng::blocks::opt_common::CommonOption::Comment(c),
                ) => Some(c.to_string()),
                _ => None,
            })
            .collect())
    }

    /// A pcapng saved from the TUI says, in the file, that its frames were
    /// rebuilt.
    ///
    /// The TUI's save re-synthesizes an Ethernet/IPv4/UDP frame around every
    /// held SIP message, exactly as MCP's `export_capture` does — and MCP's
    /// export has said so in the section comment since #106, while the TUI's,
    /// built on `with_format`, said nothing. The file is what gets forwarded,
    /// and whoever opens it in Wireshark has no other way to learn that the
    /// MAC addresses, IP ids and checksums were invented.
    ///
    /// Driven through the real key path (F2, Tab to PCAP-NG, Enter), because
    /// the defect is about what the operator's save produces.
    #[test]
    fn a_tui_pcapng_save_says_its_frames_were_rebuilt() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        let p = tmp_path("rebuilt.pcapng")?;
        app.handle_key(KeyCode::F(2));
        app.handle_key(KeyCode::Tab);
        assert_eq!(app.save_format(), SaveFormat::PcapNg, "Tab reaches PCAP-NG");
        app.set_save_path(p.to_str().ok_or("utf-8 temp path")?);
        app.handle_key(KeyCode::Enter);
        app.settle_background_work();
        assert!(
            p.exists(),
            "the save must have happened: {:?}",
            app.status_error()
        );

        let comments = section_comments(&p)?;
        let all = comments.join("\n");
        assert!(
            all.contains("REBUILT, NOT COPIED"),
            "the section comment must say the frames were rebuilt: {comments:?}"
        );
        assert!(
            all.contains("TUI save"),
            "and name the path that rebuilt them, so a reader can tell a TUI \
             export from an agent's: {comments:?}"
        );
        assert!(
            all.contains("4 message(s) written"),
            "and how many messages it holds: {comments:?}"
        );
        Ok(())
    }

    /// The MCP export's wording is the same rule, not a second copy of it.
    ///
    /// Both exporters describe the same synthesis; the only honest difference
    /// is which surface asked for the file. Two hand-written paragraphs would
    /// agree today and drift the next time one of them is corrected.
    #[test]
    fn the_rebuilt_frames_note_names_its_surface_and_nothing_else_differs() -> Result<(), TestError>
    {
        let tui = crate::output::synthetic::rebuilt_frames_note("the TUI save dialog", 3);
        let mcp = crate::output::synthetic::rebuilt_frames_note("the MCP export_capture tool", 3);
        assert!(tui.contains("via the TUI save dialog"), "{tui}");
        assert!(mcp.contains("via the MCP export_capture tool"), "{mcp}");
        assert_eq!(
            tui.replace("the TUI save dialog", "X"),
            mcp.replace("the MCP export_capture tool", "X"),
            "the two notes may differ only in the surface they name"
        );
        Ok(())
    }

    /// A save whose bytes never reached the disk does not report "Saved".
    ///
    /// The pcapng backend buffers through a `BufWriter`, whose `Drop` flushes
    /// and DISCARDS the error. `save_to_pcap_path` never called
    /// `PcapWriter::finish`, so a full disk at the tail of the save left a
    /// short file behind a status line reading "Saved N packets". `/dev/full`
    /// accepts the open and fails every write, which is exactly a disk that
    /// filled after the file was created.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_save_that_could_not_be_flushed_is_not_reported_as_saved() -> Result<(), TestError> {
        // Linux always has /dev/full, so on Linux its absence is a broken host.
        crate::test_prereq::required("dev-full", crate::test_prereq::dev_full())?;
        let app = app_with_dialogs()?;
        for pcapng in [false, true] {
            let msg = save_to_pcap_path(&app, "/dev/full", pcapng);
            assert!(
                !msg.starts_with("Saved"),
                "a write that failed must not be reported as a save \
                 (pcapng={pcapng}): {msg}"
            );
        }
        Ok(())
    }

    /// txt export writes per-message headers and the raw INVITE text.
    #[test]
    fn txt_saves_and_content_has_message_header() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.txt")?;
        let msg = save_to_txt_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        assert!(content.contains("# Message 1"));
        assert!(content.contains("INVITE"));
        Ok(())
    }

    /// JSON export round-trips: the file parses back as a 2-dialog array.
    #[test]
    fn json_saves_and_parses_back() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.json")?;
        let msg = save_to_json_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        let v: serde_json::Value = serde_json::from_str(&content)?;
        assert!(v.is_array());
        assert_eq!(v.as_array().ok_or("as_array() returned None")?.len(), 2);
        Ok(())
    }

    /// Checking one row limits the JSON export to that dialog only.
    #[test]
    fn json_save_honors_selection() -> Result<(), TestError> {
        // Checking rows limits the export to the selected
        // dialogs (the [*] checkbox group). Here only call-1 is checked.
        let mut app = app_with_dialogs()?;
        app.call_list.move_to_top(); // cursor on row 0 (call-1)
        app.call_list.toggle_selection("call-1@test"); // check it
        let p = tmp_path("sel.json")?;
        let msg = save_to_json_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        let v: serde_json::Value = serde_json::from_str(&content)?;
        assert_eq!(
            v.as_array().ok_or("as_array() returned None")?.len(),
            1,
            "only the selected dialog should be exported"
        );
        assert!(content.contains("call-1@test"), "selected dialog present");
        assert!(
            !content.contains("call-2@test"),
            "unselected dialog must be excluded"
        );
        Ok(())
    }

    /// With no checkboxes set, the export includes every dialog.
    #[test]
    fn save_with_no_selection_exports_all() -> Result<(), TestError> {
        // No checkboxes set -> export everything (current default behavior).
        let app = app_with_dialogs()?;
        let p = tmp_path("all.json")?;
        save_to_json_path(&app, p.to_str().ok_or("to_str() returned None")?);
        let content = std::fs::read_to_string(&p)?;
        let v: serde_json::Value = serde_json::from_str(&content)?;
        assert_eq!(
            v.as_array().ok_or("as_array() returned None")?.len(),
            2,
            "all dialogs exported"
        );
        Ok(())
    }

    /// NDJSON export writes exactly one valid JSON object per line.
    #[test]
    fn ndjson_saves_one_object_per_line() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.ndjson")?;
        let msg = save_to_ndjson_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let _: serde_json::Value =
                serde_json::from_str(line).map_err(|e| format!("valid json line: {e:?}"))?;
        }
        Ok(())
    }

    /// A From user that a spreadsheet would run as a formula is saved as text.
    ///
    /// The From user comes from the INVITE, so whoever places the call
    /// chooses it. A value that starts like a formula, `=1+1`, must be text in
    /// a spreadsheet: the save writes it with the single-quote prefix.
    #[test]
    fn csv_save_writes_a_formula_from_user_as_text() -> Result<(), TestError> {
        let t0 = base_ts()?;
        let app = App::with_processed_messages(vec![
            make_invite("call-f@test", "=1+1", "1002", t0)?,
            make_ok("call-f@test", t0 + TimeDelta::seconds(1))?,
        ]);
        {
            let store = app.dialog_store.read();
            let d = store
                .get("call-f@test")
                .ok_or("the dialog was not tracked")?;
            assert_eq!(
                d.from_user.as_deref(),
                Some("=1+1"),
                "the fixture's From user did not parse as written, so this test \
                 would not exercise the guard"
            );
        }
        let p = tmp_path("formula.csv")?;
        let msg = save_to_csv_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        let row = content.lines().nth(1).ok_or("no data row")?;
        let from = row.split(',').nth(3).ok_or("no from column")?;
        assert_eq!(from, "\"'=1+1\"", "the from column of {row:?}");
        Ok(())
    }

    /// CSV export pins the exact header column set plus one row per dialog.
    #[test]
    fn csv_saves_with_header() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.csv")?;
        let msg = save_to_csv_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        // M2/T2.5: pin the exact column set, not just a prefix.
        let header = content.lines().next().ok_or("next() returned None")?;
        assert_eq!(
            header,
            "call_id,method,state,from,to,src_ip,dst_ip,messages,pdd_ms,setup_ms,created_at"
        );
        // header + 2 dialog rows
        assert_eq!(content.lines().count(), 3);
        Ok(())
    }

    /// SDP-LABEL2: the markdown Message Flow table labels a message that
    /// carries SDP `(SDP)`, by `SipMessage::label`.
    #[test]
    fn the_markdown_flow_marks_messages_that_carry_sdp() -> Result<(), TestError> {
        let (offer, answer) = crate::test_utils::sdp_offer_and_answer("markdown-sdp")?;
        let app = App::with_processed_messages(vec![offer, answer]);
        let p = tmp_path("sdp.md")?;
        let msg = save_to_markdown_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        assert!(content.contains("| INVITE (SDP) |"), "{content}");
        assert!(content.contains("| 200 OK (SDP) |"), "{content}");
        Ok(())
    }

    /// Markdown export writes the summary title and per-dialog sections.
    #[test]
    fn markdown_saves_with_summary() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.md")?;
        let msg = save_to_markdown_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        assert!(content.contains("# Call Summary"));
        assert!(content.contains("## Dialog:"));
        Ok(())
    }

    /// Mermaid export produces a real sequenceDiagram with participants
    /// and the embedded renderer, not just any file.
    #[test]
    fn mermaid_saves_diagram() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.html")?;
        let msg = save_to_mermaid_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved Mermaid"), "got: {msg}");
        assert!(p.exists());
        // M2/T2.10: validate the CONTENT, not just that a file was written —
        // a valid Mermaid `sequenceDiagram` with participants and the renderer.
        let content = std::fs::read_to_string(&p)?;
        assert!(
            content.contains("sequenceDiagram"),
            "missing mermaid sequenceDiagram keyword"
        );
        assert!(content.contains("participant "), "missing participants");
        // The HTML export is self-contained (no CDN): the Mermaid source is
        // embedded verbatim in a copyable <pre id="src"> block with offline
        // render instructions, rather than auto-rendered via a remote
        // mermaid.min.js. See call_flow::export::export_mermaid_html.
        assert!(
            !content.to_lowercase().contains("cdn."),
            "export must not depend on a CDN"
        );
        assert!(
            content.contains("<pre id=\"src\">"),
            "missing embedded Mermaid source block"
        );
        Ok(())
    }

    /// `[display] fold = false` reaches the Mermaid export too: a
    /// retransmission is its own arrow in the file, as on the screen. With
    /// folding on it folds under its original.
    #[test]
    fn mermaid_export_follows_the_fold_setting() -> Result<(), TestError> {
        use crate::tui::controllers::test_support::{base_ts, make_invite};
        let mut app = App::with_processed_messages(vec![
            make_invite("fold-export@test", "1001", "1002", base_ts())?,
            make_invite("fold-export@test", "1001", "1002", base_ts())?,
        ]);
        let p = tmp_path("fold.html")?;
        let path = p.to_str().ok_or("to_str() returned None")?;
        let folded = save_to_mermaid_path(&app, path);
        assert!(
            folded.contains("(1 messages)"),
            "fold on: the retx folds: {folded}"
        );
        app.flow.fold = false;
        let unfolded = save_to_mermaid_path(&app, path);
        assert!(
            unfolded.contains("(2 messages)"),
            "fold off: every message is an arrow: {unfolded}"
        );
        Ok(())
    }

    /// SIPp export writes a well-formed scenario element pair.
    #[test]
    fn sipp_saves_scenario_xml() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let p = tmp_path("out.xml")?;
        let msg = save_to_sipp_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved SIPp"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        assert!(content.contains("<scenario"));
        assert!(content.contains("</scenario>"));
        Ok(())
    }

    /// SIPp export substitutes only the structural host:port of the
    /// request-URI: a user part that happens to contain the destination
    /// port digits (user "15080", port 5080) must survive unchanged.
    #[test]
    fn sipp_port_substitution_leaves_user_part_intact() -> Result<(), TestError> {
        let raw = raw_sip(
            "INVITE sip:15080@10.0.0.2:5080 SIP/2.0",
            &[
                "From: \"a\" <sip:a@example.com>;tag=t1",
                "To: \"b\" <sip:15080@example.com>",
                "Call-ID: call-port@test",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
        );
        let invite = parse_sip(
            &raw,
            base_ts()?,
            addr_a(),
            addr_b(),
            5060,
            5080,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse INVITE: {e:?}"))?;
        let app = App::with_processed_messages(vec![invite]);

        let p = tmp_path("port.xml")?;
        let msg = save_to_sipp_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved SIPp"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        assert!(
            content.contains("INVITE sip:15080@[remote_ip]:[remote_port] SIP/2.0"),
            "request-URI corrupted by port substitution:\n{content}"
        );
        Ok(())
    }

    /// RTP JSON export serializes the injected stream with its codec.
    #[test]
    fn rtp_json_saves_streams() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        add_rtp_stream(&app)?;
        show_the_added_stream(&mut app);
        let p = tmp_path("rtp.json")?;
        let msg = save_to_rtp_json_path(&app, p.to_str().ok_or("to_str() returned None")?);
        assert!(msg.contains("Saved 1 RTP"), "got: {msg}");
        let content = std::fs::read_to_string(&p)?;
        let v: serde_json::Value = serde_json::from_str(&content)?;
        assert_eq!(v.as_array().ok_or("as_array() returned None")?.len(), 1);
        assert_eq!(v[0]["codec"], "PCMU");
        Ok(())
    }

    // ── Field-name consistency across JSON/NDJSON ────────────────────

    /// Both the pretty-JSON and NDJSON exporters must name the per-dialog
    /// message tally with the canonical `msg_count` (matching
    /// `DialogSummary`, the MCP/REST payloads, and the filter DSL), never
    /// the divergent `message_count`. Pins the two exporters together so
    /// they cannot drift apart again.
    #[test]
    fn json_and_ndjson_agree_on_msg_count_field() -> Result<(), TestError> {
        let app = app_with_dialogs()?;

        let jp = tmp_path("fields.json")?;
        save_to_json_path(&app, jp.to_str().ok_or("to_str() returned None")?);
        let jc = std::fs::read_to_string(&jp)?;
        assert!(jc.contains("\"msg_count\""), "JSON must use msg_count");
        assert!(
            !jc.contains("\"message_count\""),
            "JSON must not use message_count"
        );

        let np = tmp_path("fields.ndjson")?;
        save_to_ndjson_path(&app, np.to_str().ok_or("to_str() returned None")?);
        let nc = std::fs::read_to_string(&np)?;
        assert!(nc.contains("\"msg_count\""), "NDJSON must use msg_count");
        assert!(
            !nc.contains("\"message_count\""),
            "NDJSON must not use message_count"
        );
        Ok(())
    }

    // ── Atomic export: failure must not clobber a prior good file ─────

    /// A String-based export that fails partway must not replace a prior
    /// good file with a partial/truncated one: the exporter writes to a
    /// temp file and atomically renames on success, so a failed write
    /// leaves the original byte-identical. Simulated by making the target
    /// directory read-only, so the atomic writer cannot create its temp
    /// file and the export fails without touching the original.
    #[test]
    fn failed_export_leaves_prior_file_intact() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("out.json");
        std::fs::write(&path, b"ORIGINAL GOOD CONTENT")?;

        // Read-only directory: the atomic writer's temp-file creation
        // (needs directory write permission) fails, but the pre-existing
        // file stays openable/untouched.
        let mut perms = std::fs::metadata(dir.path())?.permissions();
        perms.set_mode(0o500);
        std::fs::set_permissions(dir.path(), perms.clone())?;

        let app = app_with_dialogs()?;
        let msg = save_to_json_path(&app, path.to_str().ok_or("to_str() returned None")?);

        // Restore write permission before asserting so the tempdir can be
        // cleaned up even if an assertion below panics.
        perms.set_mode(0o700);
        std::fs::set_permissions(dir.path(), perms)?;

        assert!(
            msg.starts_with("Save failed"),
            "a failing export must report failure, got: {msg}"
        );
        assert_eq!(
            std::fs::read(&path)?,
            b"ORIGINAL GOOD CONTENT",
            "a failed export must leave the prior good file untouched"
        );
        Ok(())
    }

    // ── Empty-store paths ────────────────────────────────────────────

    /// Message-based exports on an empty store report "No messages".
    #[test]
    fn empty_store_messages() -> Result<(), TestError> {
        let app = App::new_test();
        assert_eq!(
            save_to_pcap_path(&app, "/tmp/x.pcap", false),
            "No messages to save"
        );
        assert_eq!(save_to_txt_path(&app, "/tmp/x.txt"), "No messages to save");
        assert_eq!(
            save_to_mermaid_path(&app, "/tmp/x.html"),
            "No messages to export"
        );
        Ok(())
    }

    /// Dialog-based exports on an empty store report "No dialogs".
    #[test]
    fn empty_store_dialogs() -> Result<(), TestError> {
        let app = App::new_test();
        assert_eq!(save_to_json_path(&app, "/tmp/x.json"), "No dialogs to save");
        assert_eq!(
            save_to_ndjson_path(&app, "/tmp/x.ndjson"),
            "No dialogs to save"
        );
        assert_eq!(save_to_csv_path(&app, "/tmp/x.csv"), "No dialogs to save");
        assert_eq!(
            save_to_markdown_path(&app, "/tmp/x.md"),
            "No dialogs to save"
        );
        assert_eq!(save_to_sipp_path(&app, "/tmp/x.xml"), "No dialog to export");
        Ok(())
    }

    /// RTP/WAV exports with no captured streams report "No RTP streams".
    #[test]
    fn empty_store_rtp_and_wav() -> Result<(), TestError> {
        let app = App::new_test();
        assert_eq!(
            save_to_rtp_json_path(&app, "/tmp/x.json"),
            "No RTP streams captured",
            "the WAV save's message, from the one scope rule"
        );
        // No call flow + no selected dialog -> "No RTP streams captured"
        let msg = save_to_wav_path(&app, "/tmp/x.wav");
        assert!(msg.contains("No RTP streams"), "got: {msg}");
        Ok(())
    }

    /// Under a sort that reorders the call list, the WAV export must target
    /// the DISPLAYED selected dialog, not the dialog at the same index in raw
    /// store order.
    #[test]
    fn wav_export_follows_displayed_selection_not_store_order() -> Result<(), TestError> {
        // Store order: call-1, call-2. Default selection is row 0.
        let mut app = app_with_dialogs()?;
        add_rtp_stream(&app)?;
        // Associate the one stream with call-2 (its media endpoint is
        // 10.0.0.2:30000, matching add_rtp_stream's destination).
        app.stream_store
            .write()
            .link_to_dialog(addr_b(), 30000, "call-2@test");

        // Descending sort by index reverses the display to [call-2, call-1],
        // so displayed row 0 is call-2 — the dialog that HAS the stream.
        app.call_list
            .set_sort(crate::tui::call_list::SortColumn::Index);
        assert!(
            !app.call_list.sort_ascending(),
            "sort should now be descending"
        );

        let msg = save_to_wav_path(
            &app,
            tmp_path("out.wav")?
                .to_str()
                .ok_or("to_str() returned None")?,
        );
        // Fixed: selects displayed row 0 = call-2 (has a stream) → export runs.
        // Buggy: selects raw row 0 = call-1 (no stream) → "No RTP streams...".
        assert!(
            !msg.contains("No RTP streams"),
            "WAV export must target the displayed selection (call-2, which has \
             a stream), not raw store order; got: {msg}"
        );
        Ok(())
    }

    // ── Error paths: unwritable destinations ─────────────────────────

    /// A path whose parent directory does not exist forces std::fs::write
    /// (and the pcap writer) to fail.
    const BAD_PATH: &str = "/nonexistent_dir_xyz/sub/out";

    /// A pcap save the writer cannot create names the OS error, not only the
    /// writer's "Failed to create output file" context. The TUI saves after
    /// the privilege drop, so this is the report an operator saving into a
    /// root-only directory reads.
    #[test]
    fn pcap_save_failure_names_the_os_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        for pcapng in [false, true] {
            let msg = save_to_pcap_path(&app, BAD_PATH, pcapng);
            assert!(msg.starts_with("Save failed"), "got: {msg}");
            assert!(msg.contains(BAD_PATH), "got: {msg}");
            assert!(msg.contains("No such file or directory"), "got: {msg}");
        }
        Ok(())
    }

    /// The WAV export wraps its write the same way, and dropped the cause the
    /// same way.
    #[test]
    fn wav_save_failure_names_the_os_error() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        add_rtp_stream(&app)?;
        app.stream_store
            .write()
            .link_to_dialog(addr_b(), 30000, "call-2@test");
        app.call_list
            .set_sort(crate::tui::call_list::SortColumn::Index);
        let msg = save_to_wav_path(&app, BAD_PATH);
        assert!(msg.starts_with("WAV export failed"), "got: {msg}");
        assert!(msg.contains("No such file or directory"), "got: {msg}");
        Ok(())
    }

    /// txt save into a missing directory surfaces "Save failed".
    #[test]
    fn txt_write_failure_surfaces_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let msg = save_to_txt_path(&app, BAD_PATH);
        assert!(msg.starts_with("Save failed"), "got: {msg}");
        Ok(())
    }

    /// JSON save into a missing directory surfaces "Save failed".
    #[test]
    fn json_write_failure_surfaces_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let msg = save_to_json_path(&app, BAD_PATH);
        assert!(msg.starts_with("Save failed"), "got: {msg}");
        Ok(())
    }

    /// NDJSON save into a missing directory surfaces "Save failed".
    #[test]
    fn ndjson_write_failure_surfaces_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let msg = save_to_ndjson_path(&app, BAD_PATH);
        assert!(msg.starts_with("Save failed"), "got: {msg}");
        Ok(())
    }

    /// CSV save into a missing directory surfaces "Save failed".
    #[test]
    fn csv_write_failure_surfaces_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let msg = save_to_csv_path(&app, BAD_PATH);
        assert!(msg.starts_with("Save failed"), "got: {msg}");
        Ok(())
    }

    /// Markdown save into a missing directory surfaces "Save failed".
    #[test]
    fn markdown_write_failure_surfaces_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let msg = save_to_markdown_path(&app, BAD_PATH);
        assert!(msg.starts_with("Save failed"), "got: {msg}");
        Ok(())
    }

    /// Mermaid save into a missing directory surfaces "Save failed".
    #[test]
    fn mermaid_write_failure_surfaces_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let msg = save_to_mermaid_path(&app, BAD_PATH);
        assert!(msg.starts_with("Save failed"), "got: {msg}");
        Ok(())
    }

    /// SIPp save into a missing directory surfaces "Save failed".
    #[test]
    fn sipp_write_failure_surfaces_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let msg = save_to_sipp_path(&app, BAD_PATH);
        assert!(msg.starts_with("Save failed"), "got: {msg}");
        Ok(())
    }

    /// pcap save into a missing directory surfaces a save or write error.
    #[test]
    fn pcap_write_failure_surfaces_error() -> Result<(), TestError> {
        let app = app_with_dialogs()?;
        let msg = save_to_pcap_path(&app, BAD_PATH, false);
        assert!(
            msg.starts_with("Save failed") || msg.starts_with("Write error"),
            "got: {msg}"
        );
        Ok(())
    }

    /// RTP JSON save into a missing directory surfaces "Save failed".
    #[test]
    fn rtp_json_write_failure_surfaces_error() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        add_rtp_stream(&app)?;
        show_the_added_stream(&mut app);
        let msg = save_to_rtp_json_path(&app, BAD_PATH);
        assert!(msg.starts_with("Save failed"), "got: {msg}");
        Ok(())
    }

    // ── Pure helpers ─────────────────────────────────────────────────

    /// csv_escape leaves plain text alone and quote-wraps commas,
    /// embedded quotes (doubled), and newlines.
    #[test]
    fn csv_escape_quotes_special_chars() -> Result<(), TestError> {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("he said \"hi\""), "\"he said \"\"hi\"\"\"");
        assert_eq!(csv_escape("line\nbreak"), "\"line\nbreak\"");
        Ok(())
    }

    /// Dialog states map to their expected export display strings.
    #[test]
    fn format_dialog_state_maps_variants() -> Result<(), TestError> {
        use crate::sip::dialog::DialogState;
        assert_eq!(format_dialog_state(&DialogState::InCall), "InCall");
        assert_eq!(format_dialog_state(&DialogState::Completed), "Completed");
        assert_eq!(format_dialog_state(&DialogState::Failed), "Failed");
        assert_eq!(format_dialog_state(&DialogState::Terminated), "Terminated");
        Ok(())
    }

    // ── The save dialog must not write over the capture on screen ────

    /// Saving to the path of the capture being read is refused, and the file
    /// is left byte-identical.
    ///
    /// The dialog takes a free-form path and the capture on screen is the
    /// obvious name to type; every writer here creates-or-truncates, so the
    /// only safe place to decide is before dispatch.
    #[test]
    fn save_over_the_capture_being_read_is_refused() -> Result<(), TestError> {
        use crate::tui::state::{PendingSave, SaveFormat};

        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let input = dir.path().join("incident.pcap");
        let original = b"pretend this is the only copy of an incident capture";
        std::fs::write(&input, original).map_err(|e| format!("stage input: {e:?}"))?;

        let mut app = app_with_dialogs()?;
        app.protect_input_file(&input);
        app.pending_save = Some(PendingSave {
            format: SaveFormat::Pcap,
            path: input.to_string_lossy().into_owned(),
        });
        app.run_pending_save();

        let status = app.status_error.clone().unwrap_or_default();
        assert!(
            status.contains("would overwrite"),
            "the save must be refused with a reason; got: {status}"
        );
        assert_eq!(
            std::fs::read(&input).map_err(|e| format!("input still exists: {e:?}"))?,
            original,
            "the capture being read was written over"
        );
        Ok(())
    }

    /// A save to any other path still runs — the guard must not break saving.
    #[test]
    fn save_to_a_different_path_still_works() -> Result<(), TestError> {
        use crate::tui::state::{PendingSave, SaveFormat};

        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let input = dir.path().join("incident.pcap");
        std::fs::write(&input, b"input").map_err(|e| format!("stage input: {e:?}"))?;
        let out = dir.path().join("export.pcap");

        let mut app = app_with_dialogs()?;
        app.protect_input_file(&input);
        app.pending_save = Some(PendingSave {
            format: SaveFormat::Pcap,
            path: out.to_string_lossy().into_owned(),
        });
        app.run_pending_save();

        let status = app.status_error.clone().unwrap_or_default();
        assert!(status.contains("Saved"), "got: {status}");
        assert!(out.is_file(), "the legitimate export was not written");
        Ok(())
    }

    /// Every message shape the eleven exporters above document is classified
    /// the way the action trail needs it.
    ///
    /// The strings are quoted from those functions' own `# Returns` sections
    /// rather than invented here, because that is what makes this a check on
    /// the classifier and not a restatement of it. An exporter that changes
    /// its wording without changing this file is the drift the test is for --
    /// and the two success shapes are deliberately worded differently
    /// ("Saved…", "Exported…"), which is why the rule keys on failure markers
    /// instead of a success whitelist.
    #[test]
    fn every_documented_exporter_message_is_classified_correctly() -> Result<(), TestError> {
        for ok in [
            "Saved 12 packets (pcap) to /tmp/a.pcap",
            "Saved 7 messages (txt) to /tmp/a.txt",
            "Saved Mermaid diagram (7 messages) to /tmp/a.html",
            "Saved 1 dialogs (JSON) to /tmp/a.json",
            "Saved SIPp scenario (7 messages) to /tmp/a.xml",
            "Exported 4.3s of PCMU audio (215 frames, PCMU/8000Hz) to /tmp/a.wav",
        ] {
            assert_eq!(
                export_outcome(ok),
                "ok",
                "a completed export read as a failure: {ok:?}"
            );
        }
        for bad in [
            "Save failed: Permission denied (os error 13)",
            "JSON serialization failed: something",
            "WAV export failed: no codec",
            "Write error after 3 packets: No space left on device",
            "No messages to save",
            "No dialogs to save",
            "No messages to export",
            "No dialog to export",
            "No RTP streams captured",
            "No RTP streams associated with this dialog",
        ] {
            assert_eq!(
                export_outcome(bad),
                "failed",
                "an export that did not happen read as one that did: {bad:?}"
            );
        }
        Ok(())
    }
}

/// Which streams a TUI WAV save carries (#969).
#[cfg(test)]
#[path = "save_wav_tests.rs"]
mod wav_selection_tests;

/// Which streams a TUI RTP JSON save carries: the WAV save's rule.
#[cfg(test)]
#[path = "save_rtp_json_tests.rs"]
mod rtp_json_selection_tests;
