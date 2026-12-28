// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The file-open dialog: directory browsing, manual path entry and
//! pcap loading.

use crate::tui::{
    App, Arc, CallListState, DialogStore, FileEntry, KeyCode, KeyEvent, PathBuf, PcapLoadOutcome,
    PcapLoadProgress, PendingSwap, Popup, Result, RwLock, StatusMessage, StreamListState,
    StreamStore, View,
};

/// Open the file-open dialog, seeding it with a directory listing rooted at
/// the last-browsed directory (or the current working directory on first use).
///
/// # Side effects
/// Resets the dialog's filter, manual-path buffer, and cursor, rebuilds
/// the directory listing from the filesystem via `refresh_file_entries`,
/// and sets `app.active_popup` to the file-open dialog.
pub(in crate::tui) fn open_file_dialog(app: &mut App) {
    if !app.file_open.dir.is_dir() {
        app.file_open.dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    }
    app.file_open.filter.clear();
    app.file_open.manual_mode = false;
    app.file_open.path.clear();
    app.file_open.cursor = 0;
    refresh_file_entries(app);
    app.active_popup = Some(Popup::FileOpenDialog);
}

/// True if `name` is a capture file the browser should list: a bare
/// pcap/pcapng/cap file, a gzip-compressed one (`*.pcap.gz`, `*.cap.gz`…), an
/// archive of captures (`*.tar`, `*.tgz`, `*.tar.gz`), or a stored vCon
/// container (`*.vcon.json`, `*.vcon.json.gz`).
///
/// The loader opens all of these — an archive as the set of captures it holds
/// — so hiding any of them here would let the browser refuse files the loader
/// can actually read. One rule, shared with MCP `list_captures` and
/// `find_in_captures`: [`crate::capture::archive::listed_kind`].
/// Case-insensitive.
pub(in crate::tui) fn is_browsable_capture(name: &str) -> bool {
    crate::capture::archive::listed_kind(name).is_some()
}

/// Rebuild `app.file_open.entries` from the current `app.file_open.dir`,
/// applying the name filter and sorting dirs-first / alphabetical.
///
/// # Side effects
/// Reads the directory from the filesystem. On failure sets
/// `app.file_open.error` (with a privilege-drop hint for permission
/// errors) and lists only `..`, the way out; on success clears the error,
/// replaces the entries (`..` first, hidden files skipped unless the
/// filter starts with a dot, non-capture files skipped), and clamps
/// `app.file_open.selected` to the new length.
pub(in crate::tui) fn refresh_file_entries(app: &mut App) {
    let mut entries: Vec<FileEntry> = Vec::new();

    if let Some(parent) = app.file_open.dir.parent() {
        entries.push(FileEntry {
            name: "..".to_string(),
            path: parent.to_path_buf(),
            is_dir: true,
        });
    }

    match std::fs::read_dir(&app.file_open.dir) {
        Err(e) => {
            // Surface the failure instead of showing a blank list. The most
            // common cause is running under sudo: the capture process drops
            // privileges to an unprivileged user that can't read the (0700)
            // home directory.
            let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
                " — the capture process dropped privileges to an unprivileged \
                 user; run sipnab without sudo to browse your own files"
            } else {
                ""
            };
            app.file_open.error = Some(format!(
                "Cannot read {}: {}{}",
                app.file_open.dir.display(),
                e,
                hint
            ));
        }
        Ok(read_dir) => {
            app.file_open.error = None;
            let filter_lc = app.file_open.filter.to_lowercase();
            for entry in read_dir.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') && !filter_lc.starts_with('.') {
                    continue;
                }
                let is_dir = match entry.file_type() {
                    // `file_type()` does not follow symlinks, so a symlinked
                    // directory reports `is_dir() == false`. Resolve via
                    // `metadata()` (which does follow) so directory symlinks
                    // still appear in the browser. Broken or unreadable links
                    // fall through as non-directories.
                    Ok(ft) if ft.is_symlink() => std::fs::metadata(entry.path())
                        .map(|m| m.is_dir())
                        .unwrap_or(false),
                    Ok(ft) => ft.is_dir(),
                    Err(_) => false,
                };

                if !is_dir && !is_browsable_capture(&name) {
                    continue;
                }

                if !filter_lc.is_empty() && !name.to_lowercase().contains(&filter_lc) {
                    continue;
                }

                entries.push(FileEntry {
                    name,
                    path: entry.path(),
                    is_dir,
                });
            }
        }
    }

    crate::sort::sort_by_dyn(
        &mut entries,
        &mut |a, b| match (a.name.as_str(), b.name.as_str()) {
            ("..", _) => std::cmp::Ordering::Less,
            (_, "..") => std::cmp::Ordering::Greater,
            _ => match (a.is_dir, b.is_dir) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            },
        },
    );

    app.file_open.entries = entries;
    if app.file_open.selected >= app.file_open.entries.len() {
        app.file_open.selected = app.file_open.entries.len().saturating_sub(1);
    }
}

/// Handle keys in the file-open dialog popup (browser mode).
///
/// # Arguments
/// * `app` - the application state to mutate.
/// * `key` - the key event, matched directly (this popup has no keymap
///   bindings). Routed to `handle_file_open_manual_key` while manual-path
///   mode is active.
///
/// # Side effects
/// Esc closes the popup. Tab switches to manual-path mode (seeding the
/// path with the browsed directory). Navigation keys move
/// `app.file_open.selected`. Enter descends into a directory (refreshing
/// the listing) or starts loading the selected capture via
/// `begin_pcap_load` and closes the popup. Typed characters extend the
/// name filter; Backspace trims the filter or ascends to the parent
/// directory — both refresh the listing from the filesystem.
pub(in crate::tui) fn handle_file_open_popup_key(app: &mut App, key: KeyEvent) {
    if app.file_open.manual_mode {
        handle_file_open_manual_key(app, key);
        return;
    }

    match key.code {
        KeyCode::Esc => {
            app.active_popup = None;
        }
        KeyCode::Tab => {
            app.file_open.manual_mode = true;
            if app.file_open.path.is_empty() {
                app.file_open.path = app.file_open.dir.to_string_lossy().into_owned();
                if !app.file_open.path.ends_with(std::path::MAIN_SEPARATOR) {
                    app.file_open.path.push(std::path::MAIN_SEPARATOR);
                }
            }
            app.file_open.cursor = app.file_open.path.len();
        }
        KeyCode::Up => {
            if app.file_open.selected > 0 {
                app.file_open.selected -= 1;
            }
        }
        KeyCode::Down => {
            if app.file_open.selected + 1 < app.file_open.entries.len() {
                app.file_open.selected += 1;
            }
        }
        KeyCode::PageUp => {
            app.file_open.selected = app.file_open.selected.saturating_sub(10);
        }
        KeyCode::PageDown => {
            app.file_open.selected =
                (app.file_open.selected + 10).min(app.file_open.entries.len().saturating_sub(1));
        }
        KeyCode::Home => app.file_open.selected = 0,
        KeyCode::End => {
            app.file_open.selected = app.file_open.entries.len().saturating_sub(1);
        }
        KeyCode::Enter => {
            let entry = match app.file_open.entries.get(app.file_open.selected).cloned() {
                Some(e) => e,
                None => return,
            };
            if entry.is_dir {
                app.file_open.dir = entry.path;
                app.file_open.filter.clear();
                app.file_open.selected = 0;
                refresh_file_entries(app);
            } else {
                let path = entry.path.to_string_lossy().into_owned();
                // Closed first: the load may open the unsaved-notes question
                // in its place.
                app.active_popup = None;
                begin_pcap_load(app, &path, None);
            }
        }
        KeyCode::Backspace => {
            if !app.file_open.filter.is_empty() {
                app.file_open.filter.pop();
                app.file_open.selected = 0;
                refresh_file_entries(app);
            } else if let Some(parent) = app.file_open.dir.parent() {
                app.file_open.dir = parent.to_path_buf();
                app.file_open.selected = 0;
                refresh_file_entries(app);
            }
        }
        KeyCode::Char(c) => {
            app.file_open.filter.push(c);
            app.file_open.selected = 0;
            refresh_file_entries(app);
        }
        _ => {}
    }
}

/// Manual-path edit mode within the file-open dialog.
/// Tab toggles back to browser mode; Enter loads the typed path.
///
/// # Arguments
/// * `app` - the application state to mutate.
/// * `key` - the key event, matched directly.
///
/// # Side effects
/// Esc closes the popup. Enter expands a leading `~`, starts the load
/// via `begin_pcap_load` (or reports an empty path on the status line),
/// and closes the popup. The remaining keys edit `app.file_open.path`
/// and move `app.file_open.cursor` on char boundaries.
pub(in crate::tui) fn handle_file_open_manual_key(app: &mut App, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            app.active_popup = None;
        }
        KeyCode::Tab => {
            app.file_open.manual_mode = false;
        }
        KeyCode::Enter => {
            let path = expand_tilde(&app.file_open.path);
            if path.is_empty() {
                app.set_status_error("No file path specified");
                app.active_popup = None;
                return;
            }
            // Closed first, as in the browser: the load may ask about notes.
            app.active_popup = None;
            begin_pcap_load(app, &path, None);
        }
        KeyCode::Backspace => {
            if app.file_open.cursor > 0 {
                let prev = app.file_open.path[..app.file_open.cursor]
                    .char_indices()
                    .next_back()
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                app.file_open.path.remove(prev);
                app.file_open.cursor = prev;
            }
        }
        KeyCode::Delete => {
            // Remove the whole char at the cursor (the cursor is kept on a
            // char boundary), leaving the cursor put — the forward-delete
            // counterpart to Backspace, matching the filter dialog.
            if app.file_open.cursor < app.file_open.path.len() {
                app.file_open.path.remove(app.file_open.cursor);
            }
        }
        KeyCode::Left => {
            if app.file_open.cursor > 0 {
                app.file_open.cursor = app.file_open.path[..app.file_open.cursor]
                    .char_indices()
                    .next_back()
                    .map(|(i, _)| i)
                    .unwrap_or(0);
            }
        }
        KeyCode::Right => {
            if app.file_open.cursor < app.file_open.path.len() {
                app.file_open.cursor = app.file_open.path[app.file_open.cursor..]
                    .char_indices()
                    .nth(1)
                    .map(|(i, _)| app.file_open.cursor + i)
                    .unwrap_or(app.file_open.path.len());
            }
        }
        KeyCode::Home => {
            app.file_open.cursor = 0;
        }
        KeyCode::End => {
            app.file_open.cursor = app.file_open.path.len();
        }
        KeyCode::Char(c) => {
            app.file_open.path.insert(app.file_open.cursor, c);
            app.file_open.cursor += c.len_utf8();
        }
        _ => {}
    }
}

/// Expand a leading `~` to the user's home directory (`$HOME`); paths
/// without a leading `~`, or with no `HOME` set, are returned unchanged.
pub(in crate::tui) fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix('~')
        && let Ok(home) = std::env::var("HOME")
    {
        return format!("{home}{rest}");
    }
    path.to_string()
}

/// Reset stores and per-capture TUI state before (re)loading a pcap,
/// preserving column-visibility preferences.
///
/// # Side effects
/// Clears the dialog and stream stores (write locks), rebuilds the call
/// and stream list states, drops the active filter, resets the call-flow
/// selection/scroll/fold/mark state, and returns to the call list view.
fn reset_for_load(app: &mut App) {
    // The containers the previous file was rebuilt from belong to the stores
    // being cleared.
    crate::capture::vcon_input::reset_read_report();
    {
        let mut ds = app.dialog_store.write();
        ds.clear();
    }
    {
        let mut ss = app.stream_store.write();
        ss.clear();
    }
    let saved_columns = app.call_list.visible_columns;
    app.call_list = CallListState::new();
    app.call_list.visible_columns = saved_columns;
    app.stream_list = StreamListState::new();
    app.forget_stream_list_scope();
    app.active_filter = None;
    app.active_filter_text.clear();
    // Drop the time-window half of the filter too. Leaving it set hid the new
    // capture's dialogs outside a window that belonged to the previous file,
    // with the status bar (which shows only `active_filter_text`) reporting no
    // filter at all. The swap is recorded separately, so this nulls the bounds
    // directly rather than through `clear_active_filter`.
    app.active_time_after = None;
    app.active_time_before = None;
    app.flow.selected = 0;
    app.flow.scroll = 0;
    app.flow.cached_msg_count = 0;
    app.flow.cached_rtp_bar_indices.clear();
    app.flow.fold_expanded.clear();
    app.flow.mark_index = None;
    app.current_view = View::CallList;
}

/// Parse `path` into the shared stores and build the load outcome. Runs on
/// a worker thread (the stores are the same `Arc<RwLock>`s live capture
/// writes through, so the UI renders the data progressively); the unit
/// tests call it inline.
///
/// Routes every packet through the shared `crate::pipeline::classify_packet`
/// core — the same router as live capture — so RTP-only pcaps populate the
/// stream store for playback and WAV export, and WebSocket-wrapped SIP is
/// unwrapped.
///
/// # Arguments
/// * `path` - the capture file to read (gzip handled transparently).
/// * `dialog_store` / `stream_store` - shared stores the parsed SIP/RTP/
///   RTCP data is written into under brief per-packet write locks.
/// * `progress` - live packet counter the UI polls while the load runs.
///
/// # Returns
/// A `PcapLoadOutcome` carrying the status-line message, the SIP message
/// count, the "Offline (file)" capture-mode label, and any embedded
/// pcapng Name Resolution Block names.
fn run_pcap_load(
    path: &std::path::Path,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    progress: &PcapLoadProgress,
    bpf_filter: Option<&str>,
    options: &crate::pipeline::PipelineOptions,
) -> PcapLoadOutcome {
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&progress.filename)
        .to_string();
    let capture_mode = format!("Offline ({filename})");
    let failed = |message: String| PcapLoadOutcome {
        // A named archive of which nothing opened fails the load, and its
        // message names each locked member by the shared reason code.
        archive_passwords: (message.contains("encrypted_no_password")
            || message.contains("encrypted_wrong_password"))
        .then(|| (filename.clone(), 0, 1)),
        message,
        failed: true,
        sip_count: 0,
        capture_mode: capture_mode.clone(),
        file_names: Vec::new(),
        rescanned: bpf_filter.is_some(),
    };

    // An archive is loaded as the set of captures it holds, resolved exactly
    // as `-I` resolves it, and read member by member into the same stores.
    // The set owns the extracted members and deletes them when it drops.
    let set = if crate::capture::archive::holds_members(path) {
        match crate::capture::input_set::resolve_set(
            &[path.display().to_string()],
            &crate::capture::input_set::ResolveOptions::default(),
        ) {
            Ok(set) => Some(set),
            Err(e) => return failed(format!("Failed to open: {e:#}")),
        }
    } else {
        None
    };
    let members: Vec<std::path::PathBuf> = match &set {
        Some(set) => set.paths(),
        None => vec![path.to_path_buf()],
    };

    let mut totals = LoadTotals {
        rtp_heuristic: crate::rtp::heuristic::RtpHeuristic::new(),
        ..LoadTotals::default()
    };
    for member in &members {
        if let Err(message) = load_one_capture(
            member,
            dialog_store,
            stream_store,
            progress,
            bpf_filter,
            options,
            &mut totals,
        ) {
            return failed(message);
        }
    }

    let stream_count = stream_store.read().len();
    let rtcp_suffix = if totals.rtcp > 0 {
        format!(", {} RTCP", totals.rtcp)
    } else {
        String::new()
    };
    let names_suffix = if !totals.file_names.is_empty() {
        format!(
            ", {}",
            crate::tui::count_noun(totals.file_names.len(), "name", "names")
        )
    } else {
        String::new()
    };
    let key_log_note = if totals.embedded_key_logs > 0 {
        format!(
            " \u{26a0} file contains {}",
            crate::tui::count_noun(
                totals.embedded_key_logs,
                "embedded decryption secret",
                "embedded decryption secrets"
            )
        )
    } else {
        String::new()
    };
    // For an archive, say how much of it was read: a member left out is
    // named in the log, and the status line is where the operator looks.
    let archive_suffix = match &set {
        Some(set) => {
            let not_read = set.members_not_read() + totals.members_not_read;
            let mut text = format!(
                "; {} from the archive",
                crate::tui::count_noun(totals.captures_read, "capture", "captures")
            );
            if not_read > 0 {
                text.push_str(&format!(
                    ", {} not read",
                    crate::tui::count_noun(not_read, "member", "members")
                ));
            }
            if set.incomplete() {
                text.push_str(", archive cut short");
            }
            if set.members_locked() > 0 {
                text.push_str(&format!(
                    ", {} locked member(s) skipped",
                    set.members_locked()
                ));
            }
            if set.uses_zipcrypto() {
                text.push_str(" \u{26a0} ZipCrypto, which protects nothing");
            }
            text
        }
        None => String::new(),
    };
    // The status line is where an operator looks first, so it says the
    // dialogs came from stored containers and carry no media.
    let vcon_note = if totals.vcon_containers > 0 {
        format!(
            "; rebuilt from {}, no media",
            crate::tui::count_noun(
                totals.vcon_containers,
                "stored vCon container",
                "stored vCon containers"
            )
        )
    } else {
        String::new()
    };
    PcapLoadOutcome {
        message: format!(
            "Loaded {} SIP, {} RTP{rtcp_suffix}{names_suffix} from {} packets across \
             {} ({filename}{archive_suffix}{vcon_note}){key_log_note}",
            totals.sip,
            totals.rtp,
            totals.packets,
            crate::tui::count_noun(stream_count, "stream", "streams")
        ),
        failed: false,
        sip_count: totals.sip,
        capture_mode,
        file_names: totals.file_names,
        rescanned: bpf_filter.is_some(),
        archive_passwords: set.as_ref().and_then(|s| {
            (s.members_decrypted() + s.members_locked() > 0).then(|| {
                (
                    path.display().to_string(),
                    s.members_decrypted(),
                    s.members_locked(),
                )
            })
        }),
    }
}

/// What a load has read so far, across every capture of an archive.
#[derive(Default)]
struct LoadTotals {
    /// Frames read.
    packets: u64,
    /// SIP messages applied.
    sip: u64,
    /// RTP packets applied.
    rtp: u64,
    /// RTCP packets applied.
    rtcp: u64,
    /// The RTP heuristic, carried across members as it would be across one
    /// file.
    rtp_heuristic: crate::rtp::heuristic::RtpHeuristic,
    /// Captures read.
    captures_read: usize,
    /// Captures skipped at read time (a filter that cannot apply to a link
    /// type sipnab does not decode).
    members_not_read: usize,
    /// Embedded pcapng names.
    file_names: Vec<(std::net::IpAddr, String)>,
    /// Embedded decryption secrets seen.
    embedded_key_logs: usize,
    /// Stored vCon containers read.
    vcon_containers: usize,
}

/// A container to load, and the run's settings it is read with.
struct ContainerSource<'a> {
    /// The container file.
    path: &'a std::path::Path,
    /// The re-scan's BPF filter, which a container cannot honor.
    bpf_filter: Option<&'a str>,
    /// The run's pipeline options.
    options: &'a crate::pipeline::PipelineOptions,
}

/// Read one stored vCon container into the stores, adding to `totals`, and
/// record it on the run's vCon record so the capture analysis names it.
///
/// # Errors
///
/// The status-line message when a filter is set (a BPF filter selects frames,
/// and a container holds none), this build cannot read a container, or the
/// container is unreadable or invalid.
fn load_one_container(
    source: &ContainerSource<'_>,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    progress: &PcapLoadProgress,
    totals: &mut LoadTotals,
) -> Result<(), String> {
    if source.bpf_filter.is_some() {
        return Err(
            "Filter rejected: a BPF filter selects captured frames, and a vCon container \
             holds rebuilt SIP messages"
                .to_string(),
        );
    }
    let rebuilt = crate::capture::vcon_input::read_file(source.path)
        .map_err(|e| format!("Failed to open: {e}"))?;
    #[cfg(feature = "vcon")]
    {
        let routed = crate::capture::vcon_input::into_stores(
            &rebuilt,
            source.options,
            dialog_store,
            stream_store,
        );
        totals.packets += routed;
        totals.sip += routed;
        progress
            .packets
            .store(totals.packets, std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(not(feature = "vcon"))]
    let _ = (dialog_store, stream_store, progress, source.options);
    totals.captures_read += 1;
    totals.vcon_containers += 1;
    crate::capture::vcon_input::record_read(rebuilt.provenance);
    Ok(())
}

/// Read one capture file into the stores, adding to `totals`.
///
/// # Errors
///
/// The status-line message when the file will not open or the filter will
/// not compile against it; the load stops there, as it always has.
fn load_one_capture(
    path: &std::path::Path,
    dialog_store: &Arc<RwLock<DialogStore>>,
    stream_store: &Arc<RwLock<StreamStore>>,
    progress: &PcapLoadProgress,
    bpf_filter: Option<&str>,
    options: &crate::pipeline::PipelineOptions,
    totals: &mut LoadTotals,
) -> Result<(), String> {
    // A stored vCon container: its messages are rebuilt and routed through
    // the shared applier, as `-I` reads one. See `crate::capture::vcon_input`.
    if crate::capture::vcon_input::is_container_file(path) {
        let source = ContainerSource {
            path,
            bpf_filter,
            options,
        };
        return load_one_container(&source, dialog_store, stream_store, progress, totals);
    }
    // Transparently handles gzip-compressed captures (libpcap cannot). The
    // guard owns any decompressed temp file and must outlive the read loop
    // below, so keep it bound for the rest of the function.
    let (mut cap, _gz_guard) = match crate::capture::file::open_offline(path) {
        Ok(opened) => opened,
        Err(e) => {
            return Err(format!("Failed to open: {e:#}"));
        }
    };

    // The BPF editor's re-scan hands a filter to apply as the file is re-read.
    // Validate-before-read: a filter that will not compile against this file's
    // link type returns the compiler's own message and leaves the stores as
    // `reset_for_load` left them (empty) rather than reading unfiltered — the
    // operator asked for a specific view of the file, not all of it.
    if let Some(bpf) = bpf_filter
        && let Err(e) = cap.filter(bpf, true)
    {
        // The rule both `-I` readers apply: a member sipnab could not decode
        // a frame of loses nothing by being skipped.
        if crate::capture::file::undecodable_filter_skip(path, cap.get_datalink().0, bpf, &e)
            .is_some()
        {
            totals.members_not_read += 1;
            return Ok(());
        }
        return Err(format!("Filter rejected: {e}"));
    }

    let link_type = cap.get_datalink().0;
    totals.captures_read += 1;

    while let Ok(pkt) = cap.next_packet() {
        totals.packets += 1;
        progress
            .packets
            .store(totals.packets, std::sync::atomic::Ordering::Relaxed);

        // Route through the shared, hardened converter: an out-of-range or
        // unrepresentable tv_usec (crafted or nanosecond-precision capture)
        // is rejected, counted, and warned rather than overflowing u32 here.
        let ts = crate::capture::file::pcap_ts_to_chrono(pkt.header.ts);

        let capture_pkt = crate::capture::Packet::new(
            ts,
            pkt.data.to_vec(),
            pkt.header.caplen as usize,
            pkt.header.len as usize,
            None,
            link_type,
        );

        // Count the frames this path cannot read, and the ones the capture
        // cut short, exactly as the batch path does. Opening a capture in the
        // TUI is the same question as running it headless, so "sipnab could
        // not decode any of this" must not be a fact only the headless run
        // gets told.
        let Ok(parsed) = crate::capture::decode_captured_frame(&capture_pkt) else {
            continue;
        };
        if parsed.payload.is_empty() {
            continue;
        }
        // `--hep-parse`, by the rule the capture thread applies.
        let Some(parsed) = crate::pipeline::apply_hep_parse(&parsed, options.hep_parse) else {
            continue;
        };

        crate::capture::note_unkeyed_tls(&parsed);

        // Classify via the shared pipeline core, then apply to the app
        // stores (brief per-store write locks, as in live capture).
        let mut decrypt = crate::pipeline::MediaDecrypt::default();
        let crate::pipeline::ClassifiedPacket { action, sdp } =
            crate::pipeline::classify_packet_read(
                &parsed,
                &mut totals.rtp_heuristic,
                options,
                &mut decrypt,
            );
        match action {
            crate::pipeline::PacketAction::None => {}
            crate::pipeline::PacketAction::Sip { msg, sdp_links } => {
                let reused = dialog_store.write().process_message_of_call(*msg, &sdp);
                totals.sip += 1;
                if !sdp_links.is_empty() {
                    let mut ss = stream_store.write();
                    // As on the batch and `--cores` routers: opening a file in
                    // the TUI must reach the same endpoint provenance a batch
                    // run over the same file reaches.
                    let provenance = crate::rtp::stream_store::SdpProvenance::observed(
                        parsed.input_origin,
                        parsed.timestamp,
                    );
                    crate::pipeline::link_sdp(&mut ss, reused.as_deref(), &sdp_links, provenance);
                }
            }
            crate::pipeline::PacketAction::ThMapping(event) => {
                dialog_store
                    .write()
                    .apply_th_mapping(event, parsed.timestamp);
            }
            crate::pipeline::PacketAction::RelayControl(message) => {
                if message.carries_anything() {
                    crate::pipeline::apply_engine_sighting(
                        &mut dialog_store.write(),
                        &message,
                        parsed.frame,
                    );
                    // Read off the wire: unauthenticated, and the relay this run watches.
                    crate::pipeline::apply_relay_control(
                        &mut stream_store.write(),
                        &message,
                        parsed.input_origin,
                        parsed.timestamp,
                    );
                }
            }
            crate::pipeline::PacketAction::Rtcp(rtcp_packets) => {
                stream_store
                    .write()
                    .process_rtcp(&rtcp_packets, parsed.timestamp, parsed.frame);
                totals.rtcp += rtcp_packets.len() as u64;
            }
            crate::pipeline::PacketAction::Rtp { hdr, .. } => {
                // No decryption keys on the file-open path, so there is never
                // a substituted plaintext payload.
                stream_store
                    .write()
                    .process_rtp(&parsed, &hdr, parsed.timestamp);
                totals.rtp += 1;
            }
        }
    }

    // Read pcapng metadata blocks that the libpcap reader ignores: embedded
    // Name Resolution Block names (applied to the resolver on the UI thread)
    // and any Decryption Secrets Block so the operator is alerted the file
    // carries keys.
    if let Ok(meta) = crate::capture::pcapng_meta::read_pcapng_metadata(path) {
        totals.file_names.extend(meta.names);
        totals.embedded_key_logs += meta.key_log_blocks;
    }
    Ok(())
}

/// Apply a finished load's outcome to the app: capture-mode label, embedded
/// names into the resolver, and the RTP-only jump to the stream list.
///
/// # Side effects
/// Sets the capture-mode label and marks data updated. Loads embedded
/// file names into the resolver, flipping `app.name_mode` on when names
/// arrived while it was `Off`. When the capture had no SIP but has RTP
/// streams, switches `app.current_view` to the stream list.
fn apply_load_outcome(app: &mut App, outcome: PcapLoadOutcome) {
    // What the archive's passwords came to, on the action trail by archive
    // name and count: never a password, never its length.
    if let Some((archive, decrypted, locked)) = &outcome.archive_passwords {
        if *decrypted > 0 {
            app.record_action("archive_password_accepted", archive, "", "ok", "");
        }
        if *locked > 0 {
            app.record_action(
                "archive_locked_members_skipped",
                archive,
                "",
                "skipped",
                &format!("{locked} locked member(s)"),
            );
        }
    }
    app.set_capture_mode(outcome.capture_mode);
    // The label now reads `Offline (...)`. The BPF slot's filter belongs to
    // the live capture still running behind this when there is one, or to
    // this file when the load was a `B` re-scan. Unmarked, the two rows read
    // as one statement about one source (#190).
    app.note_bpf_source_after_load(outcome.rescanned);
    app.mark_data_updated();

    if !outcome.file_names.is_empty() {
        let names_loaded = app.resolver.load_file_names(outcome.file_names);
        if names_loaded > 0 && app.name_mode == crate::names::NameMode::Off {
            app.name_mode = crate::names::NameMode::Names;
        }
    }

    // If the pcap had no SIP but did have RTP streams, jump straight to the
    // stream list so playback / WAV export are immediately reachable.
    let stream_count = app.stream_store.read().len();
    if outcome.sip_count == 0 && stream_count > 0 {
        app.open_stream_list_unscoped();
    }
}

/// Start loading a pcap on a background worker so the event loop keeps
/// running — parsing a large capture on the UI thread froze the TUI for the
/// whole load. Progress and the final result are applied by
/// `poll_pcap_load` each tick.
///
/// # Arguments
/// * `app` - the application state to mutate.
/// * `path_str` - the capture file path.
///
/// # Side effects
/// Refuses (status line only) when a load is already in flight or the
/// file does not exist. Otherwise resets the stores/TUI state via
/// `reset_for_load`, spawns the "pcap-load" worker thread writing into
/// the shared stores, stores the progress handle in `app.pcap_load`, and
/// paints a "Loading…" status. A failed thread spawn is reported on the
/// status line.
pub(in crate::tui) fn begin_pcap_load(app: &mut App, path_str: &str, bpf_filter: Option<&str>) {
    // Operator notes are about frames of the capture on screen. Opening a
    // different one drops them, so notes not saved to a notes file stop the
    // swap and ask. A re-scan of the same file keeps them and does not ask.
    if app.notes.is_unsaved() && !is_the_capture_on_screen(app, path_str) {
        app.pending_swap = Some(PendingSwap {
            path: path_str.to_string(),
            filter: bpf_filter.map(str::to_string),
        });
        app.active_popup = Some(Popup::UnsavedNotes);
        return;
    }
    begin_pcap_load_confirmed(app, path_str, bpf_filter);
}

/// Whether `path_str` names the capture the session is showing.
fn is_the_capture_on_screen(app: &App, path_str: &str) -> bool {
    app.rescan_path.as_deref() == Some(std::path::Path::new(path_str))
}

/// [`begin_pcap_load`] once any question about unsaved notes is answered.
///
/// # Side effects
/// As [`begin_pcap_load`], and a different capture drops the session's notes
/// and its notes-file default, which belonged to the capture that is gone: a
/// later save to the old `--notes` file would otherwise overwrite it with
/// notes about another capture.
pub(in crate::tui) fn begin_pcap_load_confirmed(
    app: &mut App,
    path_str: &str,
    bpf_filter: Option<&str>,
) {
    // Read before `rescan_path` is re-pointed at the file being opened.
    let other_capture = !is_the_capture_on_screen(app, path_str);
    if app.pcap_load.is_some() {
        let msg = "A pcap load is already in progress".to_string();
        app.set_status_error(msg.clone());
        app.record_action("capture_swapped", path_str, "", "refused", &msg);
        return;
    }
    let path = std::path::Path::new(path_str);
    if !path.exists() {
        let msg = format!("File not found: {path_str}");
        app.set_status_error(msg.clone());
        app.record_action("capture_swapped", path_str, "", "failed", &msg);
        return;
    }
    // Same reason as `load_pcap_file`: this file is now an input.
    app.protect_input_file(path);
    // This file is now what the BPF editor re-scans under a new filter — an
    // in-session `O` open re-targets the re-scan at the file on screen.
    app.rescan_path = Some(path.to_path_buf());
    // The members of an archive are deleted once they are loaded.
    let second_read = (!crate::capture::archive::holds_members(path)).then(|| {
        crate::capture::file::SecondRead::new(
            vec![path.to_path_buf()],
            crate::capture::CaptureConfig {
                bpf_filter: bpf_filter.map(str::to_string),
                ..crate::capture::CaptureConfig::default()
            },
        )
    });
    *app.second_read.lock() = second_read;
    // Only now, with the file known to exist and the load about to replace
    // the stores: a refused open must not cost the operator their notes.
    if other_capture {
        app.set_notes(crate::annotate::Notes::new(), None);
    }

    reset_for_load(app);
    #[cfg(feature = "archive")]
    let (session_keys, asks) = arm_archive_prompt(app, other_capture);

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path_str)
        .to_string();
    let progress = Arc::new(PcapLoadProgress::new(&filename));
    let worker_progress = Arc::clone(&progress);
    let dialog_store = Arc::clone(&app.dialog_store);
    let stream_store = Arc::clone(&app.stream_store);
    let path_owned = path.to_path_buf();
    let filter_owned = bpf_filter.map(str::to_string);
    let options = app.capture_options;
    let rescanning = filter_owned.is_some();
    let spawned = std::thread::Builder::new()
        .name("pcap-load".to_string())
        .spawn(move || {
            let load = || {
                run_pcap_load(
                    &path_owned,
                    &dialog_store,
                    &stream_store,
                    &worker_progress,
                    filter_owned.as_deref(),
                    &options,
                )
            };
            // This load's walks use the session's keyring, with the prompter
            // that asks this TUI, on this thread alone. It goes back to the
            // session afterwards, without the prompter, holding what it
            // learned, before `done` lets another load start.
            #[cfg(feature = "archive")]
            let outcome = {
                let keys = session_keys.lock().take().unwrap_or_default();
                let (outcome, mut keys) =
                    crate::capture::archive::password::with_thread_keyring(keys, load);
                drop(keys.take_prompter());
                *session_keys.lock() = Some(keys);
                outcome
            };
            #[cfg(not(feature = "archive"))]
            let outcome = load();
            *worker_progress.result.lock() = Some(outcome);
            worker_progress
                .done
                .store(true, std::sync::atomic::Ordering::Release);
        });
    match spawned {
        Ok(_) => {
            app.status_error = Some(if rescanning {
                format!("Re-scanning {filename} with new filter…")
            } else {
                format!("Loading {filename}…")
            });
            app.pcap_load = Some(progress);
            #[cfg(feature = "archive")]
            {
                app.archive_asks = Some(asks);
            }
            // The swap is the moment the session stops describing the capture
            // it started with: `reset_for_load` above has already emptied both
            // stores and dropped the active filter, so every later record in
            // this trail is about THIS file. Recorded once, here, rather than
            // when the background worker finishes -- an operator who swapped
            // the capture swapped it whether or not the parse then succeeded,
            // and a load that never completes is exactly the case a reader
            // must not be left guessing about.
            app.record_action("capture_swapped", path_str, "", "ok", "");
        }
        Err(e) => {
            let msg = format!("Failed to start the load worker: {e}");
            app.set_status_error(msg.clone());
            app.record_action("capture_swapped", path_str, "", "failed", &msg);
        }
    }
}

/// Event-loop tick hook: refresh the "Loading…" progress line while a
/// background load runs, and apply its outcome once it finishes.
///
/// # Side effects
/// No-op without an in-flight load. While running, updates the status
/// line with the live packet count and keeps the adaptive refresh cadence
/// active. On completion, clears `app.pcap_load`, sets the final status
/// message, applies the outcome via `apply_load_outcome`, and clears the
/// churn floors so every view reflects the new stores immediately.
pub(in crate::tui) fn poll_pcap_load(app: &mut App) {
    let Some(progress) = app.pcap_load.clone() else {
        return;
    };
    #[cfg(feature = "archive")]
    open_archive_password_ask(app);
    if progress.done.load(std::sync::atomic::Ordering::Acquire) {
        app.pcap_load = None;
        #[cfg(feature = "archive")]
        {
            app.archive_asks = None;
            if app.archive_entry.take().is_some() {
                app.active_popup = None;
            }
        }
        if let Some(outcome) = progress.result.lock().take() {
            app.show_status(if outcome.failed {
                StatusMessage::error(outcome.message.clone())
            } else {
                StatusMessage::info(outcome.message.clone())
            });
            apply_load_outcome(app, outcome);
            // A completed load is a discrete event, not churn: every view
            // must reflect the new stores on the next tick, floor or not.
            app.clear_churn_floors();
        }
    } else {
        let packets = progress.packets.load(std::sync::atomic::Ordering::Relaxed);
        app.status_error = Some(format!("Loading {}… {packets} packets", progress.filename));
        // Keep the adaptive refresh cadence active while data streams in.
        app.mark_data_updated();
    }
}

/// The session keyring's handle, armed with a prompter that asks this TUI
/// for the load about to start, and where that prompter's questions arrive.
///
/// The session keyring starts from the operator's configured passwords. A
/// different capture forgets every password the session remembered,
/// clearing each: they were for the capture that is going.
#[cfg(feature = "archive")]
fn arm_archive_prompt(
    app: &mut App,
    other_capture: bool,
) -> (
    crate::tui::SessionKeyring,
    std::sync::mpsc::Receiver<crate::tui::archive_password::PasswordAsk>,
) {
    use crate::capture::archive::password;
    let (prompter, asks) = crate::tui::archive_password::PopupPrompter::channel();
    {
        let mut guard = app.archive_keyring.lock();
        let keys = guard.get_or_insert_with(|| {
            let (candidates, pinned) = password::run_candidates();
            password::Keyring::new(candidates, pinned)
        });
        if other_capture {
            keys.forget_remembered();
        }
        keys.set_prompter(Some(Box::new(prompter)));
    }
    app.archive_entry = None;
    (Arc::clone(&app.archive_keyring), asks)
}

/// Open the password popup for a question the load is parked on, when no
/// other popup is in the way.
#[cfg(feature = "archive")]
fn open_archive_password_ask(app: &mut App) {
    if app.archive_entry.is_some() || app.active_popup.is_some() {
        return;
    }
    let Some(asks) = app.archive_asks.as_ref() else {
        return;
    };
    if let Ok(ask) = asks.try_recv() {
        let entry = crate::tui::archive_password::PasswordEntry::new(ask);
        if entry.request().after_wrong {
            app.status_error = Some(format!(
                "Wrong password for {} (attempt {} of {})",
                entry.request().archive,
                entry.request().attempt,
                entry.request().of
            ));
        }
        app.archive_entry = Some(entry);
        app.active_popup = Some(Popup::ArchivePassword);
    }
}

/// Keys while [`Popup::ArchivePassword`] is open.
///
/// # Side effects
/// Enter sends what was typed to the parked load, and Esc sends "skip this
/// archive"; either closes the popup, and the load resumes. Ctrl-R reveals or
/// hides the entry, Ctrl-U clears it. Nothing typed is recorded anywhere.
pub(in crate::tui) fn handle_archive_password_key(app: &mut App, key: KeyEvent) {
    #[cfg(feature = "archive")]
    {
        let Some(entry) = app.archive_entry.as_mut() else {
            app.active_popup = None;
            return;
        };
        if entry.key(key) {
            app.archive_entry = None;
            app.active_popup = None;
        }
    }
    #[cfg(not(feature = "archive"))]
    {
        let _ = key;
        app.active_popup = None;
    }
}

/// A bracketed paste: into the password popup as one entry, and nowhere else.
pub(in crate::tui) fn handle_paste(app: &mut App, text: &str) {
    #[cfg(feature = "archive")]
    if let Some(entry) = app.archive_entry.as_mut() {
        entry.paste(text);
    }
    #[cfg(not(feature = "archive"))]
    let _ = (app, text);
}

/// Unit tests for the file browser, tilde expansion, and pcap loading
/// (synchronous and background).
#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// Drive a load to completion on the calling thread and return the final
    /// status message.
    ///
    /// A TEST HELPER, not a second loading path: the only production loader is
    /// `begin_pcap_load` + `poll_pcap_load`. It exists because a test wants the
    /// finished message in one call rather than pumping a worker, and it is
    /// built from the same three units the worker runs — so what it exercises
    /// is production code, in production order.
    ///
    /// It lived in the production section behind
    /// `#[cfg_attr(not(test), allow(dead_code))]`, which read as a second
    /// supported way to open a capture. It was never one.
    fn load_pcap_file(app: &mut App, path_str: &str) -> String {
        let path = std::path::Path::new(path_str);
        if !path.exists() {
            return format!("File not found: {path_str}");
        }
        // A capture opened here is an input for the rest of the session,
        // exactly as `-I` was, so the save dialog must refuse to write over it
        // too.
        app.protect_input_file(path);
        reset_for_load(app);
        let progress = PcapLoadProgress::new(path_str);
        let outcome = run_pcap_load(
            path,
            &app.dialog_store,
            &app.stream_store,
            &progress,
            None,
            &Default::default(),
        );
        let message = outcome.message.clone();
        apply_load_outcome(app, outcome);
        message
    }

    /// Opening a new capture drops the WHOLE prior filter, including a time
    /// window. `reset_for_load` cleared `active_filter` and
    /// `active_filter_text` but left `active_time_after`/`active_time_before`
    /// set, so the new file's dialogs outside the stale window were hidden
    /// while the status bar — which renders only `active_filter_text` — showed
    /// no active filter. The canonical `clear_active_filter` clears all four.
    #[test]
    fn reset_for_load_clears_the_active_time_window() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.active_time_after = Some(chrono::Utc::now());
        app.active_time_before = Some(chrono::Utc::now());
        app.active_filter_text = "after 2026-07-07T08:00:00Z | before ...".to_string();

        reset_for_load(&mut app);

        assert!(
            app.active_time_after.is_none() && app.active_time_before.is_none(),
            "opening a new capture must drop the prior time window, but the bounds \
             survived: after={:?} before={:?}",
            app.active_time_after,
            app.active_time_before
        );
        Ok(())
    }

    /// A capture whose packet record carries an out-of-range microsecond
    /// field (as a crafted or nanosecond-precision file can) must not
    /// overflow the timestamp conversion (which panics in debug builds)
    /// while loading.
    #[test]
    #[serial_test::serial(invalid_timestamps, undecodable_tally)]
    fn load_pcap_with_out_of_range_usec_does_not_panic() -> Result<(), TestError> {
        use std::io::Write;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("bad_ts.pcap");
        let mut f = std::fs::File::create(&path)?;
        // Classic pcap global header: LE microsecond magic, v2.4, EN10MB.
        f.write_all(&0xa1b2_c3d4u32.to_le_bytes())?;
        f.write_all(&2u16.to_le_bytes())?;
        f.write_all(&4u16.to_le_bytes())?;
        f.write_all(&0i32.to_le_bytes())?;
        f.write_all(&0u32.to_le_bytes())?;
        f.write_all(&65535u32.to_le_bytes())?;
        f.write_all(&1u32.to_le_bytes())?; // LINKTYPE_ETHERNET
        // One record whose ts_usec is far outside [0, 1_000_000): the old
        // `(tv_usec as u32) * 1000` overflows u32 here.
        let payload = [0u8; 14];
        f.write_all(&1_000u32.to_le_bytes())?; // ts_sec
        f.write_all(&2_000_000_000u32.to_le_bytes())?; // ts_usec (corrupt)
        f.write_all(&(payload.len() as u32).to_le_bytes())?; // incl_len
        f.write_all(&(payload.len() as u32).to_le_bytes())?; // orig_len
        f.write_all(&payload)?;
        drop(f);

        let mut app = App::new_test();
        // Must return an outcome message rather than panicking.
        let _ = load_pcap_file(&mut app, path.to_str().ok_or("the path is valid UTF-8")?);
        Ok(())
    }

    /// Extension matrix for the browser filter: pcap/pcapng/cap in any
    /// case, optionally gzipped, are browsable; everything else is not.
    #[test]
    fn is_browsable_capture_matrix() -> Result<(), TestError> {
        // Plain captures, any case.
        assert!(is_browsable_capture("a.pcap"));
        assert!(is_browsable_capture("a.pcapng"));
        assert!(is_browsable_capture("a.cap"));
        assert!(is_browsable_capture("A.PCAP"));
        assert!(is_browsable_capture("UPPER.PcApNg"));
        // Dotted/UUID stems keep working (extension is the final component).
        assert!(is_browsable_capture("9bbc-71.62.x.pcap"));
        // Gzip-compressed captures — loadable, so listable.
        assert!(is_browsable_capture("a.pcap.gz"));
        assert!(is_browsable_capture("a.cap.GZ"));
        assert!(is_browsable_capture("a.pcapng.gz"));
        // Archives of captures — loaded as the set they hold.
        assert!(is_browsable_capture("session.tar"));
        assert!(is_browsable_capture("session.tgz"));
        assert!(is_browsable_capture("session.TAR.GZ"));
        // Non-captures and traps.
        assert!(!is_browsable_capture("notes.txt"));
        assert!(!is_browsable_capture("archive.gz")); // bare .gz isn't a capture
        assert!(!is_browsable_capture("notes.txt.gz"));
        assert!(!is_browsable_capture("pcap")); // no extension
        assert!(!is_browsable_capture(""));
        assert!(!is_browsable_capture(".pcap")); // dotfile, extension-less stem
        Ok(())
    }

    /// The browser lists every capture flavor (including dotted stems and
    /// gzipped files) plus directories, and hides non-capture files.
    #[test]
    fn refresh_file_entries_repro() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let p = dir.path();
        std::fs::write(p.join("9bbc7162-978d-4456-b81c-496ccb2b1200.pcap"), b"x")?;
        std::fs::write(p.join("plain.pcap"), b"x")?;
        std::fs::write(p.join("ng.pcapng"), b"x")?;
        std::fs::write(p.join("legacy.cap"), b"x")?;
        std::fs::write(p.join("gz.pcap.gz"), b"x")?;
        std::fs::write(p.join("upper.PCAP"), b"x")?;
        std::fs::write(p.join("notes.txt"), b"x")?;
        std::fs::create_dir(p.join("subdir"))?;

        let mut app = App::new_test();
        app.set_open_dir_for_test(p.to_path_buf());
        refresh_file_entries(&mut app);

        let names: Vec<&str> = app
            .file_open
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        // Diagnostic: surface exactly what the browser would show.
        assert!(names.contains(&"plain.pcap"), "listed: {names:?}");
        assert!(names.contains(&"ng.pcapng"), "listed: {names:?}");
        assert!(names.contains(&"legacy.cap"), "listed: {names:?}");
        assert!(names.contains(&"upper.PCAP"), "listed: {names:?}");
        assert!(names.contains(&"subdir"), "listed: {names:?}");
        assert!(!names.contains(&"notes.txt"), "listed: {names:?}");
        // Gzipped captures are loadable, so the browser must list them too.
        assert!(names.contains(&"gz.pcap.gz"), "listed: {names:?}");
        // A readable directory produces no error.
        assert!(app.file_open.error.is_none());
        Ok(())
    }

    /// An unreadable directory surfaces a "Cannot read" error with the
    /// privilege-drop hint instead of a silently blank list.
    #[cfg(unix)]
    #[test]
    fn refresh_file_entries_reports_unreadable_dir() -> Result<(), TestError> {
        use std::os::unix::fs::PermissionsExt;
        // Root bypasses directory permissions, so this scenario (the sudo /
        // privilege-drop case) only reproduces for an unprivileged user.
        if !crate::test_prereq::not_root(crate::privilege::is_root()) {
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked)?;
        std::fs::write(locked.join("a.pcap"), b"x")?;
        // Strip all permissions so read_dir fails with PermissionDenied.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))?;

        let mut app = App::new_test();
        app.set_open_dir_for_test(locked.clone());
        refresh_file_entries(&mut app);
        let err = app.file_open.error.clone();

        // Restore perms so the tempdir can be cleaned up.
        let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755));

        let err = err.ok_or("unreadable dir should set open_error")?;
        assert!(err.contains("Cannot read"), "got: {err}");
        assert!(
            err.contains("without sudo"),
            "missing privilege-drop hint: {err}"
        );
        Ok(())
    }

    /// Refreshing a readable directory clears a stale error from an
    /// earlier failed refresh.
    #[test]
    fn refresh_file_entries_clears_stale_error() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("a.pcap"), b"x")?;
        let mut app = App::new_test();
        app.file_open.error = Some("stale".to_string());
        app.set_open_dir_for_test(dir.path().to_path_buf());
        refresh_file_entries(&mut app);
        assert!(
            app.file_open.error.is_none(),
            "readable dir must clear the error"
        );
        assert!(app.file_open.entries.iter().any(|e| e.name == "a.pcap"));
        Ok(())
    }

    /// The offline load path shares `pipeline::is_rtcp_packet` with live
    /// capture — spot-checks its port/version/payload-type gates.
    #[test]
    fn offline_rtcp_detection_uses_the_pipeline_check() -> Result<(), TestError> {
        // The offline TUI load path routes RTCP through the same
        // `pipeline::is_rtcp_packet` as live capture (no private copy).
        use crate::pipeline::is_rtcp_packet;
        // even port -> false
        assert!(!is_rtcp_packet(&[0x80, 200, 0, 0, 0, 0, 0, 0], 5000));
        // odd port, version 2, pt 200 -> true
        assert!(is_rtcp_packet(&[0x80, 200, 0, 0, 0, 0, 0, 0], 5001));
        // too short -> false
        assert!(!is_rtcp_packet(&[0x80, 200], 5001));
        // wrong version -> false
        assert!(!is_rtcp_packet(&[0x00, 200, 0, 0, 0, 0, 0, 0], 5001));
        // pt out of range -> false
        assert!(!is_rtcp_packet(&[0x80, 100, 0, 0, 0, 0, 0, 0], 5001));
        Ok(())
    }

    /// Manual-path mode: Delete removes the char AT the cursor (leaving the
    /// cursor put), and Delete at end-of-line is a no-op — the forward-delete
    /// counterpart to Backspace that the filter dialog already had.
    #[test]
    fn manual_path_delete_removes_char_at_cursor() -> Result<(), TestError> {
        use crossterm::event::{KeyEvent, KeyModifiers};
        let del = || KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE);

        let mut app = App::new_test();
        app.file_open.manual_mode = true;
        app.file_open.path = "/tmp/x".to_string();
        app.file_open.cursor = 0; // before the leading '/'

        handle_file_open_manual_key(&mut app, del());
        assert_eq!(
            app.file_open.path, "tmp/x",
            "Delete drops the char at cursor"
        );
        assert_eq!(
            app.file_open.cursor, 0,
            "cursor stays put on forward-delete"
        );

        // Delete at end-of-line changes nothing.
        app.file_open.cursor = app.file_open.path.len();
        handle_file_open_manual_key(&mut app, del());
        assert_eq!(app.file_open.path, "tmp/x", "Delete at EOL is a no-op");
        Ok(())
    }

    /// Manual-path Delete stays on char boundaries for multibyte input (no
    /// mid-character `String::remove` panic).
    #[test]
    fn manual_path_delete_is_char_boundary_safe() -> Result<(), TestError> {
        use crossterm::event::{KeyEvent, KeyModifiers};
        let mut app = App::new_test();
        app.file_open.manual_mode = true;
        app.file_open.path = "éx".to_string();
        app.file_open.cursor = 0; // before 'é' (2 bytes)
        handle_file_open_manual_key(&mut app, KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE));
        assert_eq!(app.file_open.path, "x");
        Ok(())
    }

    /// `~` expands to `$HOME`; absolute paths pass through unchanged.
    #[test]
    fn expand_tilde_expands_home() -> Result<(), TestError> {
        // SAFETY: test-only env mutation
        unsafe {
            std::env::set_var("HOME", "/home/testuser");
        }
        assert_eq!(expand_tilde("~/foo"), "/home/testuser/foo");
        assert_eq!(expand_tilde("/abs/path"), "/abs/path");
        Ok(())
    }

    /// Loading a nonexistent path returns "File not found" immediately.
    #[test]
    fn load_pcap_file_missing_returns_error() -> Result<(), TestError> {
        let mut app = App::new_test();
        let msg = load_pcap_file(&mut app, "/nonexistent/path/file.pcap");
        assert!(msg.contains("File not found"), "got: {msg}");
        Ok(())
    }

    /// Absolute path of the repo's `sip_call.pcap` test fixture.
    fn fixture_pcap() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sip_call.pcap")
    }

    /// The dialog's Enter path must NOT parse the file on the UI thread —
    /// a large pcap froze the TUI for the whole load with no feedback.
    /// begin starts a worker; poll applies progress and the final outcome.
    #[test]
    fn begin_pcap_load_populates_stores_in_background_and_poll_applies_result()
    -> Result<(), TestError> {
        let mut app = App::new_test();
        let fixture = fixture_pcap();
        begin_pcap_load(
            &mut app,
            fixture.to_str().ok_or("the path is valid UTF-8")?,
            None,
        );
        assert!(app.pcap_load.is_some(), "a load worker must be in flight");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.pcap_load.is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "background load never completed"
            );
            poll_pcap_load(&mut app);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            !app.dialog_store.read().is_empty(),
            "fixture dialogs must be loaded"
        );
        let msg = app.status_error.clone().unwrap_or_default();
        assert!(msg.contains("Loaded"), "final status, got: {msg}");
        assert!(
            app.capture_mode.contains("Offline"),
            "got: {}",
            app.capture_mode
        );
        Ok(())
    }

    /// Opening a capture parses each message's SDP once: classification
    /// hands the SDP it read for the media links to the dialog store, which
    /// used to parse the same body again for the SDP timeline.
    #[test]
    fn run_pcap_load_parses_each_messages_sdp_once() -> Result<(), TestError> {
        // A proxied call: each leg's offer and answer carry SDP.
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/opensips-proxy-signaling.pcap");
        let progress = PcapLoadProgress::new("t");
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let (parses, loaded) = crate::sip::sdp::sdp_parses_during(|| {
            run_pcap_load(&fixture, &ds, &ss, &progress, None, &Default::default())
        });
        assert!(loaded.sip_count > 0, "the fixture has SIP");
        let on_timelines: usize = ds.read().iter().map(|d| d.sdp_timeline.len()).sum();
        assert!(on_timelines > 0, "the fixture's call carries SDP");
        assert_eq!(
            parses, on_timelines as u64,
            "one parse per SDP on the timelines, not two"
        );
        Ok(())
    }

    /// The re-scan applies its filter as the file is re-read: an expression
    /// matching nothing drops every SIP packet an unfiltered read would keep.
    #[test]
    fn run_pcap_load_applies_the_rescan_filter() -> Result<(), TestError> {
        let fixture = fixture_pcap();
        let progress = PcapLoadProgress::new("t");
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));

        let unfiltered = run_pcap_load(&fixture, &ds, &ss, &progress, None, &Default::default());
        assert!(
            unfiltered.sip_count > 0,
            "the fixture has SIP when unfiltered"
        );

        ds.write().clear();
        ss.write().clear();
        let filtered = run_pcap_load(
            &fixture,
            &ds,
            &ss,
            &progress,
            Some("udp port 65000"),
            &Default::default(),
        );
        assert_eq!(
            filtered.sip_count, 0,
            "a filter matching nothing drops all SIP"
        );
        assert!(
            ds.read().is_empty(),
            "no dialogs survive a filter that matches nothing"
        );
        Ok(())
    }

    /// A stored vCon container opens like a capture: its messages reach the
    /// stores, each says it came from a vCon, and the status line says so.
    #[cfg(feature = "vcon")]
    #[test]
    fn run_pcap_load_reads_a_stored_vcon_container() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("call.vcon.json");
        let message = |at: &str, start: &str| {
            serde_json::json!({
                "timestamp": at, "src": "192.0.2.1", "src_port": 5060,
                "dst": "192.0.2.2", "dst_port": 5060, "transport": "UDP",
                "is_request": start.starts_with("INVITE"),
                "method": start.split(' ').next(),
                "call_id": "tui-vcon-1",
                "headers": {"Via": ["SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1"],
                            "From": ["<sip:a@example.com>;tag=1"],
                            "To": ["<sip:b@example.com>"],
                            "Call-ID": ["tui-vcon-1"], "CSeq": ["1 INVITE"]}
            })
        };
        let container = serde_json::json!({
            "vcon": "0.4.0",
            "uuid": "01928e10-193e-8231-b9a2-0000000000aa",
            "created_at": "2026-10-09T12:00:00Z",
            "parties": [{"name": "observer"}],
            "attachments": [{
                "purpose": "sip-message-trace", "start": "2026-10-09T12:00:00Z",
                "party": 0, "dialog": 0, "mediatype": "application/json", "encoding": "json",
                "body": serde_json::json!({"messages": [
                    message("2026-10-09T12:00:00+00:00", "INVITE"),
                    message("2026-10-09T12:00:05+00:00", "INVITE")
                ]}).to_string()
            }]
        });
        std::fs::write(&path, container.to_string())?;
        let progress = PcapLoadProgress::new("t");
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let out = run_pcap_load(&path, &ds, &ss, &progress, None, &Default::default());
        assert!(!out.failed, "{}", out.message);
        assert_eq!(out.sip_count, 2, "{}", out.message);
        let store = ds.read();
        let dialog = store.get("tui-vcon-1").ok_or("the dialog")?;
        assert!(
            dialog
                .messages
                .iter()
                .all(|m| m.input_origin == Some(crate::capture::parse::InputOrigin::Vcon))
        );
        assert!(
            out.message
                .contains("rebuilt from 1 stored vCon container, no media"),
            "the status line must say where the dialogs came from: {}",
            out.message
        );
        // The file browser lists the name sipnab exports containers under.
        assert!(is_browsable_capture("call.vcon.json"));
        assert!(is_browsable_capture("CALL.VCON.JSON"));
        assert!(!is_browsable_capture("notes.json"));
        Ok(())
    }

    /// A filter that will not compile is reported and nothing is read, so a
    /// typo in the re-scan cannot silently reload the whole file unfiltered.
    #[test]
    fn run_pcap_load_rejects_a_malformed_filter() -> Result<(), TestError> {
        let fixture = fixture_pcap();
        let progress = PcapLoadProgress::new("t");
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let out = run_pcap_load(
            &fixture,
            &ds,
            &ss,
            &progress,
            Some("port and and 5060"),
            &Default::default(),
        );
        assert!(
            out.message.contains("rejected"),
            "reports the compile error: {}",
            out.message
        );
        assert_eq!(out.sip_count, 0);
        assert!(ds.read().is_empty(), "a rejected filter reads nothing");
        Ok(())
    }

    /// A missing file is reported on the status line without spawning a
    /// load worker.
    #[test]
    fn begin_pcap_load_missing_file_reports_immediately() -> Result<(), TestError> {
        let mut app = App::new_test();
        begin_pcap_load(&mut app, "/nonexistent/path/file.pcap", None);
        assert!(app.pcap_load.is_none(), "no worker for a missing file");
        assert!(
            app.status_error
                .as_deref()
                .unwrap_or("")
                .contains("File not found"),
            "got: {:?}",
            app.status_error
        );
        assert!(
            app.status_is_error(),
            "a file that is not there is an error, whatever the words say"
        );
        Ok(())
    }

    /// A second load while one is in flight is refused and the running
    /// load's progress handle is untouched.
    #[test]
    fn begin_pcap_load_rejects_concurrent_load() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.pcap_load = Some(std::sync::Arc::new(PcapLoadProgress::new("other.pcap")));
        let fixture = fixture_pcap();
        begin_pcap_load(
            &mut app,
            fixture.to_str().ok_or("the path is valid UTF-8")?,
            None,
        );
        let msg = app.status_error.clone().unwrap_or_default();
        assert!(msg.contains("in progress"), "busy guard, got: {msg}");
        assert_eq!(
            app.pcap_load.as_ref().map(|p| p.filename.as_str()),
            Some("other.pcap"),
            "the in-flight load must not be replaced"
        );
        Ok(())
    }

    /// Names from an embedded pcapng Name Resolution Block become
    /// resolvable after the load (libpcap itself ignores the block).
    #[test]
    fn load_pcap_file_reads_embedded_nrb_names() -> Result<(), TestError> {
        use crate::capture::{PcapExportMode, PcapWriter};
        use std::net::IpAddr;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("named.pcapng");
        let ip: IpAddr = "10.0.0.2".parse()?;
        {
            let mut w = PcapWriter::with_format(&path, 1, None, None, true, PcapExportMode::Raw)?;
            w.write_name_resolution_block(&[(ip, vec!["sbc-edge".to_string()])])?;
            w.finish()?;
        }
        let mut app = App::new_test();
        load_pcap_file(&mut app, path.to_str().ok_or("the path is valid UTF-8")?);
        // The embedded NRB name is now resolvable (libpcap ignores the block;
        // our metadata pass loads it).
        assert_eq!(
            app.resolver()
                .name(ip, crate::names::NameMode::Names)
                .as_deref(),
            Some("sbc-edge")
        );
        Ok(())
    }

    /// A capture carrying a Decryption Secrets Block makes the final
    /// status message warn about the embedded secrets.
    #[test]
    fn load_pcap_file_alerts_on_embedded_secrets() -> Result<(), TestError> {
        use crate::capture::{PcapExportMode, PcapWriter};
        let dir = tempfile::tempdir()?;
        let keylog = dir.path().join("keys.txt");
        std::fs::write(&keylog, b"CLIENT_RANDOM aabbccdd 00112233\n")?;
        // Filename deliberately free of "secret" so the assertion can't pass
        // trivially on the path.
        let path = dir.path().join("withkeys.pcapng");
        {
            let mut w = PcapWriter::with_format(
                &path,
                1,
                None,
                None,
                true,
                PcapExportMode::EncryptedWithDsb,
            )?;
            w.maybe_write_keylog_dsb(&keylog)?;
            w.finish()?;
        }
        let mut app = App::new_test();
        let msg = load_pcap_file(&mut app, path.to_str().ok_or("the path is valid UTF-8")?);
        assert!(
            msg.to_lowercase().contains("decryption secret"),
            "status should warn about embedded secrets: {msg}"
        );
        Ok(())
    }

    /// File-open must route through the same pipeline core as live capture:
    /// a SIP INVITE wrapped in a WebSocket data frame on a WS port (SIP over
    /// WS, RFC 7118) must be unwrapped and land in the dialog store.
    #[test]
    fn load_pcap_file_unwraps_websocket_sip() -> Result<(), TestError> {
        use crate::capture::packet::Packet;
        use crate::capture::{PcapExportMode, PcapWriter};

        /// Unmasked FIN+text WebSocket frame wrapping `payload`.
        fn ws_frame(payload: &[u8]) -> Vec<u8> {
            let mut f = vec![0x81];
            if payload.len() < 126 {
                f.push(payload.len() as u8);
            } else {
                f.push(126);
                f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            f.extend_from_slice(payload);
            f
        }

        /// Minimal Ethernet + IPv4 + TCP frame (PSH|ACK) carrying `payload`.
        fn eth_ipv4_tcp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
            let ip_total = 20 + 20 + payload.len() as u16;
            let mut p = Vec::new();
            p.extend_from_slice(&[0xAA; 6]); // dst MAC
            p.extend_from_slice(&[0xBB; 6]); // src MAC
            p.extend_from_slice(&[0x08, 0x00]); // IPv4
            p.push(0x45);
            p.push(0x00);
            p.extend_from_slice(&ip_total.to_be_bytes());
            p.extend_from_slice(&[0x00, 0x01]); // id
            p.extend_from_slice(&[0x40, 0x00]); // DF
            p.push(64); // ttl
            p.push(6); // TCP
            p.extend_from_slice(&[0x00, 0x00]); // checksum
            p.extend_from_slice(&[10, 0, 0, 1]); // src ip
            p.extend_from_slice(&[10, 0, 0, 2]); // dst ip
            p.extend_from_slice(&src_port.to_be_bytes());
            p.extend_from_slice(&dst_port.to_be_bytes());
            p.extend_from_slice(&1u32.to_be_bytes()); // seq
            p.extend_from_slice(&1u32.to_be_bytes()); // ack
            p.push(0x50); // data offset 5
            p.push(0x18); // PSH|ACK
            p.extend_from_slice(&[0xFF, 0xFF]); // window
            p.extend_from_slice(&[0x00, 0x00]); // checksum
            p.extend_from_slice(&[0x00, 0x00]); // urgent
            p.extend_from_slice(payload);
            p
        }

        let invite = b"INVITE sip:bob@example.com SIP/2.0\r\n\
                       Via: SIP/2.0/WS df7j.invalid;branch=z9hG4bKwsopen\r\n\
                       From: <sip:alice@example.com>;tag=ws1\r\n\
                       To: <sip:bob@example.com>\r\n\
                       Call-ID: ws-open@test\r\n\
                       CSeq: 1 INVITE\r\n\
                       Content-Length: 0\r\n\r\n";

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ws-sip.pcap");
        {
            let mut w = PcapWriter::with_format(&path, 1, None, None, false, PcapExportMode::Raw)?;
            let frame = eth_ipv4_tcp(51000, 8080, &ws_frame(invite));
            let n = frame.len();
            w.write(&Packet::new(chrono::Utc::now(), frame, n, n, None, 1))?;
            w.finish()?;
        }

        let mut app = App::new_test();
        load_pcap_file(&mut app, path.to_str().ok_or("the path is valid UTF-8")?);
        assert!(
            app.dialog_store.read().get("ws-open@test").is_some(),
            "WS-wrapped SIP must be unwrapped into the dialog store on file open"
        );
        Ok(())
    }
}

/// Tests for the browser and manual-path keys, the directory listing's
/// ordering and filtering rules, and what a load reports for captures the
/// unit tests above do not cover (unopenable, media-only). A relay's own
/// capture is covered by `tests/tui_file_open_relay_capture_test.rs`: the
/// relay-seam gate keeps vendor names, fixture names included, out of code
/// under `src/tui/`.
#[cfg(test)]
mod browser_tests {
    use super::*;
    use crossterm::event::{KeyEvent, KeyModifiers};

    type TestError = Box<dyn std::error::Error>;

    /// Build an unmodified `KeyEvent` for `code`.
    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    /// An app with the browser open on `dir` and its listing read.
    fn browser_at(dir: &std::path::Path) -> App {
        let mut app = App::new_test();
        app.file_open.dir = dir.to_path_buf();
        app.active_popup = Some(Popup::FileOpenDialog);
        refresh_file_entries(&mut app);
        app
    }

    /// Entry names in display order.
    fn names(app: &App) -> Vec<String> {
        app.file_open
            .entries
            .iter()
            .map(|e| e.name.clone())
            .collect()
    }

    /// Absolute path of a repo test fixture.
    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    /// Pump `poll_pcap_load` until the background load has been applied.
    fn drain(app: &mut App) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while app.pcap_load.is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "background load never completed"
            );
            poll_pcap_load(app);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Load `path` into fresh stores on this thread and return the outcome
    /// with the stores it wrote.
    fn load_into_fresh_stores(
        path: &std::path::Path,
    ) -> (
        PcapLoadOutcome,
        Arc<RwLock<DialogStore>>,
        Arc<RwLock<StreamStore>>,
    ) {
        let progress = PcapLoadProgress::new("t");
        let ds = Arc::new(RwLock::new(DialogStore::new(100, false)));
        let ss = Arc::new(RwLock::new(StreamStore::new(100)));
        let out = run_pcap_load(path, &ds, &ss, &progress, None, &Default::default());
        (out, ds, ss)
    }

    /// A pcapng carrying a Decryption Secrets Block warns the operator that
    /// the file holds keys, from inside an archive exactly as on its own. The
    /// metadata reader opens each member's own file, never the archive.
    #[test]
    fn embedded_secrets_are_announced_from_inside_an_archive() -> Result<(), TestError> {
        use crate::capture::archive::tar::testutil::{Spec, build};
        use std::io::Write;
        fn block(kind: u32, body: &[u8]) -> Vec<u8> {
            let pad = (4 - body.len() % 4) % 4;
            let total = (12 + body.len() + pad) as u32;
            let mut b = kind.to_le_bytes().to_vec();
            b.extend_from_slice(&total.to_le_bytes());
            b.extend_from_slice(body);
            b.extend(std::iter::repeat_n(0u8, pad));
            b.extend_from_slice(&total.to_le_bytes());
            b
        }
        let secrets = format!("CLIENT_RANDOM {} {}\n", "ab".repeat(32), "cd".repeat(48));
        let mut shb = 0x1a2b_3c4du32.to_le_bytes().to_vec();
        shb.extend_from_slice(&[1, 0, 0, 0]);
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        let mut idb = vec![1u8, 0, 0, 0];
        idb.extend_from_slice(&65_535u32.to_le_bytes());
        let mut dsb = 0x544c_534bu32.to_le_bytes().to_vec();
        dsb.extend_from_slice(&(secrets.len() as u32).to_le_bytes());
        dsb.extend_from_slice(secrets.as_bytes());
        let frame = [0u8; 60];
        let mut epb = vec![0u8; 12];
        epb.extend_from_slice(&60u32.to_le_bytes());
        epb.extend_from_slice(&60u32.to_le_bytes());
        epb.extend_from_slice(&frame);
        let mut pcapng = block(0x0a0d_0d0a, &shb);
        pcapng.extend(block(1, &idb));
        pcapng.extend(block(0x0a, &dsb));
        pcapng.extend(block(6, &epb));

        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        let plain = dir.path().join("keys.pcapng");
        std::fs::write(&plain, &pcapng).map_err(|e| format!("pcapng: {e:?}"))?;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&build(&[Spec::file("k/keys.pcapng", &pcapng)]))
            .map_err(|e| format!("gzip: {e:?}"))?;
        let tgz = dir.path().join("keys.tgz");
        std::fs::write(&tgz, enc.finish().map_err(|e| format!("gzip: {e:?}"))?)
            .map_err(|e| format!("tgz: {e:?}"))?;

        let (plain_out, _, _) = load_into_fresh_stores(&plain);
        let (tgz_out, _, _) = load_into_fresh_stores(&tgz);
        assert!(
            plain_out.message.contains("1 embedded decryption secret"),
            "{}",
            plain_out.message
        );
        assert!(
            tgz_out.message.contains("1 embedded decryption secret"),
            "{}",
            tgz_out.message
        );
        Ok(())
    }

    /// Opening an archive in the browser loads the set of captures it holds —
    /// the same dialogs and SIP count as loading each member in turn.
    #[test]
    fn run_pcap_load_reads_an_archive_as_the_set_it_holds() -> Result<(), TestError> {
        use crate::capture::archive::tar::testutil::{Spec, build};
        use std::io::Write;
        let samples =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/pcap-samples");
        let a =
            std::fs::read(samples.join("sip-rtp-g711.pcap")).map_err(|e| format!("a: {e:?}"))?;
        let b =
            std::fs::read(samples.join("sip-register.pcap")).map_err(|e| format!("b: {e:?}"))?;
        let dir = tempfile::tempdir().map_err(|e| format!("tempdir: {e:?}"))?;
        std::fs::write(dir.path().join("a.pcap"), &a).map_err(|e| format!("a: {e:?}"))?;
        std::fs::write(dir.path().join("b.pcap"), &b).map_err(|e| format!("b: {e:?}"))?;
        let (oa, da, _) = load_into_fresh_stores(&dir.path().join("a.pcap"));
        let (ob, db, _) = load_into_fresh_stores(&dir.path().join("b.pcap"));

        let tar = build(&[
            Spec::file("s/a.pcap", &a),
            Spec::file("s/README", b"not a capture"),
            Spec::file("s/b.pcap", &b),
        ]);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&tar).map_err(|e| format!("gzip: {e:?}"))?;
        let tgz = dir.path().join("s.tgz");
        std::fs::write(&tgz, enc.finish().map_err(|e| format!("gzip: {e:?}"))?)
            .map_err(|e| format!("tgz: {e:?}"))?;

        let (out, ds, _) = load_into_fresh_stores(&tgz);
        assert_eq!(
            out.sip_count,
            oa.sip_count + ob.sip_count,
            "{}",
            out.message
        );
        assert_eq!(ds.read().len(), da.read().len() + db.read().len());
        assert!(out.message.contains("2 capture"), "{}", out.message);
        assert!(out.message.contains("1 member not read"), "{}", out.message);
        Ok(())
    }

    /// Opening the dialog clears the previous visit's filter, manual path and
    /// cursor, leaves manual mode, lists the directory, and opens the popup.
    #[test]
    fn opening_the_dialog_resets_the_browser_and_lists_the_directory() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("a.pcap"), b"x")?;
        let mut app = App::new_test();
        app.file_open.dir = dir.path().to_path_buf();
        app.file_open.filter = "zz".to_string();
        app.file_open.manual_mode = true;
        app.file_open.path = "/old".to_string();
        app.file_open.cursor = 2;

        open_file_dialog(&mut app);

        assert_eq!(app.active_popup, Some(Popup::FileOpenDialog));
        assert_eq!(app.file_open.filter, "");
        assert!(!app.file_open.manual_mode);
        assert_eq!(app.file_open.path, "");
        assert_eq!(app.file_open.cursor, 0);
        assert_eq!(app.file_open.dir, dir.path());
        assert!(
            names(&app).contains(&"a.pcap".to_string()),
            "{:?}",
            names(&app)
        );
        Ok(())
    }

    /// When the last-browsed directory no longer exists, the dialog opens on
    /// the working directory instead of an unreadable path.
    #[test]
    fn opening_the_dialog_falls_back_to_the_working_directory() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut app = App::new_test();
        app.file_open.dir = dir.path().join("gone");
        open_file_dialog(&mut app);
        assert_eq!(app.file_open.dir, std::env::current_dir()?);
        assert!(app.file_open.error.is_none(), "the working directory reads");
        Ok(())
    }

    /// A directory that does not exist reports "Cannot read" WITHOUT the
    /// privilege-drop hint (that hint is for permission errors only), and the
    /// listing is replaced by the parent entry alone, so the user can climb
    /// out rather than being shown a previous directory's files.
    #[test]
    fn a_missing_directory_reports_why_and_offers_only_the_way_up() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("a.pcap"), b"x")?;
        let mut app = browser_at(dir.path());
        assert!(names(&app).contains(&"a.pcap".to_string()));

        app.file_open.dir = dir.path().join("missing");
        refresh_file_entries(&mut app);
        let err = app.file_open.error.clone().ok_or("an error is shown")?;
        assert!(err.contains("Cannot read"), "got: {err}");
        assert!(!err.contains("without sudo"), "no privilege hint: {err}");
        assert_eq!(names(&app), vec![".."], "only the way up is listed");
        assert_eq!(app.file_open.entries[0].path, dir.path());
        Ok(())
    }

    /// Dotfiles are hidden unless the filter itself starts with a dot, and
    /// the filter is a case-insensitive substring match.
    #[test]
    fn hidden_entries_are_listed_only_when_the_filter_starts_with_a_dot() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join(".hidden.pcap"), b"x")?;
        std::fs::write(dir.path().join("Shown.pcap"), b"x")?;
        let mut app = browser_at(dir.path());
        assert_eq!(names(&app), vec!["..", "Shown.pcap"]);

        app.file_open.filter = ".h".to_string();
        refresh_file_entries(&mut app);
        assert_eq!(names(&app), vec!["..", ".hidden.pcap"]);

        app.file_open.filter = "SHOWN".to_string();
        refresh_file_entries(&mut app);
        assert_eq!(names(&app), vec!["..", "Shown.pcap"], "case-insensitive");
        Ok(())
    }

    /// The listing puts `..` first, then directories, then files, each group
    /// in case-insensitive alphabetical order.
    #[test]
    fn the_listing_orders_parent_then_directories_then_files_case_insensitively()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("Zdir"))?;
        std::fs::create_dir(dir.path().join("adir"))?;
        std::fs::write(dir.path().join("B.pcap"), b"x")?;
        std::fs::write(dir.path().join("a.pcap"), b"x")?;
        let app = browser_at(dir.path());
        assert_eq!(names(&app), vec!["..", "adir", "Zdir", "a.pcap", "B.pcap"]);
        Ok(())
    }

    /// A symlink to a directory is listed AS a directory (it can be entered),
    /// and a dangling link falls through as a plain file entry.
    #[cfg(unix)]
    #[test]
    fn a_directory_symlink_lists_as_a_directory_and_a_dangling_link_as_a_file()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("real"))?;
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("linkdir"))?;
        std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join("dangling.pcap"))?;
        let app = browser_at(dir.path());
        let entry = |n: &str| {
            app.file_open
                .entries
                .iter()
                .find(|e| e.name == n)
                .ok_or_else(|| format!("{n} not listed: {:?}", names(&app)))
        };
        assert!(
            entry("linkdir")?.is_dir,
            "a directory symlink is a directory"
        );
        assert!(!entry("dangling.pcap")?.is_dir, "a dangling link is not");
        Ok(())
    }

    /// A selection past the end of a shrunken listing is pulled back to the
    /// last row.
    #[test]
    fn the_selection_is_clamped_when_the_listing_shrinks() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("a.pcap"), b"x")?;
        std::fs::write(dir.path().join("b.pcap"), b"x")?;
        let mut app = browser_at(dir.path());
        app.file_open.selected = 10;
        refresh_file_entries(&mut app);
        assert_eq!(app.file_open.selected, 2, "clamped to the last of 3 rows");
        Ok(())
    }

    /// Up/Down move one row, PgUp/PgDn ten, Home/End to the ends — all kept
    /// inside the listing — and a key the browser does not bind changes
    /// nothing.
    #[test]
    fn browser_navigation_keys_move_the_selection_within_the_listing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        for i in 0..15 {
            std::fs::write(dir.path().join(format!("f{i:02}.pcap")), b"x")?;
        }
        let mut app = browser_at(dir.path());
        assert_eq!(app.file_open.entries.len(), 16, "15 files and ..");
        let steps: [(KeyCode, usize); 13] = [
            (KeyCode::Up, 0),
            (KeyCode::Down, 1),
            (KeyCode::Up, 0),
            (KeyCode::Down, 1),
            (KeyCode::PageDown, 11),
            (KeyCode::PageDown, 15),
            (KeyCode::Down, 15),
            (KeyCode::PageUp, 5),
            (KeyCode::PageUp, 0),
            (KeyCode::End, 15),
            (KeyCode::Home, 0),
            (KeyCode::End, 15),
            (KeyCode::F(5), 15),
        ];
        for (code, want) in steps {
            handle_file_open_popup_key(&mut app, key(code));
            assert_eq!(app.file_open.selected, want, "after {code:?}");
        }
        assert_eq!(app.active_popup, Some(Popup::FileOpenDialog));
        assert_eq!(app.file_open.filter, "", "navigation does not type");
        Ok(())
    }

    /// Enter on a directory descends into it: the filter is cleared, the
    /// selection returns to the top, and the new directory is listed.
    #[test]
    fn enter_on_a_directory_descends_into_it_and_clears_the_filter() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("sub"))?;
        std::fs::write(dir.path().join("sub/x.pcap"), b"x")?;
        let mut app = browser_at(dir.path());
        handle_file_open_popup_key(&mut app, key(KeyCode::Char('s')));
        handle_file_open_popup_key(&mut app, key(KeyCode::Char('u')));
        assert_eq!(names(&app), vec!["..", "sub"]);
        app.file_open.selected = 1;

        handle_file_open_popup_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.file_open.dir, dir.path().join("sub"));
        assert_eq!(app.file_open.filter, "", "the filter is per directory");
        assert_eq!(app.file_open.selected, 0);
        assert_eq!(names(&app), vec!["..", "x.pcap"]);
        assert_eq!(
            app.active_popup,
            Some(Popup::FileOpenDialog),
            "still browsing"
        );
        Ok(())
    }

    /// Enter on a capture closes the browser and loads that file in the
    /// background; once polled, its dialogs are in the store and the file is
    /// what a BPF re-scan will re-read.
    #[test]
    fn enter_on_a_capture_loads_it_and_closes_the_browser() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("call.pcap");
        std::fs::copy(fixture("sip_call.pcap"), &path)?;
        let mut app = browser_at(dir.path());
        app.file_open.selected = 1;
        assert_eq!(app.file_open.entries[1].name, "call.pcap");

        handle_file_open_popup_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.active_popup, None, "the browser closes");
        assert!(app.pcap_load.is_some(), "the load runs in the background");
        assert_eq!(app.rescan_path.as_deref(), Some(path.as_path()));
        drain(&mut app);
        assert!(!app.dialog_store.read().is_empty(), "the capture loaded");
        assert!(
            app.status_error
                .as_deref()
                .unwrap_or_default()
                .starts_with("Loaded 7 SIP"),
            "status: {:?}",
            app.status_error
        );
        Ok(())
    }

    /// Enter with nothing listed does nothing: no load, the browser stays.
    #[test]
    fn enter_with_nothing_listed_does_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut app = browser_at(dir.path());
        app.file_open.entries.clear();
        handle_file_open_popup_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.active_popup, Some(Popup::FileOpenDialog));
        assert!(app.pcap_load.is_none());
        assert_eq!(app.file_open.dir, dir.path());
        Ok(())
    }

    /// Backspace trims the filter first; only with the filter empty does it
    /// climb to the parent directory, and each step returns the selection to
    /// the top.
    #[test]
    fn backspace_trims_the_filter_before_climbing_to_the_parent() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("sub"))?;
        let mut app = browser_at(&dir.path().join("sub"));
        app.file_open.filter = "ab".to_string();

        handle_file_open_popup_key(&mut app, key(KeyCode::Backspace));
        assert_eq!(app.file_open.filter, "a");
        assert_eq!(app.file_open.dir, dir.path().join("sub"), "no climb yet");
        handle_file_open_popup_key(&mut app, key(KeyCode::Backspace));
        assert_eq!(app.file_open.filter, "");
        assert_eq!(app.file_open.dir, dir.path().join("sub"), "no climb yet");

        app.file_open.selected = 1;
        handle_file_open_popup_key(&mut app, key(KeyCode::Backspace));
        assert_eq!(app.file_open.dir, dir.path(), "an empty filter climbs");
        assert_eq!(app.file_open.selected, 0, "the climb starts at the top");
        assert_eq!(names(&app), vec!["..", "sub"]);
        Ok(())
    }

    /// Tab switches to manual entry seeded with the browsed directory and a
    /// trailing separator (never doubled), with the cursor at the end; a path
    /// already typed is kept. Tab in manual mode returns to the browser, and
    /// Esc closes the dialog from either mode.
    #[test]
    fn tab_toggles_manual_entry_seeded_with_the_directory() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut app = browser_at(dir.path());
        handle_file_open_popup_key(&mut app, key(KeyCode::Tab));
        let want = format!("{}{}", dir.path().display(), std::path::MAIN_SEPARATOR);
        assert!(app.file_open.manual_mode);
        assert_eq!(app.file_open.path, want);
        assert_eq!(app.file_open.cursor, want.len());

        handle_file_open_popup_key(&mut app, key(KeyCode::Tab));
        assert!(!app.file_open.manual_mode, "Tab returns to the browser");
        assert_eq!(app.file_open.path, want, "the typed path survives");

        app.file_open.path = "keep".to_string();
        app.file_open.cursor = 0;
        handle_file_open_popup_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.file_open.path, "keep", "an existing path is kept");
        assert_eq!(app.file_open.cursor, 4);

        handle_file_open_popup_key(&mut app, key(KeyCode::Esc));
        assert_eq!(app.active_popup, None, "Esc closes from manual mode");

        let mut root = App::new_test();
        root.file_open.dir = std::path::PathBuf::from("/");
        root.active_popup = Some(Popup::FileOpenDialog);
        handle_file_open_popup_key(&mut root, key(KeyCode::Tab));
        assert_eq!(root.file_open.path, "/", "the separator is not doubled");
        Ok(())
    }

    /// In manual entry the cursor steps over whole characters, stops at both
    /// ends, and typing inserts at the cursor; Backspace at the start and an
    /// unbound key change nothing.
    #[test]
    fn manual_entry_cursor_steps_whole_chars_and_stops_at_the_ends() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.active_popup = Some(Popup::FileOpenDialog);
        app.file_open.manual_mode = true;
        app.file_open.path = "aé".to_string();
        app.file_open.cursor = 3;
        let steps: [(KeyCode, usize); 7] = [
            (KeyCode::Left, 1),
            (KeyCode::Left, 0),
            (KeyCode::Left, 0),
            (KeyCode::Right, 1),
            (KeyCode::Right, 3),
            (KeyCode::Right, 3),
            (KeyCode::Home, 0),
        ];
        for (code, want) in steps {
            handle_file_open_popup_key(&mut app, key(code));
            assert_eq!(app.file_open.cursor, want, "after {code:?}");
        }
        handle_file_open_popup_key(&mut app, key(KeyCode::Char('x')));
        assert_eq!(app.file_open.path, "xaé");
        assert_eq!(app.file_open.cursor, 1);
        handle_file_open_popup_key(&mut app, key(KeyCode::End));
        assert_eq!(app.file_open.cursor, "xaé".len());
        handle_file_open_popup_key(&mut app, key(KeyCode::Backspace));
        assert_eq!(app.file_open.path, "xa", "Backspace drops the whole é");
        assert_eq!(app.file_open.cursor, 2);

        app.file_open.cursor = 0;
        handle_file_open_popup_key(&mut app, key(KeyCode::Backspace));
        handle_file_open_popup_key(&mut app, key(KeyCode::F(5)));
        assert_eq!(app.file_open.path, "xa");
        assert_eq!(app.file_open.cursor, 0);
        assert!(app.file_open.manual_mode);
        assert_eq!(app.active_popup, Some(Popup::FileOpenDialog));
        Ok(())
    }

    /// A file that is not a capture reports why it could not be opened and
    /// reads nothing, still labeled with its own name.
    #[test]
    fn a_file_that_is_not_a_capture_reports_why_it_failed_to_open() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("garbage.pcap");
        std::fs::write(&path, b"this is not a packet capture at all")?;
        let (out, ds, ss) = load_into_fresh_stores(&path);
        // The message is not echoed on failure: it is built beside the
        // decryption-secrets summary, and CodeQL reads a panic message as a
        // log (rust/cleartext-logging).
        assert!(
            out.message.starts_with("Failed to open"),
            "the load does not report an open failure"
        );
        assert!(out.failed, "a load that read nothing reports a failure");
        assert_eq!(out.sip_count, 0);
        assert_eq!(out.capture_mode, "Offline (garbage.pcap)");
        assert!(ds.read().is_empty() && ss.read().is_empty());
        Ok(())
    }

    /// A capture with RTP and RTCP but no SIP reports the RTCP count and
    /// opens on the stream list, where playback and export are.
    #[test]
    fn a_media_only_capture_counts_rtcp_and_opens_on_the_stream_list() -> Result<(), TestError> {
        let mut app = App::new_test();
        let path = fixture("turn_relay.pcap");
        begin_pcap_load(
            &mut app,
            path.to_str().ok_or("the path is valid UTF-8")?,
            None,
        );
        drain(&mut app);
        let msg = app.status_error.clone().unwrap_or_default();
        assert!(
            msg.starts_with("Loaded 0 SIP, 150 RTP, 2 RTCP"),
            "got: {msg}"
        );
        assert!(!app.status_is_error(), "a load that worked is not an error");
        assert_eq!(app.current_view, View::StreamList);
        Ok(())
    }

    /// With no load in flight, the tick hook changes nothing.
    #[test]
    fn polling_with_no_load_in_flight_changes_nothing() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.status_error = Some("unrelated".to_string());
        poll_pcap_load(&mut app);
        assert_eq!(app.status_error.as_deref(), Some("unrelated"));
        assert!(app.pcap_load.is_none());
        Ok(())
    }

    /// Opening a capture in the TUI counts a snapped frame exactly as the
    /// headless run does, so the capture-quality view has something to show.
    #[test]
    #[serial_test::serial(undecodable_tally)]
    fn a_snapped_frame_is_counted_when_a_capture_is_opened() -> Result<(), TestError> {
        crate::capture::reset_undecodable_frames();
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("snapped.pcap");
        std::fs::write(&path, crate::test_utils::one_record_pcap(64, 1500))?;

        let _ = load_into_fresh_stores(&path);

        assert_eq!(
            crate::capture::snapped_frames(),
            1,
            "64 of 1500 bytes is a snapped frame"
        );
        crate::capture::reset_undecodable_frames();
        Ok(())
    }
}

/// The password popup and the load that waits on it. Each test's load uses
/// its own session keyring on its own thread, so they run in parallel.
#[cfg(test)]
#[cfg(feature = "archive")]
mod archive_password_tests {
    use super::*;
    use crate::capture::archive::zipped::testutil::{Lock, build};
    use crate::tui::controllers::handle_popup_key;
    use crossterm::event::{KeyEvent, KeyModifiers};

    type TestError = Box<dyn std::error::Error>;

    fn secret(label: &str) -> &'static str {
        crate::test_material::key_str(label)
    }

    /// An AES ZIP of the repo's `sip_call.pcap`, locked with `password`.
    fn locked_zip(dir: &std::path::Path, password: &str) -> Result<std::path::PathBuf, TestError> {
        let pcap = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sip_call.pcap"),
        )
        .map_err(|e| format!("fixture: {e:?}"))?;
        let path = dir.join("evidence.zip");
        std::fs::write(
            &path,
            build(
                &[("calls/call.pcap", &pcap)],
                Lock::Aes(zip::AesMode::Aes256, password.as_bytes()),
            )?,
        )
        .map_err(|e| format!("write: {e:?}"))?;
        Ok(path)
    }

    /// Pump the event-loop hook until `done` says so.
    fn pump_until(app: &mut App, what: &str, done: impl Fn(&App) -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !done(app) {
            assert!(
                std::time::Instant::now() < deadline,
                "{what} never happened"
            );
            poll_pcap_load(app);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn popup_open(app: &App) -> bool {
        app.active_popup == Some(Popup::ArchivePassword)
    }

    fn type_in(app: &mut App, text: &str) {
        for c in text.chars() {
            handle_popup_key(app, KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
    }

    fn press(app: &mut App, code: KeyCode, mods: KeyModifiers) {
        handle_popup_key(app, KeyEvent::new(code, mods));
    }

    fn screen(app: &mut App) -> Result<String, TestError> {
        crate::tui::render::test_support::render_to_string(app, 110, 30)
    }

    #[test]
    fn a_load_parks_on_a_locked_member_and_resumes_with_the_answer() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let trail_path = tmp.path().join("trail.jsonl");
        let zip = locked_zip(tmp.path(), secret("tui-right"))?;
        let mut app = App::new_test();
        app.set_action_trail(Some(Arc::new(
            crate::tui::action_trail::ActionTrail::open(&trail_path)
                .map_err(|e| format!("trail: {e:?}"))?,
        )));
        begin_pcap_load_confirmed(&mut app, &zip.display().to_string(), None);
        pump_until(&mut app, "the popup", popup_open);

        // Masked, one dot per character, and the title does not say visible.
        type_in(&mut app, &secret("tui-wrong")[..10]);
        let text = screen(&mut app)?;
        assert!(text.contains(&"\u{2022}".repeat(10)), "{text}");
        assert!(text.contains("Attempt 1 of 3"), "{text}");
        assert!(!text.contains("password visible"), "{text}");
        assert!(!text.contains(&secret("tui-wrong")[..10]), "{text}");

        // Ctrl-R reveals, and says so.
        press(&mut app, KeyCode::Char('r'), KeyModifiers::CONTROL);
        let text = screen(&mut app)?;
        assert!(text.contains(&secret("tui-wrong")[..10]), "{text}");
        assert!(text.contains("password visible"), "{text}");

        // A wrong attempt re-opens the popup masked, saying it was wrong.
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        pump_until(&mut app, "the second ask", |a| {
            a.archive_entry
                .as_ref()
                .is_some_and(|e| e.request().attempt == 2)
        });
        let text = screen(&mut app)?;
        assert!(text.contains("Wrong password"), "{text}");
        assert!(!text.contains("password visible"), "re-masked: {text}");

        // A paste arrives as one entry, and opens the member.
        handle_paste(&mut app, &format!("{}\n", secret("tui-right")));
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        pump_until(&mut app, "the load", |a| a.pcap_load.is_none());
        assert!(!app.dialog_store.read().is_empty(), "the member was read");
        assert!(!popup_open(&app));
        let status = app.status_error.clone().unwrap_or_default();
        assert!(status.contains("from the archive"), "{status}");

        // The trail says the archive opened, and never what opened it.
        let trail = std::fs::read_to_string(&trail_path).map_err(|e| format!("trail: {e:?}"))?;
        assert!(trail.contains("archive_password_accepted"), "{trail}");
        for label in ["tui-right", "tui-wrong"] {
            assert!(!trail.contains(&secret(label)[..10]), "{trail}");
        }

        // The session remembers the password for this archive, and forgets it
        // the moment another capture opens.
        let remembered = app
            .archive_keyring
            .lock()
            .as_ref()
            .map_or(0, |k| k.remembered_count());
        assert_eq!(remembered, 1);
        let other =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sip_call.pcap");
        begin_pcap_load_confirmed(&mut app, &other.display().to_string(), None);
        let remembered = app
            .archive_keyring
            .lock()
            .as_ref()
            .map_or(0, |k| k.remembered_count());
        assert_eq!(remembered, 0, "cleared on capture change");
        pump_until(&mut app, "the second load", |a| a.pcap_load.is_none());
        Ok(())
    }

    #[test]
    fn esc_skips_the_archive_and_the_load_finishes() -> Result<(), TestError> {
        let tmp = tempfile::tempdir().map_err(|e| format!("tmp: {e:?}"))?;
        let trail_path = tmp.path().join("trail.jsonl");
        let zip = locked_zip(tmp.path(), secret("tui-esc"))?;
        let mut app = App::new_test();
        app.set_action_trail(Some(Arc::new(
            crate::tui::action_trail::ActionTrail::open(&trail_path)
                .map_err(|e| format!("trail: {e:?}"))?,
        )));
        begin_pcap_load_confirmed(&mut app, &zip.display().to_string(), None);
        pump_until(&mut app, "the popup", popup_open);
        press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        pump_until(&mut app, "the load", |a| a.pcap_load.is_none());
        assert!(!popup_open(&app));
        let status = app.status_error.clone().unwrap_or_default();
        assert!(status.contains("encrypted_no_password"), "{status}");
        let trail = std::fs::read_to_string(&trail_path).map_err(|e| format!("trail: {e:?}"))?;
        assert!(trail.contains("archive_locked_members_skipped"), "{trail}");
        Ok(())
    }
}
