// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Key handling for the call list view, its column selector and the
//! clear-calls actions.

use crate::tui::{
    App, AtomicOrdering, ClearKind, KeyCode, KeyEvent, KeyModifiers, Keymap, Popup, RelayStatsMode,
    View, checked_displayed_call_ids, filtered_dialog_count, get_selected_call_id,
    get_selected_dialog_endpoints, open_file_dialog, open_name_dialog_for, open_save_popup,
    tfps_observe,
};

/// Everything the call-list view can do in response to a single key press.
///
/// Produced by `call_list_action` (the pure key→action mapping) and
/// consumed by the `handle_call_list_key` executor, so the binding table
/// is testable without touching any `App` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallListAction {
    /// The configured quit key or Esc — exit the application.
    Quit,
    /// Move the row selection up one row (saturating at the top).
    MoveUp,
    /// Move the row selection down one row (clamped to the displayed count).
    MoveDown,
    /// Jump the row selection to the first row.
    MoveTop,
    /// Jump the row selection to the last displayed row.
    MoveBottom,
    /// Move the row selection up one page.
    PageUp,
    /// Move the row selection down one page (clamped to the displayed count).
    PageDown,
    /// Enter — open the call flow: a merged flow of all checked rows when
    /// two or more are checked, otherwise the cursor row's flow.
    OpenFlow,
    /// Tab — switch to the RTP stream list view.
    SwitchToStreamList,
    /// Space — toggle the checkbox (`[*]`) selection of the cursor row.
    ToggleSelection,
    /// The configured search key or F3 — enter search-input mode (the
    /// existing query is kept for refining).
    Search,
    /// The configured clear key or Ctrl-L — clear the checked dialogs, or
    /// every dialog when none are checked.
    ClearCalls,
    /// F6 or `r` — open the raw view of the selected dialog's first message.
    OpenRaw,
    /// `t` — cycle the timestamp display mode.
    CycleTimestampMode,
    /// `u` — cycle the From/To column display (user / host:port / both).
    CycleFromToMode,
    /// The configured column-selector key — open the column selector popup.
    OpenColumnSelector,
    /// `<` — sort by the previous column.
    SortPrevColumn,
    /// `>` — sort by the next column.
    SortNextColumn,
    /// `Z` — reverse the sort direction.
    ReverseSort,
    /// The configured autoscroll key — toggle follow-newest autoscroll.
    ToggleAutoscroll,
    /// The configured pause key — toggle capture pause (shared flag with
    /// the capture thread).
    TogglePause,
    /// `i` — clear dialogs that do NOT match the active filter.
    ClearNonMatching,
    /// `I` — clear dialogs that DO match the active filter.
    ClearMatching,
    /// The configured help key — open the help view.
    Help,
    /// The configured save key — open the save dialog.
    OpenSaveDialog,
    /// The configured extended-flow key — open the selected call's flow
    /// with multi-leg correlation on.
    OpenExtendedFlow,
    /// The configured filter key — open the filter dialog popup.
    OpenFilterDialog,
    /// The configured settings key — open the settings popup.
    OpenSettings,
    /// F9 — drop the active filter, the filter dialog state, and the
    /// persisted search query.
    ClearFilter,
    /// `O` — open the file-open dialog.
    OpenFileDialog,
    /// `N` — open the Name Address popup for the selected dialog's
    /// endpoints (source focused first).
    NameEndpoints,
    /// `s` — open the statistics view.
    OpenStatistics,
    OpenTalkers,
    OpenCarrierMetrics,
    /// `c` — compare the two checked calls field by field. A no-op with a hint
    /// unless exactly two calls are checked (`Space`).
    CompareDialogs,
    /// `e` — open the per-endpoint rollup for the selected call's source
    /// address: everything that endpoint did across the capture.
    OpenEndpoint,
    /// `h` — open the capture-health panel: the loss, decode and media-path
    /// counters, with a degraded flag.
    OpenCaptureHealth,
    /// `b` — open the call-volume histogram: dialogs per time bucket, as bars.
    OpenCallVolume,
    /// `o` — open the SDP offer/answer timeline of the selected call.
    OpenSdpTimeline,
    /// `f` — open the RFC-conformance findings of the selected call.
    OpenConformance,
    /// `x` — open the TFPS-observe view (the enforcing peer's banned sources and
    /// drop counters). Independent of any selected call.
    OpenTfpsObserve,
    /// `a` — open the security-findings view (the armed detectors' alerts).
    OpenSecurityFindings,
    /// `S` — open the relay-statistics view for the relay's globals (ST8, C1).
    OpenRelayStats,
    /// `B` — show the full BPF capture-filter expression (status line 2
    /// summarizes the auto-generated default).
    OpenBpfFilter,
    /// `D` — open the quality dashboard, remembering the call list as the
    /// return view.
    OpenDashboard,
    /// `T` — open the call timeline of the selected dialog.
    OpenTimeline,
    /// `Y` — copy the filter in force as a `sipnab … --filter '…'` command
    /// line, and show it.
    CopyFilterCommand,
    /// `L` — toggle "last updated last" (order by each dialog's last
    /// message) against the number order.
    ToggleLastUpdateOrder,
    /// `d` — toggle "only dialogs not over" (state not final) against all.
    ToggleOnlyOpen,
}

/// Pure key→action mapping for the call list view (keymap-aware).
///
/// # Arguments
/// * `km` - the active keymap; every rebindable key is honored.
/// * `key` - the key event; the code is matched against the bindings and
///   the CONTROL modifier distinguishes Ctrl-L (clear calls).
///
/// # Returns
/// `None` for keys the view ignores. The arm order is the old
/// handler's match order verbatim — it defines the precedence between a
/// user rebind (keymap guard) and the built-in literals, so a rebind
/// behaves exactly as it always did.
pub fn call_list_action(km: &Keymap, key: KeyEvent) -> Option<CallListAction> {
    use CallListAction::*;
    // Ctrl-L (clear calls, same as F5)
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('l') {
        return Some(ClearCalls);
    }
    Some(match key.code {
        k if k == km.quit || k == KeyCode::Esc => Quit,
        KeyCode::Up | KeyCode::Char('k') => MoveUp,
        KeyCode::Down | KeyCode::Char('j') => MoveDown,
        KeyCode::Home => MoveTop,
        KeyCode::End => MoveBottom,
        KeyCode::PageUp => PageUp,
        KeyCode::PageDown => PageDown,
        KeyCode::Enter => OpenFlow,
        KeyCode::Tab => SwitchToStreamList,
        KeyCode::Char(' ') => ToggleSelection,
        k if k == km.search => Search,
        k if k == km.clear_calls => ClearCalls,
        KeyCode::F(6) | KeyCode::Char('r') => OpenRaw,
        KeyCode::Char('t') => CycleTimestampMode,
        KeyCode::Char('u') => CycleFromToMode,
        k if k == km.column_selector => OpenColumnSelector,
        KeyCode::Char('<') => SortPrevColumn,
        KeyCode::Char('>') => SortNextColumn,
        KeyCode::Char('Z') => ReverseSort,
        k if k == km.autoscroll => ToggleAutoscroll,
        k if k == km.pause => TogglePause,
        KeyCode::Char('i') => ClearNonMatching,
        KeyCode::Char('I') => ClearMatching,
        k if k == km.help => Help,
        k if k == km.save => OpenSaveDialog,
        KeyCode::F(3) => Search, // F3 — same as '/', keeps the query for refining
        k if k == km.extended_flow => OpenExtendedFlow,
        k if k == km.filter => OpenFilterDialog,
        k if k == km.settings => OpenSettings,
        KeyCode::F(9) => ClearFilter,
        KeyCode::Char('O') => OpenFileDialog,
        KeyCode::Char('N') => NameEndpoints,
        KeyCode::Char('s') => OpenStatistics,
        KeyCode::Char('g') => OpenTalkers,
        KeyCode::Char('m') => OpenCarrierMetrics,
        KeyCode::Char('c') => CompareDialogs,
        KeyCode::Char('e') => OpenEndpoint,
        KeyCode::Char('h') => OpenCaptureHealth,
        KeyCode::Char('b') => OpenCallVolume,
        KeyCode::Char('o') => OpenSdpTimeline,
        KeyCode::Char('f') => OpenConformance,
        KeyCode::Char('x') => OpenTfpsObserve,
        KeyCode::Char('a') => OpenSecurityFindings,
        KeyCode::Char('S') => OpenRelayStats,
        KeyCode::Char('B') => OpenBpfFilter,
        KeyCode::Char('D') => OpenDashboard,
        // 't' (lowercase) is the timestamp-mode cycle; the timeline opens
        // on Shift+T so both keep a call-list binding.
        KeyCode::Char('T') => OpenTimeline,
        // `y` copies a message in the call flow; `Y` copies the filter that
        // chose the calls on this list.
        KeyCode::Char('Y') => CopyFilterCommand,
        KeyCode::Char('L') => ToggleLastUpdateOrder,
        KeyCode::Char('d') => ToggleOnlyOpen,
        _ => return None,
    })
}

/// Handle keys in the call list view: route to the column selector while
/// it is open, otherwise map the key to a `CallListAction` and execute.
///
/// # Arguments
/// * `app` - the application state to mutate.
/// * `key` - the key event, mapped via `call_list_action`.
///
/// # Side effects
/// Delegates to `handle_column_selector_key` or
/// `execute_call_list_action`; unbound keys are ignored.
pub(in crate::tui) fn handle_call_list_key(app: &mut App, key: KeyEvent) {
    // Column selector popup captures keys when open
    if app.call_list.column_selector_open {
        handle_column_selector_key(app, key);
        return;
    }
    if let Some(action) = call_list_action(&app.keymap, key) {
        execute_call_list_action(app, action);
    }
}

/// Apply one `CallListAction` to the application state.
///
/// # Side effects
/// Mutates the state named by each variant (see `CallListAction`):
/// navigation moves `app.call_list` over the displayed row count, the
/// open/switch variants change `app.current_view` or `app.active_popup`
/// (flow openers also reset the call-flow view state, and `OpenRaw`
/// records the call list as the return view), the display-mode cycles
/// update their mode plus the status line, `TogglePause` also stores the
/// shared `paused_flag` for the capture thread, and the clear variants
/// remove dialogs from the stores under write locks.
fn execute_call_list_action(app: &mut App, action: CallListAction) {
    let dialog_count = filtered_dialog_count(app);
    match action {
        CallListAction::Quit => crate::tui::controllers::quit_confirm::request_quit(app),
        CallListAction::MoveUp => app.call_list.move_up(),
        CallListAction::MoveDown => app.call_list.move_down(dialog_count),
        CallListAction::MoveTop => app.call_list.move_to_top(),
        CallListAction::MoveBottom => app.call_list.move_to_bottom(dialog_count),
        CallListAction::PageUp => app.call_list.page_up(),
        CallListAction::PageDown => app.call_list.page_down(dialog_count),
        CallListAction::OpenFlow => {
            // Two or more checked (`[*]`) rows: one flow merging ALL of them.
            // Otherwise the classic single-dialog flow of the cursor row.
            let checked = checked_displayed_call_ids(app);
            if checked.len() >= 2 {
                let anchor = checked[0].clone();
                app.reset_call_flow_view_state();
                app.flow.merged_calls = checked;
                app.current_view = View::CallFlow(anchor);
            } else if let Some(call_id) = get_selected_call_id(app) {
                app.reset_call_flow_view_state();
                app.current_view = View::CallFlow(call_id);
            }
        }
        CallListAction::SwitchToStreamList => app.open_stream_list_unscoped(),
        CallListAction::ToggleSelection => {
            if let Some(cid) = get_selected_call_id(app) {
                app.call_list.toggle_selection(&cid);
            }
        }
        CallListAction::Search => {
            // Keep the existing query so it can be refined.
            app.search_active = true;
        }
        CallListAction::ClearCalls => crate::tui::controllers::request_clear(app, ClearKind::Calls),
        CallListAction::OpenRaw => {
            // Raw view for the selected dialog's first message
            if let Some(call_id) = get_selected_call_id(app) {
                app.raw_msg_scroll = 0;
                app.raw_msg_return_view = Some(View::CallList);
                app.current_view = View::RawMessage {
                    call_id,
                    message_index: 0,
                };
            }
        }
        CallListAction::CycleTimestampMode => {
            app.timestamp_mode = app.timestamp_mode.next();
            app.status_error = Some(app.timestamp_mode.label());
        }
        CallListAction::CycleFromToMode => {
            // Cycle From/To column display (user / host:port / both)
            app.from_to_mode = app.from_to_mode.next();
            app.status_error = Some(app.from_to_mode.label().to_string());
        }
        CallListAction::OpenColumnSelector => {
            app.call_list.column_selector_open = true;
            app.call_list.column_selector_cursor = 0;
        }
        CallListAction::SortPrevColumn => app.call_list.sort_prev_column(),
        CallListAction::SortNextColumn => app.call_list.sort_next_column(),
        CallListAction::ReverseSort => app.call_list.reverse_sort(),
        CallListAction::ToggleLastUpdateOrder => app.call_list.toggle_last_update_order(),
        CallListAction::ToggleOnlyOpen => {
            app.call_list.only_open = !app.call_list.only_open;
        }
        CallListAction::ToggleAutoscroll => {
            app.call_list.autoscroll = !app.call_list.autoscroll;
        }
        CallListAction::TogglePause => {
            app.paused = !app.paused;
            app.paused_flag.store(app.paused, AtomicOrdering::Relaxed);
        }
        CallListAction::ClearNonMatching => {
            crate::tui::controllers::request_clear(app, ClearKind::NonMatching)
        }
        CallListAction::ClearMatching => {
            crate::tui::controllers::request_clear(app, ClearKind::Matching)
        }
        CallListAction::Help => app.current_view = View::Help,
        CallListAction::OpenSaveDialog => open_save_popup(app),
        CallListAction::OpenExtendedFlow => {
            if let Some(call_id) = get_selected_call_id(app) {
                app.flow.extended = true;
                app.reset_call_flow_view_state();
                app.current_view = View::CallFlow(call_id);
            }
        }
        CallListAction::OpenFilterDialog => {
            // Always open the filter dialog (state is preserved)
            crate::tui::controllers::filter_dialog::open_filter_dialog(app);
        }
        CallListAction::OpenSettings => {
            app.settings_dialog.focused_item = 0;
            app.active_popup = Some(Popup::SettingsDialog);
        }
        CallListAction::ClearFilter => {
            app.filter_dialog.clear();
            // The persisted search query narrows the list exactly like the
            // filter does; "clear filter" must drop every narrowing input
            // or the list stays mysteriously incomplete.
            app.search_query.clear();
            app.status_error = None;
            // Last, so a failed trail write's warning is not erased by the
            // status reset above -- see `App::clear_active_filter`.
            app.clear_active_filter();
        }
        CallListAction::OpenFileDialog => open_file_dialog(app),
        CallListAction::NameEndpoints => {
            // Name the selected dialog's endpoints (source focused; Tab -> dest).
            if let Some((src, dst)) = get_selected_dialog_endpoints(app) {
                open_name_dialog_for(app, vec![src, dst], 0);
            }
        }
        CallListAction::OpenStatistics => {
            app.stats_scroll = 0;
            app.current_view = View::Statistics;
        }
        CallListAction::OpenTalkers => {
            app.talkers_scroll = 0;
            app.current_view = View::Talkers;
        }
        CallListAction::OpenCarrierMetrics => {
            app.carrier_metrics_scroll = 0;
            app.current_view = View::CarrierMetrics;
        }
        CallListAction::CompareDialogs => {
            // Reuse the existing checked-row selection (`Space`), already shown
            // as `[*]`, so no separate mark state is needed. Exactly two calls
            // define the comparison; anything else leaves a hint and does not
            // switch views.
            let checked = checked_displayed_call_ids(app);
            if checked.len() == 2 {
                app.compare_scroll = 0;
                app.current_view = View::CompareDialogs {
                    a: checked[0].clone(),
                    b: checked[1].clone(),
                };
            } else {
                app.set_status_error("Check exactly two calls with Space to compare them");
            }
        }
        CallListAction::OpenEndpoint => {
            // The rollup is keyed on the selected call's SOURCE address (where
            // the dialog opened). Reset the cache so it recomputes for this
            // endpoint rather than serving a previously-opened one's text.
            if let Some(call_id) = get_selected_call_id(app) {
                let ip = {
                    let store = app.dialog_store.read();
                    store.get(&call_id).map(|d| d.src_addr.to_string())
                };
                if let Some(ip) = ip {
                    app.endpoint_scroll = 0;
                    app.endpoint.key = None;
                    app.endpoint.text.clear();
                    app.current_view = View::EndpointRollup { ip };
                }
            }
        }
        CallListAction::OpenCaptureHealth => {
            app.capture_health_scroll = 0;
            app.current_view = View::CaptureHealth;
        }
        CallListAction::OpenCallVolume => {
            app.call_volume_scroll = 0;
            app.current_view = View::CallVolume;
        }
        CallListAction::OpenSdpTimeline => {
            if let Some(call_id) = get_selected_call_id(app) {
                app.sdp_timeline_scroll = 0;
                app.current_view = View::SdpTimeline { call_id };
            }
        }
        CallListAction::OpenConformance => {
            if let Some(call_id) = get_selected_call_id(app) {
                app.conformance_scroll = 0;
                app.current_view = View::Conformance { call_id };
            }
        }
        CallListAction::OpenTfpsObserve => {
            app.tfps_scroll = 0;
            // Reset the worker cache so the view asks afresh rather than showing
            // a prior facet's text before the new ask lands.
            app.tfps = tfps_observe::TfpsCache::default();
            app.current_view = View::TfpsObserve {
                mode: tfps_observe::TfpsMode::default(),
            };
        }
        CallListAction::OpenSecurityFindings => {
            app.security_scroll = 0;
            app.current_view = View::SecurityFindings;
        }
        CallListAction::OpenRelayStats => {
            app.relay_stats_scroll = 0;
            app.current_view = View::RelayStats {
                call_id: None,
                mode: RelayStatsMode::Counters,
            };
        }
        CallListAction::OpenBpfFilter => {
            app.current_view = View::BpfFilter;
        }
        CallListAction::OpenDashboard => {
            app.dashboard_selected = 0;
            app.dashboard_return_view = Some(View::CallList);
            app.current_view = View::QualityDashboard;
        }
        CallListAction::OpenTimeline => {
            if let Some(call_id) = get_selected_call_id(app) {
                app.current_view = View::CallTimeline(call_id);
            }
        }
        CallListAction::CopyFilterCommand => {
            crate::tui::controllers::command_line::copy_filter_command(app);
        }
    }
}

/// Handle keys when the column selector popup is open.
///
/// # Arguments
/// * `app` - the application state to mutate.
/// * `key` - the key event, matched directly (no keymap bindings).
///
/// # Side effects
/// Tab/Down/j and Shift-Tab/Up/k move the selector cursor (`option_step`'s
/// column rule), Space toggles the cursor column's visibility, `s` persists
/// the layout via `save_columns`, and Enter/Esc close the selector. Other
/// keys are ignored.
pub(in crate::tui) fn handle_column_selector_key(app: &mut App, key: KeyEvent) {
    use crate::tui::controllers::{OptionAxis, Step, option_step};
    if let Some(step) = option_step(key.code, OptionAxis::Column) {
        match step {
            Step::Prev => app.call_list.column_selector_up(),
            Step::Next => app.call_list.column_selector_down(),
        }
        return;
    }
    match key.code {
        KeyCode::Char('k') => app.call_list.column_selector_up(),
        KeyCode::Char('j') => app.call_list.column_selector_down(),
        KeyCode::Char(' ') => app.call_list.toggle_column_visibility(),
        KeyCode::Char('s') => save_columns(app),
        KeyCode::Enter | KeyCode::Esc => {
            app.call_list.column_selector_open = false;
        }
        _ => {}
    }
}

/// Persist the current column layout to `[display] visible_columns` in the
/// user's sipnabrc, then close the selector. Reports the outcome on the status
/// line. A no-op (with an error message) when no config path is available.
///
/// # Side effects
/// Closes the column selector, writes the config file at
/// `app.column_config_path`, and sets `app.status_error` to the result.
pub(in crate::tui) fn save_columns(app: &mut App) {
    app.call_list.column_selector_open = false;
    let cols = app.call_list.visible_column_names();
    let path = match app.column_config_path.clone() {
        Ok(path) => path,
        Err(why) => {
            app.set_status_error(format!("Columns {why}"));
            return;
        }
    };
    match crate::config::write_display_columns_file(&path, &cols) {
        Ok(()) => app.status_error = Some(format!("Saved columns to {}", path.display())),
        Err(e) => app.set_status_error(format!("Save columns failed: {e}")),
    }
}

/// Clear calls from the dialog and stream stores.
///
/// If any rows are multi-selected, only those dialogs are removed.
/// Otherwise all dialogs are cleared.
///
/// # Side effects
/// Removes dialogs (and, on a full clear, streams) under store write
/// locks, drops the checkbox selections, moves the cursor to the top on
/// a full clear, and reports the cleared count on the status line.
pub(in crate::tui) fn clear_calls(app: &mut App) {
    let selected_ids: Vec<String> = app.call_list.selected_rows().iter().cloned().collect();

    if selected_ids.is_empty() {
        // Clear everything
        let count = {
            let mut ds = app.dialog_store.write();
            let n = ds.len();
            ds.clear();
            n
        };
        app.stream_store.write().clear();
        app.call_list.clear_selections();
        app.call_list.move_to_top();
        app.status_error = Some(format!(
            "Cleared {}",
            crate::tui::count_noun(count, "dialog", "dialogs")
        ));
    } else {
        // Checkmarks are Call-ID keyed: remove exactly the checked calls,
        // keeping only the ones that still exist (for an honest count).
        let call_ids_to_remove: Vec<String> = {
            let store = app.dialog_store.read();
            selected_ids
                .into_iter()
                .filter(|cid| store.get(cid).is_some())
                .collect()
        };

        let count = call_ids_to_remove.len();
        {
            // O(n+m) membership: a Vec::contains inside retain is O(n·m).
            let remove: std::collections::HashSet<&str> =
                call_ids_to_remove.iter().map(String::as_str).collect();
            let mut ds = app.dialog_store.write();
            ds.retain(|d| !remove.contains(d.call_id.as_str()));
        }
        app.call_list.clear_selections();
        app.status_error = Some(format!(
            "Cleared {}",
            crate::tui::count_noun(count, "dialog", "dialogs")
        ));
    }
}

/// Clear calls that do NOT match the current filter (keep matching ones).
///
/// # Side effects
/// A no-op without an active filter. Otherwise removes the non-matching
/// dialogs under a store write lock, drops the checkbox selections,
/// moves the cursor to the top, and reports the removed count on the
/// status line.
pub(in crate::tui) fn clear_non_matching(app: &mut App) {
    let filter = match &app.active_filter {
        Some(f) => f.clone(),
        None => return, // no filter active, do nothing
    };

    let removed = {
        // Judge each dialog against its real RTP streams so stream-criteria
        // filters (rtp.codec/mos/jitter/loss) classify correctly; the empty
        // slice made a stream-matching dialog look non-matching and deleted
        // it. Lock order is dialog-then-stream, matching the rest of the app.
        let mut ds = app.dialog_store.write();
        let ss = app.stream_store.read();
        let capture = crate::rtp::diagnosis::CaptureMedia::of_store(&ss);
        // The same delay term the call list and the detail pane score with, so
        // a destructive `rtp.mos` filter removes the calls the operator was
        // looking at rather than a set scored on a guessed 100 ms path.
        let delay = crate::rtp::quality::MosDelay::of_run(app.declared_one_way_delay_ms, &ss);
        let before = ds.len();
        // One grouping of the streams for the whole pass: a scan of the
        // stream store per dialog, under the dialog store's write lock,
        // stalled the capture for dialogs x streams steps.
        let by_call = ss.by_call();
        ds.retain(|d| filter.matches_dialog(d, by_call.of(&d.call_id), capture, delay));
        before - ds.len()
    };
    app.call_list.clear_selections();
    app.call_list.move_to_top();
    app.status_error = Some(format!(
        "Cleared {}",
        crate::tui::count_noun(removed, "non-matching dialog", "non-matching dialogs")
    ));
}

/// Clear calls that DO match the current filter (keep non-matching ones).
///
/// # Side effects
/// A no-op without an active filter. Otherwise removes the matching
/// dialogs under a store write lock, drops the checkbox selections,
/// moves the cursor to the top, and reports the removed count on the
/// status line.
pub(in crate::tui) fn clear_matching(app: &mut App) {
    let filter = match &app.active_filter {
        Some(f) => f.clone(),
        None => return, // no filter active, do nothing
    };

    let removed = {
        // Judge each dialog against its real RTP streams (see
        // clear_non_matching): the empty slice made a stream-matching dialog
        // look non-matching, so it wrongly survived a "clear matching".
        let mut ds = app.dialog_store.write();
        let ss = app.stream_store.read();
        let capture = crate::rtp::diagnosis::CaptureMedia::of_store(&ss);
        // The same delay term the call list and the detail pane score with, so
        // a destructive `rtp.mos` filter removes the calls the operator was
        // looking at rather than a set scored on a guessed 100 ms path.
        let delay = crate::rtp::quality::MosDelay::of_run(app.declared_one_way_delay_ms, &ss);
        let before = ds.len();
        // One grouping of the streams for the whole pass (see
        // clear_non_matching).
        let by_call = ss.by_call();
        ds.retain(|d| !filter.matches_dialog(d, by_call.of(&d.call_id), capture, delay));
        before - ds.len()
    };
    app.call_list.clear_selections();
    app.call_list.move_to_top();
    app.status_error = Some(format!(
        "Cleared {}",
        crate::tui::count_noun(removed, "matching dialog", "matching dialogs")
    ));
}

/// Unit tests for the call-list key handling, column selector, and the
/// clear-calls variants.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::controllers::test_support::*;

    type TestError = Box<dyn std::error::Error>;

    /// A filter with stream criteria must judge dialogs using their real RTP
    /// streams: `clear_non_matching` must not delete a dialog that matches
    /// only via its stream. The old `&[]` shortcut evaluated `rtp.codec` with
    /// no streams, so the dialog was misclassified as non-matching and wiped.
    #[test]
    fn clear_non_matching_uses_dialog_streams_not_empty_slice() -> Result<(), TestError> {
        use crate::capture::parse::{ParsedPacket, TransportProto};
        let t0 = base_ts();
        let mut app = App::with_processed_messages(vec![
            make_invite("call-1@test", "1001", "1002", t0)?,
            make_ok("call-1@test", t0 + chrono::TimeDelta::seconds(1))?,
        ]);

        // Inject a PCMU (PT 0) RTP stream and associate it with call-1.
        let mut data = vec![
            0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78,
        ];
        data.extend_from_slice(&[0xAA; 160]);
        let rtp = crate::rtp::parser::parse_rtp_header(&data)?;
        let parsed = ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: t0,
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
        {
            let mut ss = app.stream_store.write();
            ss.process_rtp(&parsed, &rtp, t0);
            ss.link_to_dialog(addr_b(), 30000, "call-1@test");
        }

        // Filter that matches ONLY via the stream's codec.
        app.active_filter = Some(crate::sip::dsl::FilterExpr::parse("rtp.codec == 'PCMU'")?);

        clear_non_matching(&mut app);

        assert_eq!(
            app.dialog_store.read().len(),
            1,
            "a dialog matching only via its RTP stream must survive clear_non_matching"
        );
        Ok(())
    }

    /// An app over [`crate::test_utils::calls_with_media`] with `filter` on.
    fn app_with_media(n: u8, filter: &str) -> Result<App, TestError> {
        let (ds, ss) = crate::test_utils::calls_with_media(n)?;
        let mut app = App::new_test();
        *app.dialog_store.write() = ds;
        *app.stream_store.write() = ss;
        app.active_filter = Some(crate::sip::dsl::FilterExpr::parse(filter)?);
        Ok(app)
    }

    /// The `streams_for` calls `f` makes on this thread.
    fn streams_for_calls_during(f: impl FnOnce()) -> usize {
        crate::rtp::stream_store::STREAMS_FOR_CALLS.with(|c| c.set(0));
        f();
        crate::rtp::stream_store::STREAMS_FOR_CALLS.with(std::cell::Cell::get)
    }

    /// Clearing the non-matching dialogs reads each dialog's streams from one
    /// grouping of the store. It holds the dialog store's write lock, so a
    /// pass over every stream per dialog stalled the capture for that long.
    #[test]
    fn clear_non_matching_groups_the_streams_once_not_once_per_dialog() -> Result<(), TestError> {
        let mut app = app_with_media(6, "rtp.packets > 0")?;
        let scans = streams_for_calls_during(|| clear_non_matching(&mut app));
        assert_eq!(scans, 0, "no per-dialog scan of the stream store");
        assert_eq!(
            app.dialog_store.read().len(),
            6,
            "every dialog matches through its stream, so none is cleared"
        );
        Ok(())
    }

    /// Clearing the matching dialogs reads each dialog's streams from one
    /// grouping of the store, and still clears every dialog that matches
    /// through its stream.
    #[test]
    fn clear_matching_groups_the_streams_once_not_once_per_dialog() -> Result<(), TestError> {
        let mut app = app_with_media(6, "rtp.packets > 0")?;
        let scans = streams_for_calls_during(|| clear_matching(&mut app));
        assert_eq!(scans, 0, "no per-dialog scan of the stream store");
        assert_eq!(
            app.dialog_store.read().len(),
            0,
            "every dialog matches through its stream, so all are cleared"
        );
        Ok(())
    }

    /// Saving columns with no config path closes the selector and reports
    /// an error instead of writing anywhere.
    #[test]
    fn save_columns_without_config_path_reports_error() -> Result<(), TestError> {
        // Default test App has no column_config_path → save is a safe no-op
        // that surfaces an error rather than writing anywhere.
        let mut app = App::new_test();
        app.call_list.column_selector_open = true;
        handle_call_list_key(&mut app, key(KeyCode::Char('s')));
        assert!(!app.call_list.column_selector_open, "selector should close");
        assert!(
            app.status_error
                .as_deref()
                .unwrap_or("")
                .contains("Columns not saved: no config file for this session"),
            "got: {:?}",
            app.status_error
        );
        Ok(())
    }

    /// A refused save target (the run loaded /etc/sipnab/sipnab.toml) reaches
    /// the status line word for word, and nothing is written.
    #[test]
    fn a_refused_save_says_why_and_writes_nothing() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut app = App::new_test();
        app.set_column_save_target(Err(format!(
            "not saved: the settings in use come from {}",
            crate::config::SYSTEM_CONFIG_PATH
        )));
        app.call_list.column_selector_open = true;
        handle_call_list_key(&mut app, key(KeyCode::Char('s')));
        assert_eq!(
            app.status_error.as_deref(),
            Some("Columns not saved: the settings in use come from /etc/sipnab/sipnab.toml")
        );
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0, "nothing written");
        Ok(())
    }

    /// `s` in the selector persists the visible layout; the written
    /// config reloads with the hidden column absent.
    #[test]
    fn save_columns_writes_visible_layout_to_config() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sub/sipnab.toml");
        let mut app = App::new_test();
        app.set_column_config_path(Some(path.clone()));

        // Hide the first column ("#") via the selector, then save with `s`.
        app.call_list.column_selector_open = true;
        app.call_list.column_selector_cursor = 0;
        handle_call_list_key(&mut app, key(KeyCode::Char(' '))); // toggle "#" off
        handle_call_list_key(&mut app, key(KeyCode::Char('s'))); // save

        assert!(!app.call_list.column_selector_open);
        assert!(
            app.status_error
                .as_deref()
                .unwrap_or("")
                .contains("Saved columns")
        );

        // The written config reloads with "#" hidden and the other 10 present.
        let cfg = crate::config::Config::load(
            Some(path.to_str().ok_or("to_str() returned None")?),
            false,
        )?
        .config;
        let cols = cfg
            .display
            .visible_columns
            .ok_or("visible_columns written")?;
        assert_eq!(cols.len(), 10);
        assert!(
            !cols.iter().any(|c| c == "#"),
            "hidden column must be absent"
        );
        assert!(cols.iter().any(|c| c == "Method"));
        Ok(())
    }

    /// Saving the columns (and the names) writes only its own key: the
    /// session's `[display]` defaults never land in the user's file, so the
    /// file keeps meaning "what the user chose".
    #[test]
    fn config_writers_never_write_display_defaults() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sipnab.toml");
        std::fs::write(&path, "[display]\nfold = false\n")?;
        let mut app = App::new_test();
        app.apply_display_prefs(crate::tui::DisplayPrefs::mode_default(true));
        app.set_column_config_path(Some(path.clone()));
        app.call_list.column_selector_open = true;
        handle_call_list_key(&mut app, key(KeyCode::Char('s')));
        crate::config::write_manual_mappings_file(
            &path,
            &[("10.0.0.1".to_string(), "pbx".to_string())],
        )?;

        let doc: toml::Table = std::fs::read_to_string(&path)?.parse()?;
        let display = doc
            .get("display")
            .and_then(|d| d.as_table())
            .ok_or("[display] kept")?;
        let mut keys: Vec<&str> = display.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["fold", "visible_columns"],
            "saving the columns keeps the other [display] keys"
        );
        Ok(())
    }

    /// `u` cycles the From/To display through all four modes and back,
    /// announcing each on the status line.
    #[test]
    fn call_list_u_cycles_from_to_mode() -> Result<(), TestError> {
        let mut app = App::new_test();
        assert_eq!(app.from_to_mode(), crate::tui::FromToMode::Default);
        handle_call_list_key(&mut app, key(KeyCode::Char('u')));
        assert_eq!(app.from_to_mode(), crate::tui::FromToMode::HostPort);
        // Status line reflects the new mode.
        assert!(
            app.status_error
                .as_deref()
                .unwrap_or("")
                .contains("From/To")
        );
        // Cycles through all four back to Default.
        handle_call_list_key(&mut app, key(KeyCode::Char('u')));
        handle_call_list_key(&mut app, key(KeyCode::Char('u')));
        handle_call_list_key(&mut app, key(KeyCode::Char('u')));
        assert_eq!(app.from_to_mode(), crate::tui::FromToMode::Default);
        Ok(())
    }

    /// The key→action mapping is pure and keymap-aware: rebinding quit to
    /// 'x' must map 'x' (and no longer 'q') without touching any App state.
    #[test]
    fn call_list_action_honors_remapped_quit_key() -> Result<(), TestError> {
        let km = Keymap {
            quit: KeyCode::Char('x'),
            ..Default::default()
        };
        assert_eq!(
            call_list_action(&km, key(KeyCode::Char('x'))),
            Some(CallListAction::Quit)
        );
        assert_eq!(
            call_list_action(&km, key(KeyCode::Char('q'))),
            None,
            "the old quit key must be unbound after a rebind"
        );
        // Esc quits regardless of the keymap.
        assert_eq!(
            call_list_action(&km, key(KeyCode::Esc)),
            Some(CallListAction::Quit)
        );
        Ok(())
    }

    /// A rebind can never be shadowed by a built-in literal: the keymap
    /// arms keep their original precedence order relative to the literals.
    #[test]
    fn call_list_action_literal_precedes_later_keymap_arm() -> Result<(), TestError> {
        // 't' is the (earlier) timestamp-cycle literal; rebinding save to
        // 't' must lose to it, exactly as the old match-arm order did.
        let km = Keymap {
            save: KeyCode::Char('t'),
            ..Default::default()
        };
        assert_eq!(
            call_list_action(&km, key(KeyCode::Char('t'))),
            Some(CallListAction::CycleTimestampMode)
        );
        Ok(())
    }

    /// `N` opens the Name Address popup with the source endpoint focused.
    #[test]
    fn call_list_shift_n_opens_name_dialog_for_source() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::Char('N')));
        assert_eq!(app.active_popup, Some(Popup::NameAddress));
        // The source endpoint is focused first (Tab switches to the dest).
        assert_eq!(app.name_dialog.active_ip(), "10.0.0.1");
        Ok(())
    }

    /// Down/j and Up/k move the row selection one row at a time.
    #[test]
    fn call_list_down_up_navigation() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        assert_eq!(app.call_list.selected(), 0);
        handle_call_list_key(&mut app, key(KeyCode::Down));
        assert_eq!(app.call_list.selected(), 1);
        handle_call_list_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.call_list.selected(), 2);
        handle_call_list_key(&mut app, key(KeyCode::Up));
        assert_eq!(app.call_list.selected(), 1);
        handle_call_list_key(&mut app, key(KeyCode::Char('k')));
        assert_eq!(app.call_list.selected(), 0);
        Ok(())
    }

    /// Home/End jump the selection to the first/last row.
    #[test]
    fn call_list_home_end() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::End));
        assert_eq!(app.call_list.selected(), 2);
        handle_call_list_key(&mut app, key(KeyCode::Home));
        assert_eq!(app.call_list.selected(), 0);
        Ok(())
    }

    /// PageDown/PageUp page the selection, clamping at both ends.
    #[test]
    fn call_list_page_down_up() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::PageDown));
        // clamps to last (idx 2)
        assert_eq!(app.call_list.selected(), 2);
        handle_call_list_key(&mut app, key(KeyCode::PageUp));
        assert_eq!(app.call_list.selected(), 0);
        Ok(())
    }

    /// Enter opens the call flow of the highlighted row.
    #[test]
    fn call_list_enter_opens_flow() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::Enter));
        assert!(matches!(app.current_view, View::CallFlow(_)));
        Ok(())
    }

    /// Enter on an empty list is a no-op (no view change, no panic).
    #[test]
    fn call_list_enter_empty_noop() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.current_view, View::CallList);
        Ok(())
    }

    /// Tab switches to the stream list view.
    #[test]
    fn call_list_tab_to_stream_list() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.current_view, View::StreamList);
        Ok(())
    }

    /// Space checks the highlighted row ([*] multi-selection).
    #[test]
    fn call_list_space_toggles_selection() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        assert_eq!(app.call_list.selected_rows_count(), 0);
        handle_call_list_key(&mut app, key(KeyCode::Char(' ')));
        assert_eq!(app.call_list.selected_rows_count(), 1);
        Ok(())
    }

    /// Esc from the top-level call list quits the app.
    #[test]
    fn call_list_esc_asks_before_quitting() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::Esc));
        assert!(
            !app.should_quit,
            "Esc opens the confirmation rather than ending the session -- \
             issue #283"
        );
        assert_eq!(app.active_popup, Some(Popup::QuitConfirm));
        Ok(())
    }

    /// Ctrl-L clears every dialog (alias for the clear-calls key).
    #[test]
    fn call_list_ctrl_l_clears() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        // From a file the clear is immediate. During a live capture it asks
        // first (controllers::clear_confirm).
        app.set_capture_mode("Offline (calls.pcap)".to_string());
        handle_call_list_key(&mut app, key_mod(KeyCode::Char('l'), KeyModifiers::CONTROL));
        assert_eq!(app.dialog_store.read().len(), 0);
        Ok(())
    }

    /// F6 opens the raw view of the selected dialog's first message.
    #[test]
    fn call_list_f6_opens_raw() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::F(6)));
        assert!(matches!(app.current_view, View::RawMessage { .. }));
        Ok(())
    }

    /// `r` opens the raw view (alias for F6).
    #[test]
    fn call_list_r_opens_raw() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::Char('r')));
        assert!(matches!(app.current_view, View::RawMessage { .. }));
        Ok(())
    }

    /// `t` cycles the timestamp mode and announces it on the status line.
    #[test]
    fn call_list_t_cycles_timestamp() -> Result<(), TestError> {
        let mut app = App::new_test();
        let before = app.timestamp_mode;
        handle_call_list_key(&mut app, key(KeyCode::Char('t')));
        assert_ne!(app.timestamp_mode, before);
        assert!(app.status_error.is_some());
        Ok(())
    }

    /// `<`/`>` move the sort column and `Z` reverses the direction.
    #[test]
    fn call_list_sort_prev_next_reverse() -> Result<(), TestError> {
        let mut app = App::new_test();
        let start = app.call_list.sort_column();
        handle_call_list_key(&mut app, key(KeyCode::Char('>')));
        assert_ne!(app.call_list.sort_column(), start);
        handle_call_list_key(&mut app, key(KeyCode::Char('<')));
        assert_eq!(app.call_list.sort_column(), start);
        let asc = app.call_list.sort_ascending();
        handle_call_list_key(&mut app, key(KeyCode::Char('Z')));
        assert_ne!(app.call_list.sort_ascending(), asc);
        Ok(())
    }

    /// The autoscroll key toggles follow-newest autoscroll.
    #[test]
    fn call_list_a_toggles_autoscroll() -> Result<(), TestError> {
        let mut app = App::new_test();
        let before = app.call_list.autoscroll;
        handle_call_list_key(&mut app, key(KeyCode::Char('A')));
        assert_ne!(app.call_list.autoscroll, before);
        Ok(())
    }

    /// The pause key toggles capture pause.
    #[test]
    fn call_list_p_toggles_pause() -> Result<(), TestError> {
        let mut app = App::new_test();
        assert!(!app.paused);
        handle_call_list_key(&mut app, key(KeyCode::Char('p')));
        assert!(app.paused);
        Ok(())
    }

    /// `B` opens the full-BPF-filter view.
    #[test]
    fn call_list_b_opens_the_bpf_filter_view() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::Char('B')));
        assert_eq!(app.current_view, View::BpfFilter);
        Ok(())
    }

    /// F1/F2/F7/F8 open help, save, filter, and settings respectively.
    #[test]
    fn call_list_help_save_filter_settings() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::F(1)));
        assert_eq!(app.current_view, View::Help);

        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::F(2)));
        assert_eq!(app.active_popup, Some(Popup::SaveDialog));

        let mut app = App::new_test();
        let mut defs = std::collections::BTreeMap::new();
        defs.insert("west".to_string(), "src.ip == '10.0.0.1'".to_string());
        defs.insert("sales".to_string(), "to.user == '7000'".to_string());
        app.named_filters = crate::sip::named_filters::NamedFilters::resolve(
            &defs,
            &crate::sip::dsl::AliasThresholds::default(),
        )?;
        handle_call_list_key(&mut app, key(KeyCode::F(7)));
        assert_eq!(app.active_popup, Some(Popup::FilterDialog));
        assert_eq!(
            app.filter_dialog.known_names,
            vec!["sales".to_string(), "west".to_string()],
            "F7 offers the run's [filters] names"
        );

        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::F(8)));
        assert_eq!(app.active_popup, Some(Popup::SettingsDialog));
        Ok(())
    }

    /// Both `/` and F3 enter search-input mode.
    #[test]
    fn call_list_search_via_slash_and_f3() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::Char('/')));
        assert!(app.search_active);

        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::F(3)));
        assert!(app.search_active);
        Ok(())
    }

    /// F10 opens the column selector popup.
    #[test]
    fn call_list_f10_opens_column_selector() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::F(10)));
        assert!(app.call_list.column_selector_open);
        Ok(())
    }

    /// F9 drops the active filter and its display text.
    #[test]
    fn call_list_f9_clears_filter() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        app.active_filter_text = "x".to_string();
        handle_call_list_key(&mut app, key(KeyCode::F(9)));
        assert!(app.active_filter.is_none());
        assert!(app.active_filter_text.is_empty());
        Ok(())
    }

    /// F9 also drops the persisted search query — the documented
    /// "clear active filter **and** persisted search" behavior, and the
    /// reference the call-flow F9 is aligned to (both views bind F9 to the
    /// same "clear every narrowing input" action).
    #[test]
    fn call_list_f9_clears_persisted_search() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        app.search_query = "5595".to_string();
        handle_call_list_key(&mut app, key(KeyCode::F(9)));
        assert!(
            app.search_query.is_empty(),
            "F9 must clear the persisted search query"
        );
        Ok(())
    }

    /// `s` opens the statistics view.
    #[test]
    fn call_list_s_opens_statistics() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::Char('s')));
        assert_eq!(app.current_view, View::Statistics);
        Ok(())
    }

    /// `T` opens the selected call's timeline; Esc returns to the list.
    #[test]
    fn timeline_opens_from_call_list_and_returns_on_close() -> Result<(), TestError> {
        // Needs a selected call: the timeline opens for the highlighted row.
        let mut app = app_with_dialogs()?;
        app.handle_key(KeyCode::Char('T'));
        assert!(matches!(app.current_view, View::CallTimeline(_)));
        app.handle_key(KeyCode::Esc);
        assert_eq!(app.current_view, View::CallList);
        Ok(())
    }

    /// The extended-flow key opens the flow with multi-leg mode on.
    #[test]
    fn call_list_extended_flow_key() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        handle_call_list_key(&mut app, key(KeyCode::F(4)));
        assert!(app.flow.extended);
        assert!(matches!(app.current_view, View::CallFlow(_)));
        Ok(())
    }

    /// `O` opens the file-open dialog.
    #[test]
    fn call_list_capital_o_opens_file_dialog() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::Char('O')));
        assert_eq!(app.active_popup, Some(Popup::FileOpenDialog));
        Ok(())
    }

    /// An unbound key changes nothing.
    #[test]
    fn call_list_unhandled_key_noop() -> Result<(), TestError> {
        let mut app = App::new_test();
        handle_call_list_key(&mut app, key(KeyCode::Char('Q')));
        assert_eq!(app.current_view, View::CallList);
        assert!(!app.should_quit);
        Ok(())
    }

    /// While the column selector is open it captures the keys (Esc closes
    /// it instead of quitting).
    #[test]
    fn call_list_routes_to_column_selector_when_open() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.call_list.column_selector_open = true;
        handle_call_list_key(&mut app, key(KeyCode::Esc));
        assert!(!app.call_list.column_selector_open);
        Ok(())
    }

    // ── handle_column_selector_key ───────────────────────────────────

    /// Up/Down move the selector cursor and Space toggles visibility.
    #[test]
    fn column_selector_nav_and_toggle() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.call_list.column_selector_open = true;
        app.call_list.column_selector_cursor = 0;
        handle_column_selector_key(&mut app, key(KeyCode::Down));
        assert_eq!(app.call_list.column_selector_cursor, 1);
        handle_column_selector_key(&mut app, key(KeyCode::Up));
        assert_eq!(app.call_list.column_selector_cursor, 0);

        let vis = app.call_list.visible_columns[0];
        handle_column_selector_key(&mut app, key(KeyCode::Char(' ')));
        assert_ne!(app.call_list.visible_columns[0], vis);
        Ok(())
    }

    /// Both Enter and Esc close the column selector.
    #[test]
    fn column_selector_enter_and_esc_close() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.call_list.column_selector_open = true;
        handle_column_selector_key(&mut app, key(KeyCode::Enter));
        assert!(!app.call_list.column_selector_open);

        app.call_list.column_selector_open = true;
        handle_column_selector_key(&mut app, key(KeyCode::Esc));
        assert!(!app.call_list.column_selector_open);
        Ok(())
    }

    /// An unbound key leaves the selector open and unchanged.
    #[test]
    fn column_selector_unhandled_noop() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.call_list.column_selector_open = true;
        handle_column_selector_key(&mut app, key(KeyCode::Char('z')));
        assert!(app.call_list.column_selector_open);
        Ok(())
    }
}
