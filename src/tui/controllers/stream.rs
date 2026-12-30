// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Key handling for the RTP stream list and stream detail views.

use crate::tui::{App, KeyCode, KeyEvent, Keymap, View, open_name_dialog_for, open_save_popup};

/// Everything the stream list view can do for a single key press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamListAction {
    /// The configured quit key — exit the application.
    Quit,
    /// Move the row selection up one row (saturating at the top).
    MoveUp,
    /// Move the row selection down one row (clamped to the displayed count).
    MoveDown,
    /// Move the row selection up one page.
    PageUp,
    /// Move the row selection down one page (clamped to the displayed count).
    PageDown,
    /// Jump the row selection to the first row.
    MoveTop,
    /// Jump the row selection to the last displayed row.
    MoveBottom,
    /// Tab — switch to the call list view.
    SwitchToCallList,
    /// The configured search key — enter search-input mode (the existing
    /// query is kept for refining).
    Search,
    /// The configured help key — open the help view.
    Help,
    /// The configured save key — open the save dialog (WAV default here).
    OpenSaveDialog,
    /// The configured filter key — open the filter dialog popup.
    OpenFilterDialog,
    /// Enter — open the stream detail view of the selected row.
    OpenDetail,
    /// `N` — open the Name Address popup for the selected stream's
    /// source and destination endpoints.
    NameEndpoints,
    /// Esc — return to the view the list was opened from: the call flow
    /// `r` opened it from, or the call list.
    BackToCallList,
    /// `a` — in a list `r` narrowed to a call, switch between that call's
    /// streams and every stream.
    ToggleScope,
    /// `D` — open the quality dashboard, remembering the stream list as
    /// the return view.
    OpenDashboard,
    /// `<` — sort by the previous column.
    SortPrevColumn,
    /// `>` — sort by the next column.
    SortNextColumn,
    /// `Z` — reverse the sort direction.
    ReverseSort,
    /// `c` — open the call list with the selected stream's call selected.
    GoToCall,
}

/// Pure key→action mapping for the stream list (keymap-aware); arm order
/// mirrors the old handler so rebind precedence is unchanged.
///
/// # Arguments
/// * `km` - the active keymap; the rebindable quit/search/help/save/filter
///   keys are honored.
/// * `key` - the key event whose code is matched against the bindings.
///
/// # Returns
/// The mapped `StreamListAction`, or `None` when the key is not bound in
/// this view.
pub fn stream_list_action(km: &Keymap, key: KeyEvent) -> Option<StreamListAction> {
    use StreamListAction::*;
    Some(match key.code {
        k if k == km.quit => Quit,
        KeyCode::Up | KeyCode::Char('k') => MoveUp,
        KeyCode::Down | KeyCode::Char('j') => MoveDown,
        KeyCode::PageUp => PageUp,
        KeyCode::PageDown => PageDown,
        KeyCode::Home => MoveTop,
        KeyCode::End => MoveBottom,
        KeyCode::Tab => SwitchToCallList,
        k if k == km.search => Search,
        k if k == km.help => Help,
        k if k == km.save => OpenSaveDialog,
        k if k == km.filter => OpenFilterDialog,
        KeyCode::Enter => OpenDetail,
        KeyCode::Char('N') => NameEndpoints,
        KeyCode::Char('D') => OpenDashboard,
        KeyCode::Char('a') => ToggleScope,
        KeyCode::Char('<') => SortPrevColumn,
        KeyCode::Char('>') => SortNextColumn,
        KeyCode::Char('Z') => ReverseSort,
        KeyCode::Char('c') => GoToCall,
        KeyCode::Esc => BackToCallList,
        _ => return None,
    })
}

/// Handle keys in the stream list view: map, then execute.
///
/// # Arguments
/// * `app` - the application state to mutate.
/// * `key` - the key event, mapped via `stream_list_action`.
///
/// # Side effects
/// Delegates to `execute_stream_list_action`; unbound keys are ignored.
pub(in crate::tui) fn handle_stream_list_key(app: &mut App, key: KeyEvent) {
    if let Some(action) = stream_list_action(&app.keymap, key) {
        execute_stream_list_action(app, action);
    }
}

/// Apply one `StreamListAction` to the application state.
///
/// # Side effects
/// Mutates the state named by each variant (see `StreamListAction`):
/// navigation moves `app.stream_list` over the cached displayed rows,
/// the view/popup variants switch `app.current_view` or set
/// `app.active_popup`, `Search` sets `search_active`, and `Quit` sets
/// `should_quit`. `OpenDetail` also resets `stream_detail_scroll` and
/// records the stream list as the return view.
fn execute_stream_list_action(app: &mut App, action: StreamListAction) {
    // Navigate over exactly the rows the table displays (search + filter):
    // the list is derived once per tick in sync_caches — a keypress must
    // never re-filter the store (it used to, under a blocking read).
    let stream_count = app.stream_displayed.keys.len();

    match action {
        StreamListAction::Quit => crate::tui::controllers::quit_confirm::request_quit(app),
        StreamListAction::MoveUp => app.stream_list.move_up(),
        StreamListAction::MoveDown => app.stream_list.move_down(stream_count),
        StreamListAction::PageUp => app.stream_list.page_up(),
        StreamListAction::PageDown => app.stream_list.page_down(stream_count),
        StreamListAction::MoveTop => app.stream_list.move_to_top(),
        StreamListAction::MoveBottom => app.stream_list.move_to_bottom(stream_count),
        StreamListAction::SwitchToCallList => {
            app.forget_stream_list_scope();
            app.current_view = View::CallList;
        }
        StreamListAction::Search => {
            // Keep the existing query so it can be refined.
            app.search_active = true;
        }
        StreamListAction::Help => app.current_view = View::Help,
        StreamListAction::OpenSaveDialog => open_save_popup(app),
        StreamListAction::OpenFilterDialog => {
            crate::tui::controllers::filter_dialog::open_filter_dialog(app);
        }
        StreamListAction::OpenDetail => {
            if let Some(key) = get_selected_stream_key(app) {
                app.stream_detail_scroll = 0;
                app.stream_detail_return_view = Some(View::StreamList);
                app.current_view = View::StreamDetail(key);
            }
        }
        StreamListAction::NameEndpoints => {
            // Name the selected stream's endpoints (source focused; Tab -> dest).
            if let Some(key) = get_selected_stream_key(app) {
                open_name_dialog_for(app, vec![key.src.ip(), key.dst.ip()], 0);
            }
        }
        StreamListAction::BackToCallList => app.close_stream_list(),
        StreamListAction::ToggleScope => {
            if !app.toggle_stream_list_scope() {
                app.set_status_error(
                    "Every stream is shown. r in a call flow lists that call's streams",
                );
            }
        }
        StreamListAction::OpenDashboard => {
            app.dashboard_selected = 0;
            app.dashboard_return_view = Some(View::StreamList);
            app.current_view = View::QualityDashboard;
        }
        StreamListAction::SortPrevColumn => app.stream_list.step_sort(false),
        StreamListAction::SortNextColumn => app.stream_list.step_sort(true),
        StreamListAction::ReverseSort => app.stream_list.reverse_sort(),
        StreamListAction::GoToCall => go_to_call(app),
    }
}

/// Open the call list with the call of the selected stream selected, or say
/// on the status line why there is no row to select.
fn go_to_call(app: &mut App) {
    let Some(key) = get_selected_stream_key(app) else {
        return;
    };
    let call = {
        let streams = app.stream_store.read();
        streams.get(&key).and_then(|s| s.associated_dialog.clone())
    };
    let Some(call) = call else {
        app.set_status_error("No call in this capture claims this stream");
        return;
    };
    if let Some(row) = app.displayed.ids.iter().position(|id| *id == call) {
        app.call_list.select(row);
        // sngrep mode: a cursor moved by hand switches autoscroll off, which
        // would take the selection to the newest call.
        if app.theme.sngrep {
            app.call_list.autoscroll = false;
        }
        app.forget_stream_list_scope();
        app.current_view = View::CallList;
        return;
    }
    let name = crate::tui::stream_list::dialog_cell(Some(&call));
    let why = if app.dialog_store.read().get(&call).is_none() {
        "is no longer in the call list"
    } else if app.active_filter.is_some() {
        "is hidden by the view filter (F7)"
    } else if app.call_list.only_open {
        "is over, and the call list shows the calls that are not (d)"
    } else {
        "is hidden by the search (F9 in the call list clears it)"
    };
    app.set_status_error(format!("The call {name} {why}"));
}

/// Everything the stream detail view can do for a single key press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDetailAction {
    /// The configured quit key — exit the application.
    Quit,
    /// Scroll the detail text up one line.
    ScrollUp,
    /// Scroll the detail text down one line.
    ScrollDown,
    /// Scroll the detail text up 20 lines.
    PageUp,
    /// Scroll the detail text down 20 lines.
    PageDown,
    /// Jump to the top of the detail text.
    ScrollTop,
    /// Jump to the bottom (the render pass clamps to the content height).
    ScrollBottom,
    /// The configured help key — open the help view.
    Help,
    /// The configured save key — open the save dialog (WAV default here).
    OpenSaveDialog,
    /// Esc — return to the view the detail was opened from.
    Back,
    /// `L` — open the packet loss map for this stream.
    OpenLossMap,
    /// `P` — start or stop audio playback of the stream.
    #[cfg(feature = "audio")]
    TogglePlayback,
}

/// Pure key→action mapping for the stream detail view (keymap-aware).
///
/// # Arguments
/// * `km` - the active keymap; the rebindable quit/help/save keys are
///   honored.
/// * `key` - the key event whose code is matched against the bindings.
///
/// # Returns
/// The mapped `StreamDetailAction`, or `None` when the key is not bound
/// in this view.
pub fn stream_detail_action(km: &Keymap, key: KeyEvent) -> Option<StreamDetailAction> {
    use StreamDetailAction::*;
    Some(match key.code {
        k if k == km.quit => Quit,
        KeyCode::Up | KeyCode::Char('k') => ScrollUp,
        KeyCode::Down | KeyCode::Char('j') => ScrollDown,
        KeyCode::PageUp => PageUp,
        KeyCode::PageDown => PageDown,
        KeyCode::Home => ScrollTop,
        KeyCode::End => ScrollBottom,
        k if k == km.help => Help,
        k if k == km.save => OpenSaveDialog,
        KeyCode::Esc => Back,
        KeyCode::Char('L') => OpenLossMap,
        #[cfg(feature = "audio")]
        KeyCode::Char('P') => TogglePlayback,
        _ => return None,
    })
}

/// Handle keys in the RTP stream detail view: map, then execute.
///
/// # Arguments
/// * `app` - the application state to mutate.
/// * `key` - the key event, mapped via `stream_detail_action`.
///
/// # Side effects
/// Delegates to `execute_stream_detail_action`; unbound keys are ignored.
pub(in crate::tui) fn handle_stream_detail_key(app: &mut App, key: KeyEvent) {
    if let Some(action) = stream_detail_action(&app.keymap, key) {
        execute_stream_detail_action(app, action);
    }
}

/// Apply one `StreamDetailAction` to the application state.
///
/// # Side effects
/// Scroll variants move `app.stream_detail_scroll`; `Help` and `Back`
/// switch `app.current_view` (`Back` restores `stream_detail_return_view`,
/// stream list fallback); `OpenSaveDialog` opens the save popup; `Quit`
/// sets `should_quit`; `TogglePlayback` starts/stops audio via
/// `handle_stream_detail_play`.
fn execute_stream_detail_action(app: &mut App, action: StreamDetailAction) {
    match action {
        StreamDetailAction::Quit => crate::tui::controllers::quit_confirm::request_quit(app),
        StreamDetailAction::ScrollUp => {
            app.stream_detail_scroll = app.stream_detail_scroll.saturating_sub(1);
        }
        StreamDetailAction::ScrollDown => {
            app.stream_detail_scroll = app.stream_detail_scroll.saturating_add(1);
        }
        StreamDetailAction::PageUp => {
            app.stream_detail_scroll = app.stream_detail_scroll.saturating_sub(20);
        }
        StreamDetailAction::PageDown => {
            app.stream_detail_scroll = app.stream_detail_scroll.saturating_add(20);
        }
        StreamDetailAction::ScrollTop => app.stream_detail_scroll = 0,
        // Clamped to the content height by the render pass.
        StreamDetailAction::ScrollBottom => app.stream_detail_scroll = usize::MAX,
        StreamDetailAction::Help => app.current_view = View::Help,
        StreamDetailAction::OpenSaveDialog => open_save_popup(app),
        StreamDetailAction::Back => {
            app.current_view = match app.stream_detail_return_view.take() {
                Some(v) => v,
                None => View::StreamList,
            };
        }
        StreamDetailAction::OpenLossMap => {
            // Drill into the loss map of the stream currently on screen; Esc
            // in that view returns to this same detail (its own StreamKey).
            if let View::StreamDetail(key) = &app.current_view {
                app.current_view = View::StreamLossMap(key.clone());
            }
        }
        #[cfg(feature = "audio")]
        StreamDetailAction::TogglePlayback => handle_stream_detail_play(app),
    }
}

/// Handle Shift+P audio playback toggle in stream detail view.
///
/// # Side effects
/// A cached init failure only re-surfaces its message on the status line.
/// When already playing, stops the player immediately. Otherwise sets
/// `app.pending_audio_play` so init/decode/play run on the next
/// event-loop tick (`App::run_pending_audio`), and paints the "Decoding…"
/// status first.
#[cfg(feature = "audio")]
pub(in crate::tui) fn handle_stream_detail_play(app: &mut App) {
    // Don't re-attempt init if it already failed — retrying would
    // re-trigger libasound's stderr spam each keypress.
    if let Some(msg) = app.audio_init_error.clone() {
        app.set_status_error(msg);
        return;
    }

    // Toggle off immediately when already playing (fast plugin call).
    if let Some(player) = &app.audio_player
        && player.is_playing()
    {
        player.stop();
        app.status_error = Some("Playback stopped".to_string());
        return;
    }

    // Defer init + decode + play one tick (App::run_pending_audio) so the
    // "Decoding…" status paints first — decoding/resampling a long stream
    // on the keypress stalled the UI with no feedback.
    app.pending_audio_play = true;
    app.status_error = Some("Decoding audio\u{2026}".to_string());
}

/// Get the StreamKey for the currently selected row in the stream list.
///
/// # Returns
/// The key of the highlighted displayed row, or `None` when the displayed
/// list is empty or the selection is out of range.
pub(in crate::tui) fn get_selected_stream_key(app: &App) -> Option<crate::rtp::stream::StreamKey> {
    // The displayed order lives in the sync_caches-derived cache; resolving
    // the selection is an index lookup, not a store re-filter.
    app.stream_displayed
        .keys
        .get(app.stream_list.selected())
        .cloned()
}

/// Unit tests for the stream list and stream detail key handling.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::Popup;
    use crate::tui::controllers::test_support::*;

    type TestError = Box<dyn std::error::Error>;

    /// The mapping is pure and keymap-aware: a rebound quit key maps and
    /// the old key unbinds, without touching any App state.
    #[test]
    fn stream_list_action_honors_remapped_quit_key() -> Result<(), TestError> {
        let km = Keymap {
            quit: KeyCode::Char('x'),
            ..Default::default()
        };
        assert_eq!(
            stream_list_action(&km, key(KeyCode::Char('x'))),
            Some(StreamListAction::Quit)
        );
        assert_eq!(stream_list_action(&km, key(KeyCode::Char('q'))), None);
        // Esc leaves to the call list regardless of the keymap.
        assert_eq!(
            stream_list_action(&km, key(KeyCode::Esc)),
            Some(StreamListAction::BackToCallList)
        );
        Ok(())
    }

    /// A rebound help key maps in the detail view; navigation keys still
    /// map and unbound keys return `None`.
    #[test]
    fn stream_detail_action_honors_remapped_help_key() -> Result<(), TestError> {
        let km = Keymap {
            help: KeyCode::Char('?'),
            ..Default::default()
        };
        assert_eq!(
            stream_detail_action(&km, key(KeyCode::Char('?'))),
            Some(StreamDetailAction::Help)
        );
        assert_eq!(
            stream_detail_action(&km, key(KeyCode::Up)),
            Some(StreamDetailAction::ScrollUp)
        );
        assert_eq!(stream_detail_action(&km, key(KeyCode::Char('z'))), None);
        Ok(())
    }

    /// Tab in the stream list switches back to the call list.
    #[test]
    fn stream_list_tab_back_to_call_list() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.current_view = View::StreamList;
        handle_stream_list_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.current_view, View::CallList);
        Ok(())
    }

    /// The SSRCs the stream list displays, sorted.
    fn displayed_ssrcs(app: &mut App) -> Vec<u32> {
        app.sync_caches();
        let mut ssrcs: Vec<u32> = app.stream_displayed.keys.iter().map(|k| k.ssrc).collect();
        ssrcs.sort_unstable();
        ssrcs
    }

    /// `<` goes from the arrival order straight to the worst status, the
    /// selection on the first row; `Z` turns the order round. While the list
    /// stays sorted, new packets move the rows and the selection stays on its
    /// stream.
    #[test]
    fn the_stream_list_sorts_and_the_selection_stays_on_its_stream() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.current_view = View::StreamList;
        let put = |app: &App, ssrc, lost| {
            let mut stream = test_stream(ssrc, Some("call@test"));
            stream.packet_count = 100;
            stream.lost_packets = lost;
            app.stream_store.write().insert_for_test(stream);
        };
        put(&app, 1, 0);
        put(&app, 2, 50);
        put(&app, 3, 3);
        let order = |app: &mut App| {
            app.sync_caches();
            let keys = &app.stream_displayed.keys;
            keys.iter().map(|k| k.ssrc).collect::<Vec<_>>()
        };
        assert_eq!(order(&mut app), [1, 2, 3], "as they began");
        app.stream_list.select(2);

        handle_stream_list_key(&mut app, key(KeyCode::Char('<')));
        assert_eq!(order(&mut app), [2, 3, 1], "the worst first");
        assert_eq!(app.stream_list.selected(), 0, "on the worst");
        handle_stream_list_key(&mut app, key(KeyCode::Char('Z')));
        assert_eq!(order(&mut app), [1, 3, 2], "reversed");
        handle_stream_list_key(&mut app, key(KeyCode::Char('Z')));
        assert_eq!(order(&mut app), [2, 3, 1], "the worst first");

        put(&app, 4, 90);
        app.stream_displayed.floor.clear();
        assert_eq!(order(&mut app), [4, 2, 3, 1], "a worse one came");
        let selected = get_selected_stream_key(&app).map(|k| k.ssrc);
        assert_eq!(selected, Some(2), "the selection moved with its stream");

        handle_stream_list_key(&mut app, key(KeyCode::Char('>')));
        assert_eq!(order(&mut app), [1, 2, 3, 4], "back to the arrival order");
        Ok(())
    }

    /// `c` selects the stream's call in the call list, and says why it cannot
    /// when no call claims the stream or the call list hides the call.
    #[test]
    fn c_goes_from_a_stream_to_its_call() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        {
            let mut store = app.stream_store.write();
            store.insert_for_test(test_stream(1, Some("call-2@test")));
            store.insert_for_test(test_stream(2, None));
        }
        app.current_view = View::StreamList;
        app.sync_caches();
        handle_stream_list_key(&mut app, key(KeyCode::Char('c')));
        assert_eq!(app.current_view, View::CallList, "{:?}", app.status_error);
        let row = app.call_list.selected();
        assert_eq!(app.displayed.ids[row], "call-2@test", "row {row}");

        app.current_view = View::StreamList;
        app.stream_list.select(1);
        handle_stream_list_key(&mut app, key(KeyCode::Char('c')));
        assert_eq!(app.current_view, View::StreamList, "it stays");
        assert_eq!(
            app.status_error.as_deref(),
            Some("No call in this capture claims this stream"),
            "no call"
        );

        app.active_filter = Some(crate::sip::dsl::FilterExpr::parse("from.user == '1001'")?);
        app.active_filter_text = "from.user == '1001'".to_string();
        app.sync_caches();
        app.stream_list.select(0);
        // The filter reaches the stream list through the call, so only the
        // stale row of a tick ago can still name a hidden call.
        app.stream_displayed.keys = vec![test_stream(1, None).key];
        handle_stream_list_key(&mut app, key(KeyCode::Char('c')));
        assert_eq!(app.current_view, View::StreamList, "it stays");
        assert_eq!(
            app.status_error.as_deref(),
            Some("The call call-2@test is hidden by the view filter (F7)"),
            "a hidden call"
        );
        Ok(())
    }

    /// #482: `r` from a call's flow lists that call's streams, `a` switches
    /// between them and every stream, and Esc goes back to the flow with its
    /// selection kept.
    #[test]
    fn r_from_a_call_flow_lists_its_streams_and_esc_returns_to_the_flow() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        open_call_flow(&mut app);
        let View::CallFlow(cid) = app.current_view.clone() else {
            return Err("the flow is open".into());
        };
        let other = if cid == "call-1@test" {
            "call-2@test"
        } else {
            "call-1@test"
        };
        {
            let mut ss = app.stream_store.write();
            ss.insert_for_test(test_stream(1, Some(&cid)));
            ss.insert_for_test(test_stream(2, Some(other)));
            ss.insert_for_test(test_stream(3, None));
        }
        app.flow.selected = 1;
        crate::tui::controllers::handle_call_flow_key(&mut app, key(KeyCode::Char('r')));
        assert_eq!(app.current_view, View::StreamList);
        assert_eq!(displayed_ssrcs(&mut app), vec![1], "this call's streams");

        handle_stream_list_key(&mut app, key(KeyCode::Char('a')));
        assert_eq!(displayed_ssrcs(&mut app), vec![1, 2, 3], "every stream");
        handle_stream_list_key(&mut app, key(KeyCode::Char('a')));
        assert_eq!(displayed_ssrcs(&mut app), vec![1], "this call's again");

        handle_stream_list_key(&mut app, key(KeyCode::Esc));
        assert_eq!(app.current_view, View::CallFlow(cid));
        assert_eq!(app.flow.selected, 1, "the flow keeps its selection");
        Ok(())
    }

    /// Tab from the call list lists every stream, and Esc goes back there.
    #[test]
    fn tab_from_the_call_list_lists_every_stream_and_esc_returns_there() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        {
            let mut ss = app.stream_store.write();
            ss.insert_for_test(test_stream(1, Some("call-1@test")));
            ss.insert_for_test(test_stream(2, None));
        }
        crate::tui::controllers::call_list::handle_call_list_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.current_view, View::StreamList);
        assert_eq!(displayed_ssrcs(&mut app), vec![1, 2]);
        handle_stream_list_key(&mut app, key(KeyCode::Esc));
        assert_eq!(app.current_view, View::CallList);
        Ok(())
    }

    /// A narrowed list left through Help (which returns to the call list)
    /// does not narrow the next `Tab` visit.
    #[test]
    fn a_narrowing_left_through_help_does_not_stick() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        open_call_flow(&mut app);
        {
            let mut ss = app.stream_store.write();
            ss.insert_for_test(test_stream(1, Some("call-1@test")));
            ss.insert_for_test(test_stream(2, Some("call-2@test")));
        }
        crate::tui::controllers::handle_call_flow_key(&mut app, key(KeyCode::Char('r')));
        assert_eq!(displayed_ssrcs(&mut app).len(), 1);
        let help = key(app.keymap.help);
        handle_stream_list_key(&mut app, help);
        crate::tui::controllers::handle_key_event(&mut app, key(KeyCode::Esc));
        assert_eq!(app.current_view, View::CallList);
        crate::tui::controllers::call_list::handle_call_list_key(&mut app, key(KeyCode::Tab));
        assert_eq!(displayed_ssrcs(&mut app), vec![1, 2]);
        handle_stream_list_key(&mut app, key(KeyCode::Esc));
        assert_eq!(app.current_view, View::CallList);
        Ok(())
    }

    /// `r` from the extended flow lists the streams of every leg it shows: a
    /// B2BUA that anchors media puts each leg's streams under that leg's
    /// Call-ID (#482).
    #[test]
    fn r_from_the_extended_flow_lists_every_legs_streams() -> Result<(), TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        let leg = |call_id: &str| -> Result<crate::sip::SipMessage, TestError> {
            let raw = raw_sip(
                "INVITE sip:1002@example.com SIP/2.0",
                &[
                    "From: <sip:1001@example.com>;tag=t1",
                    "To: <sip:1002@example.com>",
                    &format!("Call-ID: {call_id}"),
                    "CSeq: 1 INVITE",
                    "Session-ID: ab30317f1a784dc48ff824d0d3715d86;remote=00000000000000000000000000000000",
                    "Content-Length: 0",
                ],
            );
            Ok(parse_sip(
                &raw,
                base_ts(),
                addr_a(),
                addr_b(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?)
        };
        let mut app = App::with_processed_messages(vec![leg("leg-a@test")?, leg("leg-b@test")?]);
        {
            let mut ss = app.stream_store.write();
            ss.insert_for_test(test_stream(1, Some("leg-a@test")));
            ss.insert_for_test(test_stream(2, Some("leg-b@test")));
            ss.insert_for_test(test_stream(3, Some("unrelated@test")));
        }
        app.current_view = View::CallFlow("leg-a@test".to_string());
        app.flow.extended = true;
        app.sync_caches();
        crate::tui::controllers::handle_call_flow_key(&mut app, key(KeyCode::Char('r')));
        assert_eq!(
            displayed_ssrcs(&mut app),
            vec![1, 2],
            "both legs, nothing else"
        );
        Ok(())
    }

    /// A call with no streams says so, and how to see every stream.
    #[test]
    fn a_call_with_no_streams_says_so() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        open_call_flow(&mut app);
        app.stream_store
            .write()
            .insert_for_test(test_stream(9, Some("another@test")));
        crate::tui::controllers::handle_call_flow_key(&mut app, key(KeyCode::Char('r')));
        assert!(displayed_ssrcs(&mut app).is_empty());
        let hint = crate::tui::stream_list::empty_hint(app.stream_list_scope_label().as_deref());
        assert!(hint.contains("No RTP streams for this call"), "{hint}");
        assert!(hint.contains("a shows every stream"), "{hint}");
        Ok(())
    }

    /// Enter on an RTP bar of a call with no linked stream must not open
    /// another call's stream: it lists this call's streams, which says why
    /// there are none (#482).
    #[test]
    fn an_rtp_bar_never_opens_another_calls_stream() -> Result<(), TestError> {
        let mut app = app_with_dialogs()?;
        open_call_flow(&mut app);
        let View::CallFlow(cid) = app.current_view.clone() else {
            return Err("the flow is open".into());
        };
        app.stream_store
            .write()
            .insert_for_test(test_stream(4, Some("someone-else@test")));
        app.flow.selected = 0;
        app.flow.cached_rtp_bar_indices.insert(0);
        crate::tui::controllers::handle_call_flow_key(&mut app, key(KeyCode::Enter));
        assert_eq!(
            app.current_view,
            View::StreamList,
            "not another call's stream"
        );
        assert_eq!(app.stream_list_scope_label().as_deref(), Some(cid.as_str()));
        Ok(())
    }

    /// Esc in the stream list returns to the call list.
    #[test]
    fn stream_list_esc_to_call_list() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.current_view = View::StreamList;
        handle_stream_list_key(&mut app, key(KeyCode::Esc));
        assert_eq!(app.current_view, View::CallList);
        Ok(())
    }

    /// Quit, help, search, filter, and save keys reach their popups/views
    /// from the stream list.
    #[test]
    fn stream_list_quit_help_search_filter_save() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.current_view = View::StreamList;
        handle_stream_list_key(&mut app, key(KeyCode::Char('q')));
        assert!(
            !app.should_quit,
            "the quit key opens the confirmation rather than ending the \
             session -- issue #283"
        );
        assert_eq!(app.active_popup, Some(Popup::QuitConfirm));

        let mut app = App::new_test();
        app.current_view = View::StreamList;
        handle_stream_list_key(&mut app, key(KeyCode::F(1)));
        assert_eq!(app.current_view, View::Help);

        let mut app = App::new_test();
        app.current_view = View::StreamList;
        handle_stream_list_key(&mut app, key(KeyCode::Char('/')));
        assert!(app.search_active);

        let mut app = App::new_test();
        app.current_view = View::StreamList;
        handle_stream_list_key(&mut app, key(KeyCode::F(7)));
        assert_eq!(app.active_popup, Some(Popup::FilterDialog));

        let mut app = App::new_test();
        app.current_view = View::StreamList;
        handle_stream_list_key(&mut app, key(KeyCode::F(2)));
        assert_eq!(app.active_popup, Some(Popup::SaveDialog));
        Ok(())
    }

    /// Navigation and Enter on an empty stream list neither panic nor
    /// change the view.
    #[test]
    fn stream_list_nav_noop_when_empty() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.current_view = View::StreamList;
        handle_stream_list_key(&mut app, key(KeyCode::Down));
        handle_stream_list_key(&mut app, key(KeyCode::Up));
        handle_stream_list_key(&mut app, key(KeyCode::Home));
        handle_stream_list_key(&mut app, key(KeyCode::End));
        // Enter with no streams: stays in stream list
        handle_stream_list_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.current_view, View::StreamList);
        Ok(())
    }

    // ── handle_stream_detail_key ─────────────────────────────────────

    /// App on the StreamDetail view of a synthetic stream key, with the
    /// stream list recorded as the return view.
    fn app_in_stream_detail() -> App {
        let mut app = App::new_test();
        let k = crate::rtp::stream::StreamKey {
            ssrc: 1,
            src: std::net::SocketAddr::new(addr_a(), 20000),
            dst: std::net::SocketAddr::new(addr_b(), 30000),
            session: 0,
        };
        app.stream_detail_return_view = Some(View::StreamList);
        app.current_view = View::StreamDetail(k);
        app
    }

    /// Line, page, and Home scrolling move `stream_detail_scroll` by the
    /// expected amounts.
    #[test]
    fn stream_detail_scroll() -> Result<(), TestError> {
        let mut app = app_in_stream_detail();
        handle_stream_detail_key(&mut app, key(KeyCode::Down));
        assert_eq!(app.stream_detail_scroll, 1);
        handle_stream_detail_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.stream_detail_scroll, 2);
        handle_stream_detail_key(&mut app, key(KeyCode::Up));
        assert_eq!(app.stream_detail_scroll, 1);
        handle_stream_detail_key(&mut app, key(KeyCode::PageDown));
        assert_eq!(app.stream_detail_scroll, 21);
        handle_stream_detail_key(&mut app, key(KeyCode::PageUp));
        assert_eq!(app.stream_detail_scroll, 1);
        handle_stream_detail_key(&mut app, key(KeyCode::Home));
        assert_eq!(app.stream_detail_scroll, 0);
        Ok(())
    }

    /// Scrolling up at the top saturates at zero instead of underflowing.
    #[test]
    fn stream_detail_up_saturates() -> Result<(), TestError> {
        let mut app = app_in_stream_detail();
        handle_stream_detail_key(&mut app, key(KeyCode::Up));
        assert_eq!(app.stream_detail_scroll, 0);
        Ok(())
    }

    /// Esc returns to the recorded return view (the stream list).
    #[test]
    fn stream_detail_esc_returns() -> Result<(), TestError> {
        let mut app = app_in_stream_detail();
        handle_stream_detail_key(&mut app, key(KeyCode::Esc));
        assert_eq!(app.current_view, View::StreamList);
        Ok(())
    }

    /// With no recorded return view, Esc falls back to the stream list.
    #[test]
    fn stream_detail_esc_default_stream_list() -> Result<(), TestError> {
        let mut app = app_in_stream_detail();
        app.stream_detail_return_view = None;
        handle_stream_detail_key(&mut app, key(KeyCode::Esc));
        assert_eq!(app.current_view, View::StreamList);
        Ok(())
    }

    /// `L` from stream detail opens the packet loss map of the same stream;
    /// Esc from there returns to this stream's detail (its own StreamKey).
    #[test]
    fn stream_detail_l_opens_loss_map_and_esc_returns() -> Result<(), TestError> {
        let mut app = app_in_stream_detail();
        let View::StreamDetail(k) = app.current_view.clone() else {
            return Err("fixture is not on stream detail".into());
        };
        handle_stream_detail_key(&mut app, key(KeyCode::Char('L')));
        assert_eq!(app.current_view, View::StreamLossMap(k.clone()));

        crate::tui::controllers::loss_map::handle_loss_map_key(&mut app, key(KeyCode::Esc));
        assert_eq!(app.current_view, View::StreamDetail(k));
        Ok(())
    }

    /// Quit, help, and save keys work from the stream detail view.
    #[test]
    fn stream_detail_quit_help_save() -> Result<(), TestError> {
        let mut app = app_in_stream_detail();
        handle_stream_detail_key(&mut app, key(KeyCode::Char('q')));
        assert!(
            !app.should_quit,
            "the quit key opens the confirmation rather than ending the \
             session -- issue #283"
        );
        assert_eq!(app.active_popup, Some(Popup::QuitConfirm));

        let mut app = app_in_stream_detail();
        handle_stream_detail_key(&mut app, key(KeyCode::F(1)));
        assert_eq!(app.current_view, View::Help);

        let mut app = app_in_stream_detail();
        handle_stream_detail_key(&mut app, key(KeyCode::F(2)));
        assert_eq!(app.active_popup, Some(Popup::SaveDialog));
        Ok(())
    }
}

/// Tests for the deferred (one-tick) audio playback start.
#[cfg(all(test, feature = "audio"))]
mod deferred_audio_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// Shift+P must not decode on the keypress: a long Opus stream stalls
    /// the UI noticeably. The toggle defers one event-loop tick so the
    /// "Decoding…" status paints first (same pattern as the save dialog).
    #[test]
    fn toggle_playback_defers_decode_one_tick() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.current_view = View::StreamList;

        handle_stream_detail_play(&mut app);

        assert!(
            app.pending_audio_play,
            "decode+play must be deferred, not run on the keypress"
        );
        assert!(
            app.status_error
                .as_deref()
                .unwrap_or("")
                .contains("Decoding"),
            "got: {:?}",
            app.status_error
        );

        app.run_pending_audio();
        assert!(!app.pending_audio_play, "deferred work consumed");
        assert!(
            !app.status_error
                .as_deref()
                .unwrap_or("")
                .contains("Decoding"),
            "status resolved to a result (playing or an init error): {:?}",
            app.status_error
        );
        Ok(())
    }

    /// A cached init failure still short-circuits without deferring.
    #[test]
    fn cached_init_failure_short_circuits() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.audio_init_error = Some("Audio init failed: nope".to_string());
        handle_stream_detail_play(&mut app);
        assert!(!app.pending_audio_play);
        assert_eq!(app.status_error.as_deref(), Some("Audio init failed: nope"));
        Ok(())
    }
}
