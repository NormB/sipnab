// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! All TUI rendering: the main view dispatch plus the per-view renderers
//! it owns (statistics, message diff). Status lines / f-key bar and popup
//! rendering live in the submodules.

use super::{
    App, Block, Borders, Constraint, DialogStore, Layout, Line, Modifier, Paragraph, Popup, Rect,
    RelayStatsMode, Span, StreamStore, Style, Theme, View, call_flow, call_list, header_form, help,
    msg_raw, stream_detail, stream_list,
};

mod popups;
pub(in crate::tui) use popups::set_string_clipped;
mod status;

pub(in crate::tui) use popups::*;
pub(in crate::tui) use status::*;

/// Geometry- and content-dependent values computed during a render pass:
/// clamped scroll offsets and the call-flow row caches. The renderer draws
/// with the corrected values immediately but does not write App state; the
/// event loop persists them via `App::apply_render_feedback` right after
/// the frame. `None` fields (views that didn't render) leave state as is.
#[derive(Debug, Default)]
pub(in crate::tui) struct RenderFeedback {
    /// Content-clamped scroll of the stream detail view (rows).
    pub(in crate::tui) stream_detail_scroll: Option<usize>,
    /// Selection-following, content-clamped ladder scroll (ladder rows).
    pub(in crate::tui) flow_scroll: Option<usize>,
    /// Clamped vertical scroll of the call-flow detail pane.
    pub(in crate::tui) flow_detail_scroll: Option<u16>,
    /// Clamped horizontal scroll of the call-flow detail pane.
    pub(in crate::tui) flow_detail_hscroll: Option<u16>,
    /// Largest horizontal offset the call-flow detail pane could honor at
    /// the geometry it just rendered at (`0` = the message fits, so ←/→
    /// have nowhere to move it). Only the render knows the pane width; the
    /// controller needs it to explain a press that can't move anything
    /// instead of leaving it silent (#188).
    pub(in crate::tui) flow_detail_max_hscroll: Option<u16>,
    /// sngrep mode: `(raw pane text width, screen width)` just drawn.
    pub(in crate::tui) sngrep_raw_drawn: Option<(u16, u16)>,
    /// `(cached_msg_count, cached_rtp_bar_indices, cached_raw_indices)`.
    pub(in crate::tui) flow_caches:
        Option<(usize, std::collections::HashSet<usize>, Vec<Option<usize>>)>,
    /// Clamped scroll of the raw-message / combined-detail views.
    pub(in crate::tui) raw_msg_scroll: Option<u16>,
    /// Clamped scroll of the message diff view.
    pub(in crate::tui) diff_scroll: Option<u16>,
    /// Clamped scroll of the help view.
    pub(in crate::tui) help_scroll: Option<u16>,
    /// Clamped scroll of the statistics view.
    pub(in crate::tui) stats_scroll: Option<u16>,
    /// Clamped scroll of the talkers view.
    pub(in crate::tui) talkers_scroll: Option<u16>,
    /// Clamped scroll of the carrier-metrics view.
    pub(in crate::tui) carrier_metrics_scroll: Option<u16>,
    /// Clamped scroll of the two-call comparison view.
    pub(in crate::tui) compare_scroll: Option<u16>,
    /// Clamped scroll of the per-endpoint rollup view.
    pub(in crate::tui) endpoint_scroll: Option<u16>,
    /// Clamped scroll of the capture-health view.
    pub(in crate::tui) capture_health_scroll: Option<u16>,
    /// Clamped scroll of the HEP senders view.
    pub(in crate::tui) hep_senders_scroll: Option<u16>,
    /// Clamped scroll of the call-volume histogram view.
    pub(in crate::tui) call_volume_scroll: Option<u16>,
    /// Clamped scroll of the SDP offer/answer timeline view.
    pub(in crate::tui) sdp_timeline_scroll: Option<u16>,
    /// Clamped scroll of the RFC-conformance view.
    pub(in crate::tui) conformance_scroll: Option<u16>,
    /// Clamped scroll of the TFPS-observe view.
    pub(in crate::tui) tfps_scroll: Option<u16>,
    /// Clamped scroll of the security-findings view.
    pub(in crate::tui) security_scroll: Option<u16>,
    /// Clamped scroll of the relay-statistics view (ST8).
    pub(in crate::tui) relay_stats_scroll: Option<u16>,
    /// Content-clamped scroll of the full-BPF-filter popup (`B`). Only the
    /// render knows the wrapped height at the popup's width, so it clamps the
    /// operator's `End`/`PgDn` sentinel and reports the true offset back.
    pub(in crate::tui) bpf_scroll: Option<u16>,
}

/// Render the entire application frame based on the current view.
///
/// The caller (`draw_frame`) already holds read guards on both stores for
/// the whole frame, passed in as `ds`/`ss` — a consistent snapshot, no
/// per-arm lock acquisition. Locking (and skipping the tick on
/// contention, BEFORE anything is flushed) is the caller's job: a frame
/// that rendered with a missing store used to flush a blank main pane,
/// which the next frame repainted — a visible flicker on busy captures.
///
/// Takes `&mut App` only because the call/stream list tables are ratatui
/// stateful widgets (their inner offset state updates during render), and for
/// the marks of the calls on screen (`App::refresh_call_marks`);
/// everything else is read-only. State writes are returned as
/// `RenderFeedback`, never applied here — `App::sync_caches` (pre-draw)
/// and `App::apply_render_feedback` (post-draw) are the writers.
///
/// # Arguments
/// * `frame` - Frame covering the whole terminal.
/// * `app` - Application state; mutable only for stateful table widgets.
/// * `ds` - Dialog store read guard held by the caller for the frame.
/// * `ss` - Stream store read guard held by the caller for the frame.
///
/// # Returns
/// The `RenderFeedback` collected from the view that rendered (clamped
/// scrolls, flow caches); default-`None` fields for views that did not.
///
/// # Side effects
/// Draws the full frame (status lines, current view, f-key bar, popup
/// overlays) and updates the inner offsets of the call/stream list table
/// states during stateful rendering.
pub(in crate::tui) fn render_app(
    frame: &mut ratatui::Frame,
    app: &mut App,
    ds: &DialogStore,
    ss: &StreamStore,
) -> RenderFeedback {
    let mut fb = RenderFeedback::default();
    let area = frame.area();

    // Below this the fixed chrome (3 status lines + f-key bar) leaves no
    // usable main area — show an explicit notice instead of a garbled screen.
    /// Minimum terminal width (columns) the layout can render in.
    const MIN_WIDTH: u16 = 40;
    /// Minimum terminal height (rows) the layout can render in.
    const MIN_HEIGHT: u16 = 6;
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        frame.render_widget(
            ratatui::widgets::Paragraph::new(format!(
                "Terminal too small ({}x{}) — sipnab needs at least {MIN_WIDTH}x{MIN_HEIGHT}",
                area.width, area.height
            ))
            .wrap(ratatui::widgets::Wrap { trim: true }),
            area,
        );
        return fb;
    }

    // Layout: 3 status lines at top, main content, F-key bar at bottom
    let [
        status1_area,
        status2_area,
        status3_area,
        main_area,
        fkey_area,
    ] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Fill(1),
        Constraint::Length(1),
    ])
    .areas(area);

    if app.current_view == View::CallList {
        app.refresh_call_marks(ds, ss, main_area.height);
    }

    // Status lines at top — use cached counts
    render_status_line1(frame, status1_area, app);
    render_status_line2(frame, status2_area, app);
    render_status_line3(frame, status3_area, app);

    // Render the current view from the store snapshot held by the caller
    // for this whole frame (see `draw_frame` — contended ticks were
    // skipped before we got here, so nothing below can half-render).
    match &app.current_view {
        View::CallList => {
            let store = ds;
            call_list::render_call_list(
                frame,
                main_area,
                &mut app.call_list,
                store,
                &call_list::CallListDisplay {
                    rows: &app.displayed.ids,
                    timestamp_mode: app.timestamp_mode,
                    from_to_mode: app.from_to_mode,
                    theme: &app.theme,
                    resolver: app.resolver.as_ref(),
                    name_mode: app.name_mode,
                    offline: app.capture_mode.starts_with("Offline"),
                    hidden: app
                        .cached_dialog_count
                        .saturating_sub(app.cached_displayed_count),
                    loading: app.pcap_load.is_some(),
                    capture_now: app
                        .displayed
                        .capture_now
                        .unwrap_or_else(|| store.capture_now()),
                    marks: &app.call_marks.by_call,
                },
            );
        }
        View::StreamList => {
            let store = ss;
            let scope = app.stream_list_scope_label();
            stream_list::render_stream_list(
                frame,
                main_area,
                &mut app.stream_list,
                store,
                &stream_list::StreamListDisplay {
                    theme: &app.theme,
                    resolver: app.resolver.as_ref(),
                    name_mode: app.name_mode,
                    displayed: &app.stream_displayed.keys,
                    quality_bands: &app.quality_bands,
                    dialogs: ds,
                    scope,
                },
            );
        }
        View::StreamDetail(key) => {
            {
                let store = ss;
                let effective = stream_detail::render_stream_detail(
                    frame,
                    main_area,
                    key,
                    store,
                    app.stream_detail_scroll,
                    &stream_detail::StreamDetailDisplay {
                        theme: &app.theme,
                        resolver: app.resolver.as_ref(),
                        name_mode: app.name_mode,
                        declared_one_way_delay_ms: app.declared_one_way_delay_ms,
                        quality_bands: &app.quality_bands,
                    },
                );
                // Report the clamped scroll back: over-scrolling past the
                // end must not strand Up presses on a phantom offset.
                fb.stream_detail_scroll = Some(effective);
            }
        }
        View::CallFlow(call_id) => {
            {
                let store = ds;
                let cid = call_id.clone();
                let sel = app.flow.selected;
                // The selected message's operator note, if it has one, gets a
                // labeled pane under the flow. The row -> message mapping is
                // the one the key handlers use (the previous frame's cache,
                // falling back to the row position).
                let selected_raw = app
                    .flow
                    .cached_raw_indices
                    .get(sel)
                    .copied()
                    .flatten()
                    .unwrap_or(sel);
                let main_area = match row_message(app, store, &cid, selected_raw)
                    .and_then(|m| m.frame.as_ref())
                    .and_then(|f| app.notes.get(f))
                {
                    Some(note) => {
                        let (flow_area, pane_area) = split_note_pane(main_area, note);
                        render_note_pane(frame, pane_area, note, &app.theme);
                        flow_area
                    }
                    None => main_area,
                };

                // Horizontal split: ladder on left, raw detail on right (
                // style). The ladder width is widened past the configured split
                // when a multi-leg (B2BUA) flow needs it, so packed participant
                // columns don't truncate their method/status arrow labels.
                let (ladder_area, detail_area) = if app.flow.raw_preview && app.theme.sngrep {
                    // sngrep mode: the raw pane takes what the ladder leaves,
                    // 9 / 0 move it in 2-column steps, T back to that width.
                    let last = app.flow.ladder.participants.len().saturating_sub(1);
                    let self_loop_last = app.flow.ladder.rows.iter().any(|r| {
                        matches!(r.kind, call_flow::prepare::RowKind::Message { .. })
                            && r.src_col == r.dst_col
                            && r.src_col == last
                    });
                    let need = crate::tui::sngrep_mode::ladder_need(
                        app.flow.ladder.participants.len(),
                        self_loop_last,
                    );
                    let raw = crate::tui::sngrep_mode::raw_width(
                        main_area.width,
                        need,
                        app.flow.sngrep_raw_fixed,
                    )
                    .min(main_area.width.saturating_sub(2));
                    fb.sngrep_raw_drawn = Some((raw, main_area.width));
                    let ladder_w = main_area.width.saturating_sub(raw + 2);
                    let [left, right] =
                        Layout::horizontal([Constraint::Length(ladder_w), Constraint::Min(0)])
                            .areas(main_area);
                    (left, Some(right))
                } else if app.flow.raw_preview {
                    // Widest per-gap demand of the arrow labels actually on
                    // screen (a retx fold header carries its "(+N retx)"
                    // count on the arrow; an arrow spanning several columns
                    // divides its demand across them).
                    let required_gap = app
                        .flow
                        .ladder
                        .rows
                        .iter()
                        .filter(|r| {
                            matches!(r.kind, call_flow::prepare::RowKind::Message { .. })
                                && r.src_col != r.dst_col
                        })
                        .map(|r| {
                            // Width of the arrow label exactly as
                            // call_flow::render draws it: a collapsed retx fold
                            // header appends its "(+N retx)" badge on the arrow.
                            // Take that badge straight from prepare's fold_label
                            // (dropping the trailing " - press e to expand" hint)
                            // rather than re-encoding the retx format here, so
                            // the wording lives in exactly one place.
                            let mut len = r.label.chars().count();
                            if r.folded_count > 0
                                && let Some(fold_label) = r.fold_label.as_deref()
                                && fold_label.starts_with("(+")
                            {
                                let badge = fold_label.split(" - ").next().unwrap_or(fold_label);
                                len += 1 + badge.chars().count(); // leading space + badge
                            }
                            call_flow::arrow_gap_for_label(len, r.src_col.abs_diff(r.dst_col))
                        })
                        .max()
                        .unwrap_or(0);
                    let ladder_w = call_flow::ladder_split_width(
                        app.flow.ladder.participants.len(),
                        required_gap,
                        app.flow.raw_preview_pct,
                        main_area.width,
                        app.flow.raw_preview_pct_user_set,
                    );
                    let [left, right] =
                        Layout::horizontal([Constraint::Length(ladder_w), Constraint::Min(0)])
                            .areas(main_area);
                    (left, Some(right))
                } else {
                    (main_area, None)
                };

                // The theme-free ladder layout was derived (at most) once by
                // App::sync_caches (WS4.3c) and arrives as cached rows; the
                // render pass only runs the cheap style stage — theme, color
                // mode and the current selection.
                // sngrep mode's `M` with no media drawn leaves the participants and
                // their lifelines on screen, not the call-gone notice.
                let prepared = if app.flow.ladder.rows.is_empty()
                    && !(app.theme.sngrep
                        && app.flow.only_media
                        && !app.flow.ladder.participants.is_empty())
                {
                    None
                } else {
                    let msgs = call_flow::style(
                        &app.flow.ladder.rows,
                        &call_flow::StyleOptions {
                            color_mode: app.color_mode,
                            selected_msg: Some(sel),
                            theme: &app.theme,
                            sngrep_marked: app.sngrep_marked_raw(&cid),
                        },
                    );
                    Some((app.flow.ladder.participants.clone(), msgs))
                };

                // Rebuild the rendered message count (excluding spacers), the
                // RTP-bar indices for Enter drill-down and the visible-row ->
                // raw-message mapping. Used below for the detail pane and
                // reported back for the key handlers to consume next tick.
                let raw_indices: Vec<Option<usize>> = prepared
                    .as_ref()
                    .map(|(_, msgs)| {
                        msgs.iter()
                            .filter(|m| !m.is_spacer)
                            .map(|m| m.raw_index)
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some((_, ref msgs)) = prepared {
                    let msg_count = msgs.iter().filter(|m| !m.is_spacer).count();
                    // RTP bar indices in terms of non-spacer message index
                    // (matching flow.selected, which skips spacers).
                    let rtp_bars = msgs
                        .iter()
                        .filter(|m| !m.is_spacer)
                        .enumerate()
                        .filter(|(_, m)| m.is_rtp_bar)
                        .map(|(i, _)| i)
                        .collect();
                    fb.flow_caches = Some((msg_count, rtp_bars, raw_indices.clone()));
                }

                // Selection-follow + clamp, authoritative here where the
                // real viewport geometry is known: keep the selected row
                // visible and never scroll past the ladder content.
                let mut scroll = app.flow.scroll;
                if let Some((_, ref msgs)) = prepared {
                    let viewport = call_flow::ladder_visible_rows(ladder_area.height);
                    let total_rows = call_flow::ladder_total_rows(msgs);
                    let sel_row = call_flow::ladder_row_of_visible(msgs, sel);
                    if sel_row < scroll {
                        scroll = sel_row;
                    } else if viewport > 0 && sel_row >= scroll + viewport {
                        scroll = sel_row + 1 - viewport;
                    }
                    scroll = scroll.min(total_rows.saturating_sub(viewport));
                    fb.flow_scroll = Some(scroll);
                }

                // Render ladder using direct buffer painting
                call_flow::render_call_flow_direct_or_empty(
                    frame,
                    ladder_area,
                    prepared.as_ref(),
                    &call_flow::render::FlowNavigation {
                        scroll_offset: scroll,
                        mark_index: app.flow.mark_index,
                        selected_index: sel,
                        noted: noted_rows(app, store, &cid, &raw_indices),
                    },
                    &app.theme,
                );

                // Ladder scrollbar when the flow is taller than the pane.
                if let Some((_, ref msgs)) = prepared {
                    let total_rows = call_flow::ladder_total_rows(msgs);
                    call_flow::render_ladder_scrollbar(
                        frame,
                        ladder_area,
                        total_rows,
                        scroll,
                        &app.theme,
                    );
                }

                // Render message detail panel (right side) if split is active
                if let Some(detail_area) = detail_area {
                    // The ladder selection is a VISIBLE-row index; map it to
                    // the message it renders (folds hide rows; a transaction
                    // filter renders a subset of the dialog; merged/extended
                    // ladders interleave dialogs, resolved by the index map).
                    let provenance = raw_indices
                        .get(sel)
                        .copied()
                        .flatten()
                        .and_then(|raw| app.flow.ladder.index_map.get(raw).cloned());
                    let detail_sel = raw_indices
                        .get(sel)
                        .copied()
                        .flatten()
                        .map(|filtered_idx| {
                            app.flow
                                .transaction_filter
                                .as_ref()
                                .and_then(|key| {
                                    store.get(&cid).map(|d| {
                                        d.messages
                                            .iter()
                                            .enumerate()
                                            .filter(|(_, m)| {
                                                call_flow::transaction_key(m).as_ref() == Some(key)
                                            })
                                            .map(|(i, _)| i)
                                            .nth(filtered_idx)
                                            .unwrap_or(filtered_idx)
                                    })
                                })
                                .unwrap_or(filtered_idx)
                        })
                        .unwrap_or(sel);
                    let (detail_cid, detail_sel) = match &provenance {
                        Some((row_cid, idx)) => (row_cid.as_str(), *idx),
                        None => (cid.as_str(), detail_sel),
                    };
                    let metrics = call_flow::render_message_detail(
                        frame,
                        detail_area,
                        store,
                        &call_flow::render::MessageDetailView {
                            call_id: detail_cid,
                            selected_msg: detail_sel,
                            // The transaction filter frames a single dialog;
                            // a merged/extended row (provenance set) belongs
                            // to another dialog, so don't apply it there.
                            transaction_filter: if provenance.is_none() {
                                app.flow.transaction_filter.as_ref()
                            } else {
                                None
                            },
                            scroll_offset: app.flow.detail_scroll,
                            focused: app.flow.detail_focused,
                            header_form: app.header_form,
                            wrap: app.flow.detail_wrap,
                            hscroll: app.flow.detail_hscroll,
                            theme: &app.theme,
                        },
                    );
                    // Persist the render's clamped offsets so End / repeated
                    // Down/Right never strand the view past the content; the
                    // renderer clamps against the real (wrapped) geometry.
                    fb.flow_detail_scroll = Some(metrics.scroll);
                    fb.flow_detail_hscroll = Some(metrics.hscroll);
                    // The h-scroll headroom this geometry allows, so the next
                    // ←/→ press can say why it moved nothing (#188).
                    fb.flow_detail_max_hscroll = Some(metrics.max_hscroll);
                }
            }
        }
        View::RawMessage {
            call_id,
            message_index,
        } => {
            {
                let store = ds;
                let main_area = match store
                    .get(call_id)
                    .and_then(|d| d.messages.get(*message_index))
                    .and_then(|m| m.frame.as_ref())
                    .and_then(|f| app.notes.get(f))
                {
                    Some(note) => {
                        let (text_area, pane_area) = split_note_pane(main_area, note);
                        render_note_pane(frame, pane_area, note, &app.theme);
                        text_area
                    }
                    None => main_area,
                };
                let total_rows = msg_raw::render_raw_message(
                    frame,
                    main_area,
                    store,
                    &msg_raw::RawMessageView {
                        call_id,
                        message_index: *message_index,
                        scroll_offset: app.raw_msg_scroll,
                        search_query: &app.search_query,
                        syntax_highlight: app.syntax_highlight,
                        header_form: app.header_form,
                        theme: &app.theme,
                    },
                );
                // Clamp to content so End / over-eager PgDn self-correct.
                let viewport = main_area.height.saturating_sub(2);
                fb.raw_msg_scroll =
                    Some(app.raw_msg_scroll.min(total_rows.saturating_sub(viewport)));
            }
        }
        View::MessageDiff {
            call_id,
            msg1_idx,
            msg2_idx,
        } => {
            let store = ds;
            let total_rows = render_message_diff(
                frame,
                main_area,
                store,
                &MessageDiffView {
                    call_id,
                    msg1_idx: *msg1_idx,
                    msg2_idx: *msg2_idx,
                    scroll: app.diff_scroll,
                    header_form: app.header_form,
                    theme: &app.theme,
                },
            );
            let viewport = main_area.height.saturating_sub(2);
            fb.diff_scroll = Some(app.diff_scroll.min(total_rows.saturating_sub(viewport)));
        }
        View::CombinedDetail {
            call_id,
            indices,
            scope,
        } => {
            {
                let store = ds;
                let total_rows = msg_raw::render_combined_detail(
                    frame,
                    main_area,
                    store,
                    &msg_raw::CombinedDetailView {
                        call_id,
                        indices,
                        scope,
                        scroll_offset: app.raw_msg_scroll,
                        syntax_highlight: app.syntax_highlight,
                        header_form: app.header_form,
                        theme: &app.theme,
                    },
                );
                // Clamp to content so End (u16::MAX) lands on the last page
                // instead of a blank screen.
                let viewport = main_area.height.saturating_sub(2);
                fb.raw_msg_scroll =
                    Some(app.raw_msg_scroll.min(total_rows.saturating_sub(viewport)));
            }
        }
        View::Help => {
            // Clamp the scroll to the content height so you can't scroll past
            // the end (self-corrects an over-eager PgDn on the next frame).
            let visible = main_area.height.saturating_sub(2) as usize;
            let inner_width = main_area.width.saturating_sub(2) as usize;
            let max_scroll =
                help::help_line_count(inner_width, app.theme.sngrep).saturating_sub(visible) as u16;
            let clamped = app.help_scroll.min(max_scroll);
            fb.help_scroll = Some(clamped);
            help::render_help(
                frame,
                main_area,
                &app.theme,
                &app.version,
                &app.libpcap,
                clamped,
            );
        }
        View::Statistics => {
            fb.stats_scroll = Some(render_statistics(frame, main_area, app, ds, ss));
        }
        View::Talkers => {
            fb.talkers_scroll = Some(render_talkers(frame, main_area, app, ds));
        }
        View::CarrierMetrics => {
            fb.carrier_metrics_scroll = Some(render_carrier_metrics(frame, main_area, app, ds, ss));
        }
        View::CompareDialogs { a, b } => {
            fb.compare_scroll = Some(render_compare(frame, main_area, app, ds, a, b));
        }
        View::EndpointRollup { .. } => {
            fb.endpoint_scroll = Some(render_endpoint(frame, main_area, app, ds, ss));
        }
        View::CaptureHealth => {
            fb.capture_health_scroll = Some(render_capture_health(frame, main_area, app));
        }
        View::HepSenders => {
            fb.hep_senders_scroll = Some(render_hep_senders(frame, main_area, app));
        }
        View::TfpsObserve { .. } => {
            fb.tfps_scroll = Some(render_tfps(frame, main_area, app));
        }
        View::SecurityFindings => {
            fb.security_scroll = Some(render_security(frame, main_area, app));
        }
        View::CallVolume => {
            fb.call_volume_scroll = Some(render_call_volume(frame, main_area, app, ds));
        }
        View::SdpTimeline { call_id } => {
            fb.sdp_timeline_scroll = Some(render_sdp_timeline(frame, main_area, app, ds, call_id));
        }
        View::Conformance { call_id } => {
            fb.conformance_scroll =
                Some(render_conformance(frame, main_area, app, ds, ss, call_id));
        }
        View::RelayStats { .. } => {
            fb.relay_stats_scroll = Some(render_relay_stats(frame, main_area, app));
        }
        View::BpfFilter => {
            fb.bpf_scroll = Some(render_bpf_filter(frame, main_area, app));
        }
        View::QualityDashboard => {
            crate::tui::dashboard::render_dashboard(frame, main_area, app);
        }
        View::CallTimeline(call_id) => {
            crate::tui::timeline::render_timeline(frame, app, main_area, call_id);
        }
        View::StreamLossMap(key) => {
            crate::tui::loss_map::render_loss_map(frame, app, main_area, key);
        }
    }

    // F-key bar (context-sensitive) at bottom
    render_fkey_bar(
        frame,
        fkey_area,
        &app.current_view,
        &app.active_popup,
        app.file_open.manual_mode,
        &app.theme,
    );

    // Render popup overlay on top of everything (if active)
    if let Some(popup) = &app.active_popup {
        match popup {
            Popup::SaveDialog => {
                render_save_popup(frame, area, app);
            }
            Popup::FilterDialog => {
                render_filter_popup(frame, area, &app.filter_dialog, &app.theme);
            }
            Popup::SettingsDialog => {
                render_settings_popup(frame, area, app);
            }
            Popup::FileOpenDialog => {
                render_file_open_popup(frame, area, app);
            }
            Popup::NameAddress => {
                render_name_popup(frame, area, app);
            }
            Popup::QuitConfirm => {
                render_quit_confirm_popup(frame, area, app);
            }
            Popup::ClearConfirm(kind) => render_clear_confirm_popup(frame, area, app, *kind),
            Popup::NoteEditor => render_note_editor_popup(frame, area, app),
            Popup::UnsavedNotes => render_unsaved_notes_popup(frame, area, app),
            Popup::ArchivePassword => render_archive_password_popup(frame, area, app),
            Popup::G729Install => render_g729_install_popup(frame, area, app),
            Popup::CommandLine(command) => {
                render_command_line_popup(frame, area, command, &app.theme);
            }
        }
    }

    // Render column selector popup (not a Popup variant — it's call_list internal state)
    if app.call_list.column_selector_open {
        call_list::render_column_selector(frame, area, &app.call_list, &app.theme);
    }

    fb
}

/// The message a call-flow ladder row shows, by the row's `raw_index`.
///
/// The same three projections the detail pane resolves: a merged or extended
/// ladder carries each row's own dialog in its index map, a transaction filter
/// renders a subset of the anchor dialog, and otherwise the index is the
/// anchor dialog's own.
pub(in crate::tui) fn row_message<'s>(
    app: &App,
    store: &'s DialogStore,
    anchor: &str,
    raw: usize,
) -> Option<&'s crate::sip::SipMessage> {
    if let Some((cid, idx)) = app.flow.ladder.index_map.get(raw) {
        return store.get(cid).and_then(|d| d.messages.get(*idx));
    }
    let dialog = store.get(anchor)?;
    match app.flow.transaction_filter.as_ref() {
        Some(key) => dialog
            .messages
            .iter()
            .filter(|m| call_flow::transaction_key(m).as_ref() == Some(key))
            .nth(raw),
        None => dialog.messages.get(raw),
    }
}

/// The sorted `raw_index`es of the ladder rows whose message carries an
/// operator note, for the ladder's marker.
fn noted_rows(
    app: &App,
    store: &DialogStore,
    anchor: &str,
    raw_indices: &[Option<usize>],
) -> Vec<usize> {
    if app.notes.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<usize> = raw_indices
        .iter()
        .flatten()
        .copied()
        .filter(|&raw| {
            row_message(app, store, anchor, raw)
                .and_then(|m| m.frame.as_ref())
                .is_some_and(|f| app.notes.get(f).is_some())
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Split `area` into the view above and a note pane below, sized to the note
/// (at most six rows, and never more than half the area).
fn split_note_pane(area: Rect, note: &crate::annotate::NoteText) -> (Rect, Rect) {
    let lines = crate::annotate::tui::note_lines(note, Style::default()).len();
    let wanted = u16::try_from(lines).unwrap_or(u16::MAX).saturating_add(2);
    let height = wanted.min(6).min(area.height / 2).max(3);
    let [top, bottom] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(height)]).areas(area);
    (top, bottom)
}

/// Draw an operator note in its pane, under a title that says it is not
/// sipnab's analysis.
fn render_note_pane(
    frame: &mut ratatui::Frame,
    area: Rect,
    note: &crate::annotate::NoteText,
    theme: &Theme,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(crate::annotate::tui::PANE_TITLE)
        .border_style(Style::default().fg(theme.accent));
    let lines = crate::annotate::tui::note_lines(note, Style::default().fg(theme.foreground));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(ratatui::widgets::Wrap { trim: false }),
        area,
    );
}

/// Compose the statistics view's aggregate text — a full pass over every
/// dialog, so it is derived in `App::sync_caches` (churn-floored) and
/// cached, never recomputed per frame.
///
/// # Arguments
/// * `ds` - Dialog store snapshot to aggregate.
/// * `ss` - Stream store snapshot to aggregate.
///
/// # Returns
/// The full multi-line statistics text: totals, per-state counts and the
/// method distribution (both sorted by count descending, then name). Pure.
pub(in crate::tui) fn statistics_text(ds: &DialogStore, ss: &StreamStore) -> String {
    use std::collections::HashMap;

    let dialog_count = ds.len();
    let active_dialogs = ds.active_dialog_count();
    let active_calls = ds.active_call_count();
    let stream_count = ss.len();
    let orphaned = ss.orphaned_count();

    // Per-state counts
    let mut state_counts: HashMap<&str, usize> = HashMap::new();
    let mut method_counts: HashMap<&str, usize> = HashMap::new();
    let mut total_messages: usize = 0;

    for dialog in ds.iter() {
        let state_name = dialog.state().as_str();
        *state_counts.entry(state_name).or_insert(0) += 1;
        *method_counts.entry(dialog.method.as_str()).or_insert(0) += 1;
        total_messages += dialog.messages.len();
    }

    // Sort methods by count descending, then alphabetically
    let mut methods: Vec<(&&str, &usize)> = method_counts.iter().collect();
    crate::sort::sort_by_dyn(&mut methods, &mut |a, b| {
        b.1.cmp(a.1).then_with(|| a.0.cmp(b.0))
    });

    let mut text = format!(
        "Dialogs:           {dialog_count}\n\
         Active dialogs:    {active_dialogs}\n\
         Calls in progress: {active_calls}\n\
         Total messages:    {total_messages}\n\
         RTP streams:       {stream_count}\n\
         Orphaned streams:  {orphaned}\n"
    );

    // State breakdown
    if !state_counts.is_empty() {
        text.push_str("\nDialog states:\n");
        let mut states: Vec<(&&str, &usize)> = state_counts.iter().collect();
        crate::sort::sort_by_dyn(&mut states, &mut |a, b| {
            b.1.cmp(a.1).then_with(|| a.0.cmp(b.0))
        });
        for (state, count) in states {
            text.push_str(&format!("  {:<16} {count}\n", state));
        }
    }

    // Method distribution
    if !methods.is_empty() {
        text.push_str("\nMethod distribution:\n");
        for (method, count) in methods {
            text.push_str(&format!("  {:<16} {count}\n", method));
        }
    }

    // OpenSIPS E_SIPNAB_TH_MAP events, once any has arrived: the same counts
    // REST /v1/stats and MCP capture_status return.
    let t = ds.th_mapping_counts();
    if t.accepted + t.duplicate + t.conflict + t.malformed + t.refused_full > 0 {
        text.push_str("\nTopology hiding (E_SIPNAB_TH_MAP):\n");
        for (label, n) in [
            ("Accepted", t.accepted),
            ("Duplicate", t.duplicate),
            ("Conflicting", t.conflict),
            ("Malformed", t.malformed),
            ("Refused (full)", t.refused_full),
            ("Expired", t.expired),
            ("Held now", t.held),
            ("Waiting for SIP", t.pending),
        ] {
            text.push_str(&format!("  {label:<16}  {n}\n"));
        }
    }

    text.push('\n');
    text.push_str(PRESS_ESC_TO_RETURN);
    text
}

/// Render the statistics view: the cached `app.stats.text` (or a direct
/// recomputation on the first frame before the cache exists) inside a
/// bordered, scrollable paragraph.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Main-pane area for the view.
/// * `app` - Application state (cached text, scroll, theme).
/// * `ds` - Dialog store snapshot for the cache-miss fallback.
/// * `ss` - Stream store snapshot for the cache-miss fallback.
///
/// # Returns
/// The content-clamped scroll offset, reported back via `RenderFeedback`.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_statistics(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    ds: &DialogStore,
    ss: &StreamStore,
) -> u16 {
    // Serve the sync_caches-derived text; fall back to a direct pass only
    // when no cache exists yet (first frame lost the sync try_read race).
    let fallback;
    let text: &str = if app.stats.text.is_empty() {
        fallback = statistics_text(ds, ss);
        &fallback
    } else {
        &app.stats.text
    };
    render_text_panel(frame, area, app, " Statistics ", text, app.stats_scroll)
}

/// Build the talkers ranking text: participants ranked by dialog count, busiest
/// first, by source IP.
///
/// Ranks through the shared `crate::sip::talkers` accumulator — the same
/// crediting rule the MCP `top_talkers` tool and `GET /v1/talkers` use — so the
/// three surfaces cannot disagree about who was busiest. `ip` is the triage
/// default: the SENDER of each message, so a proxy does not top the ranking for
/// calls it only forwarded.
///
/// # Arguments
/// * `ds` - Dialog store snapshot to rank.
pub(in crate::tui) fn talkers_text(ds: &DialogStore) -> String {
    use crate::sip::talkers::{TalkerAccumulator, TalkerDimension};
    use std::collections::BTreeMap;

    let dim = TalkerDimension::Ip;
    let mut tally: BTreeMap<String, TalkerAccumulator> = BTreeMap::new();
    for d in ds.iter() {
        dim.credit(d, &mut tally);
    }
    let mut rows: Vec<(&String, &TalkerAccumulator)> = tally.iter().collect();
    crate::sort::sort_by_dyn(&mut rows, &mut |a, b| {
        b.1.dialogs
            .cmp(&a.1.dialogs)
            .then_with(|| b.1.messages.cmp(&a.1.messages))
            .then_with(|| a.0.cmp(b.0))
    });

    let mut text = String::new();
    if rows.is_empty() {
        text.push_str("No dialogs captured yet.\n");
    } else {
        text.push_str(&format!(
            "{:<3} {:<24} {:>7} {:>8} {:>7} {:>8} {:>6}\n",
            "#", "Source IP", "Dialogs", "Messages", "INVITEs", "Answered", "Failed"
        ));
        for (i, (key, acc)) in rows.iter().enumerate() {
            text.push_str(&format!(
                "{:<3} {:<24} {:>7} {:>8} {:>7} {:>8} {:>6}\n",
                i + 1,
                key,
                acc.dialogs,
                acc.messages,
                acc.invites,
                acc.answered,
                acc.failed
            ));
        }
        text.push_str(&format!(
            "\n{}.\n",
            crate::tui::count_noun(rows.len(), "distinct talker", "distinct talkers")
        ));
        text.push_str(
            "A participant is credited for every dialog it took part in, so shares overlap.\n",
        );
    }
    text.push('\n');
    text.push_str(PRESS_ESC_TO_RETURN);
    text
}

/// Render the talkers view: the cached `app.talkers.text` (or a direct
/// recomputation on the first frame) inside a bordered, scrollable paragraph.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Main-pane area for the view.
/// * `app` - Application state (cached text, scroll, theme).
/// * `ds` - Dialog store snapshot for the cache-miss fallback.
///
/// # Returns
/// The content-clamped scroll offset, reported back via `RenderFeedback`.
pub(in crate::tui) fn render_talkers(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    ds: &DialogStore,
) -> u16 {
    let fallback;
    let text: &str = if app.talkers.text.is_empty() {
        fallback = talkers_text(ds);
        &fallback
    } else {
        &app.talkers.text
    };
    render_text_panel(
        frame,
        area,
        app,
        " Top talkers (by source IP) ",
        text,
        app.talkers_scroll,
    )
}

/// Build the carrier-metrics table: ASR/NER/ACD per destination IP.
///
/// Accumulates through the shared `crate::sip::group_metrics` — the same
/// per-group figures `GET /v1/dialogs/rates` reports — so the two surfaces agree
/// on a route's answer-seizure ratio. Groups by `dst.ip`, the destination each
/// call was routed to. A group whose INVITEs never reached a final response
/// shows `—` for a ratio rather than a misleading zero.
///
/// # Arguments
/// * `ds` - Dialog store snapshot to group.
/// * `ss` - Stream store snapshot (grounds the MOS side of the metrics).
pub(in crate::tui) fn carrier_metrics_text(ds: &DialogStore, ss: &StreamStore) -> String {
    use crate::sip::group_metrics::{GroupAccumulator, group_value_raw};
    use std::collections::HashMap;

    let dimension = "dst.ip";
    let delay = crate::rtp::quality::MosDelay::from_capture(ss);
    let mut tally: HashMap<String, GroupAccumulator> = HashMap::new();
    // One grouping of the streams, not a scan of the store per dialog.
    let by_call = ss.by_call();
    for d in ds.iter() {
        let streams = by_call.of(&d.call_id);
        if let Some(value) = group_value_raw(dimension, d, streams) {
            tally.entry(value).or_default().add(d, streams, delay);
        }
    }
    let mut rows: Vec<(&String, &GroupAccumulator)> = tally.iter().collect();
    crate::sort::sort_by_dyn(&mut rows, &mut |a, b| {
        b.1.dialogs().cmp(&a.1.dialogs()).then_with(|| a.0.cmp(b.0))
    });

    // `—` when the metric has no decided population, never a zero that would
    // read as a perfect (or terrible) route.
    let cell = |acc: &GroupAccumulator, metric: &str, suffix: &str| -> String {
        match acc.value_of(metric) {
            Some(Ok(v)) => format!("{v:.1}{suffix}"),
            _ => "—".to_string(),
        }
    };

    let mut text = String::new();
    if rows.is_empty() {
        text.push_str("No dialogs captured yet.\n");
    } else {
        text.push_str(&format!(
            "{:<24} {:>6} {:>8} {:>8} {:>9}\n",
            "Destination IP", "Calls", "ASR", "NER", "ACD"
        ));
        for (dest, acc) in &rows {
            text.push_str(&format!(
                "{:<24} {:>6} {:>8} {:>8} {:>9}\n",
                dest,
                acc.dialogs(),
                cell(acc, "asr", "%"),
                cell(acc, "ner", "%"),
                cell(acc, "acd", "s"),
            ));
        }
        text.push_str(&format!(
            "\n{}.\n\n",
            crate::tui::count_noun(rows.len(), "destination", "destinations")
        ));
        // One defined term per line: the old single-sentence legend ran past
        // the right border at 80 columns and never said what the letters were.
        // A call attempt is an INVITE that got a final response (a seizure).
        text.push_str(
            "  ASR  Answer-seizure ratio: the share of call attempts that were \
             answered (2xx).\n\
             \x20 NER  Network effectiveness ratio: the share of call attempts the \
             far end answered or refused (busy, unavailable, declined) rather \
             than ones the network lost.\n\
             \x20 ACD  Average call duration: mean seconds of the calls answered \
             and hung up inside the capture.\n\n\
             A call attempt is an INVITE that got a final response. A dash means \
             no call attempt in that group did.\n",
        );
    }
    text.push('\n');
    text.push_str(PRESS_ESC_TO_RETURN);
    text
}

/// Render the carrier-metrics view: the cached `app.carrier_metrics.text` (or a
/// direct recomputation on the first frame) inside a bordered, scrollable
/// paragraph.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Main-pane area for the view.
/// * `app` - Application state (cached text, scroll, theme).
/// * `ds` - Dialog store snapshot for the cache-miss fallback.
/// * `ss` - Stream store snapshot for the cache-miss fallback.
///
/// # Returns
/// The content-clamped scroll offset, reported back via `RenderFeedback`.
pub(in crate::tui) fn render_carrier_metrics(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    ds: &DialogStore,
    ss: &StreamStore,
) -> u16 {
    let fallback;
    let text: &str = if app.carrier_metrics.text.is_empty() {
        fallback = carrier_metrics_text(ds, ss);
        &fallback
    } else {
        &app.carrier_metrics.text
    };
    render_text_panel(
        frame,
        area,
        app,
        " Carrier metrics (by destination IP) ",
        text,
        app.carrier_metrics_scroll,
    )
}

/// The line a text view with nothing to show ends with: the key that
/// leaves it. One wording for every such view.
pub(in crate::tui) const PRESS_ESC_TO_RETURN: &str = "Press Esc to return.";

/// Build the two-call comparison table over the shared
/// [`crate::sip::dialog::compare_dialogs`] rule, so this view names the same
/// differences `GET /v1/dialogs/compare` and the MCP `compare_dialogs` tool do.
///
/// Each of the four compared fields (state, final status, message count,
/// methods) is a row with both sides; a differing field is flagged so the eye
/// lands on why one call worked and the other did not. `hints` are shown per
/// side but, like the shared rule, not diffed. A Call-ID no longer in the
/// capture is reported rather than silently dropped.
///
/// # Arguments
/// * `ds` - Dialog store snapshot holding both calls.
/// * `a_id` - Call-ID of the first call.
/// * `b_id` - Call-ID of the second call.
pub(in crate::tui) fn compare_dialogs_text(ds: &DialogStore, a_id: &str, b_id: &str) -> String {
    use std::fmt::Write as _;

    let (Some(a), Some(b)) = (ds.get(a_id), ds.get(b_id)) else {
        let mut out = String::new();
        if ds.get(a_id).is_none() {
            let _ = writeln!(out, "  Call A ({a_id}) is no longer in the capture.");
        }
        if ds.get(b_id).is_none() {
            let _ = writeln!(out, "  Call B ({b_id}) is no longer in the capture.");
        }
        let _ = writeln!(out, "\n  {PRESS_ESC_TO_RETURN}");
        return out;
    };

    let cmp = crate::sip::dialog::compare_dialogs(a, b);
    let differs = |field: &str| -> &'static str {
        if cmp.differences.iter().any(|d| d == field) {
            "  (differs)"
        } else {
            ""
        }
    };
    let status = |code: Option<u16>| code.map_or_else(|| "—".to_string(), |c| c.to_string());

    let mut out = String::new();
    let _ = writeln!(out, "  A: {}", cmp.a.call_id);
    let _ = writeln!(out, "  B: {}", cmp.b.call_id);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  {:<14}A: {:<28}B: {}{}",
        "State",
        cmp.a.state,
        cmp.b.state,
        differs("state")
    );
    let _ = writeln!(
        out,
        "  {:<14}A: {:<28}B: {}{}",
        "Final status",
        status(cmp.a.final_status_code),
        status(cmp.b.final_status_code),
        differs("final_status_code")
    );
    let _ = writeln!(
        out,
        "  {:<14}A: {:<28}B: {}{}",
        "Messages",
        cmp.a.msg_count,
        cmp.b.msg_count,
        differs("msg_count")
    );
    let _ = writeln!(
        out,
        "  {:<14}A: {:<28}B: {}{}",
        "Methods",
        cmp.a.methods.join(","),
        cmp.b.methods.join(","),
        differs("methods")
    );
    let _ = writeln!(out);
    if cmp.differences.is_empty() {
        let _ = writeln!(
            out,
            "  Differences: none — the two calls match on every compared field"
        );
    } else {
        let names: Vec<&str> = cmp
            .differences
            .iter()
            .map(|d| compare_field_name(d))
            .collect();
        let _ = writeln!(out, "  Differences: {}", names.join(", "));
    }
    for (label, hints) in [("A", &cmp.a.hints), ("B", &cmp.b.hints)] {
        if !hints.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "  {label} hints:");
            for h in hints {
                let _ = writeln!(out, "    - {h}");
            }
        }
    }
    out
}

/// The human name of a compared field, for the compare view's `Differences`
/// line. The shared rule names fields by their JSON keys (`msg_count`), which
/// the REST and MCP surfaces keep; a person reading a terminal gets words. An
/// unknown key is shown as it is, so a field added to the rule still appears.
fn compare_field_name(field: &str) -> &str {
    match field {
        "state" => "state",
        "final_status_code" => "final status",
        "msg_count" => "message count",
        "methods" => "methods",
        other => other,
    }
}

/// Recent-dialog page size for the endpoint rollup — bounds `recent_call_ids`,
/// the only part of the report `crate::sip::endpoint::describe` limits.
const ENDPOINT_RECENT_LIMIT: usize = 20;

/// Build the per-endpoint rollup: everything one endpoint (an IP, here) did,
/// through the shared [`crate::sip::endpoint::describe`] — the same scan
/// `GET /v1/endpoints` and the MCP `describe_endpoint` tool report, raw. STUB —
/// filled in after the failing test.
pub(in crate::tui) fn endpoint_text(
    ds: &DialogStore,
    ss: &StreamStore,
    selector: &crate::sip::endpoint::Selector,
) -> String {
    use std::fmt::Write as _;

    let r = crate::sip::endpoint::describe(ds, ss, selector, ENDPOINT_RECENT_LIMIT);

    let counts = |m: &std::collections::BTreeMap<String, usize>| -> String {
        if m.is_empty() {
            "—".to_string()
        } else {
            m.iter()
                .map(|(k, v)| format!("{k} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };

    let mut out = String::new();
    let _ = writeln!(out, "Endpoint {}", r.value);
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  Dialogs: {}    Messages sent: {}  received: {}",
        r.dialogs, r.messages_sent, r.messages_received
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "  By method:   {}", counts(&r.by_method));
    let _ = writeln!(out, "  By state:    {}", counts(&r.by_state));
    let _ = writeln!(out);

    let rate = r.calls.failure_rate_pct.map_or_else(
        || "no final status".to_string(),
        |p| format!("{p:.1}% fail"),
    );
    let _ = writeln!(
        out,
        "  INVITEs: {}   with final: {}   failed: {}   ({rate})",
        r.calls.invites, r.calls.with_final_status, r.calls.failed
    );
    let _ = writeln!(out);

    if r.registration.applicable {
        let _ = writeln!(
            out,
            "  Registration: {} dialogs, {} ok, {} failed, {} auth-loops",
            r.registration.dialogs,
            r.registration.succeeded,
            r.registration.failed,
            r.registration.auth_loops
        );
    } else {
        let _ = writeln!(out, "  Registration: not applicable");
    }
    let _ = writeln!(out);

    if r.banners.is_empty() {
        let _ = writeln!(out, "  User-Agent/Server: none seen");
    } else {
        let _ = writeln!(out, "  User-Agent/Server:");
        for b in &r.banners {
            let _ = writeln!(out, "    {}: {} (x{})", b.header, b.value, b.count);
        }
    }
    let _ = writeln!(out);

    if r.streams.count == 0 {
        let _ = writeln!(out, "  Streams: none");
    } else {
        let codecs = if r.streams.codecs.is_empty() {
            "—".to_string()
        } else {
            r.streams.codecs.join(", ")
        };
        let jitter = r
            .streams
            .max_jitter_ms
            .map_or_else(|| "—".to_string(), |j| format!("{j:.1}"));
        let _ = writeln!(
            out,
            "  Streams: {}   codecs: {}   packets {}  lost {}  max jitter {jitter} ms",
            r.streams.count, codecs, r.streams.packets, r.streams.lost_packets
        );
    }

    let shown = r.recent_call_ids.len();
    if shown > 0 {
        let _ = writeln!(out);
        let _ = writeln!(out, "  Recent calls ({shown} of {}):", r.dialogs);
        for id in &r.recent_call_ids {
            let _ = writeln!(out, "    {id}");
        }
        if r.truncated {
            let _ = writeln!(out, "    … {} more", r.dialogs.saturating_sub(shown));
        }
    }
    out
}

/// A short label for a mid-call SDP event, for the timeline's event column.
fn sdp_event_label(e: &crate::sip::sdp_timeline::SdpEvent) -> String {
    use crate::sip::sdp_timeline::SdpEvent;
    match e {
        SdpEvent::Hold => "on hold".to_string(),
        SdpEvent::Resume => "resumed".to_string(),
        SdpEvent::CodecChange => "codec change".to_string(),
        SdpEvent::T38Switch => "switched to T.38 fax".to_string(),
        SdpEvent::MediaAnchorChange => "media anchor moved".to_string(),
        SdpEvent::Transfer { target } => match target {
            Some(t) => format!("transfer to {t}"),
            None => "transfer (no Refer-To)".to_string(),
        },
        // Exhaustive within this crate: a new SdpEvent variant should make this
        // fail to compile so the timeline learns to label it, rather than fall
        // into a generic arm silently.
    }
}

/// Build the SDP offer/answer timeline for a dialog: each offer and answer in
/// order, with its codecs, media anchor and mode, and any mid-call event (hold,
/// resume, codec change, T.38, a moved anchor, a transfer) — the distilled view
/// of what `RawMessage` shows only as raw SDP. Reads the `sdp_timeline` the MCP
/// `get_sdp_timeline` tool and the JSON export read, taking the slice as an
/// argument so the conversion is pure.
///
/// STUB — filled in after the failing test.
pub(in crate::tui) fn sdp_timeline_text(
    exchanges: &[crate::sip::sdp_timeline::SdpExchange],
) -> String {
    use crate::sip::sdp_timeline::OfferAnswer;
    use std::fmt::Write as _;

    let mut out = String::new();
    if exchanges.is_empty() {
        let _ = writeln!(out, "  No SDP offers or answers in this call.");
        let _ = writeln!(out, "\n  {PRESS_ESC_TO_RETURN}");
        return out;
    }
    for x in exchanges {
        let dir = match x.direction {
            OfferAnswer::Offer => "OFFER ",
            OfferAnswer::Answer => "ANSWER",
        };
        let media = if x.is_t38 {
            "T.38 fax".to_string()
        } else if x.codecs.is_empty() {
            "—".to_string()
        } else {
            x.codecs.join(",")
        };
        let addr = format!(
            "{}:{}",
            x.media_addr.as_deref().unwrap_or("—"),
            x.media_port
                .map_or_else(|| "—".to_string(), |p| p.to_string()),
        );
        let event = x
            .event
            .as_ref()
            .map_or_else(String::new, |e| format!("   ← {}", sdp_event_label(e)));
        let _ = writeln!(
            out,
            "  {}  {dir}  {media:<20}  {addr:<22}  {}{event}",
            x.timestamp.format("%H:%M:%S%.3f"),
            x.mode,
        );
    }
    out
}

/// Build the RFC-conformance panel for a dialog: its lint findings, each with a
/// severity, RFC citation, the message it was drawn from, and the
/// observed/expected/explanation — the same findings
/// `GET /v1/dialogs/{id}/lint` and the MCP `lint_dialog` tool report. Takes the
/// outcome as an argument so the conversion is pure.
///
/// STUB — filled in after the failing test.
pub(in crate::tui) fn conformance_text(
    outcome: &crate::sip::lint::LintOutcome,
    message_count: usize,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if outcome.findings.is_empty() {
        let _ = writeln!(out, "  No RFC conformance findings — this call is clean.");
        let _ = writeln!(out, "\n  {PRESS_ESC_TO_RETURN}");
        return out;
    }
    let _ = writeln!(
        out,
        "  {}",
        crate::tui::count_noun(outcome.findings.len(), "finding", "findings")
    );
    for f in &outcome.findings {
        let _ = writeln!(out);
        // Counted from 1, as the ladder a reader compares it with is: the
        // zero-based `msg #0` pointed one row above the message it meant.
        let _ = writeln!(
            out,
            "  [{}]  {}, message {} of {message_count}",
            f.severity.as_str().to_uppercase(),
            f.citation(),
            f.message_index + 1,
        );
        // The rule ID on its own line: beside the citation it ran past the
        // right border at 80 columns.
        let _ = writeln!(out, "    {}", f.rule_id);
        let _ = writeln!(out, "    observed:  {}", f.observed);
        let _ = writeln!(out, "    expected:  {}", f.expected);
        let _ = writeln!(out, "    {}", f.explanation);
    }
    out
}

/// Render a dialog's RFC-conformance findings. Parameterized by the Call-ID on
/// the view; lints the one dialog each frame (cheap — one dialog, not a
/// whole-store scan) through the shared `crate::sip::lint` catalog, grounding
/// the media rules off its streams the same way `GET /v1/dialogs/{id}/lint`
/// does. Returns the clamped scroll.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_conformance(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    ds: &DialogStore,
    ss: &StreamStore,
    call_id: &str,
) -> u16 {
    let text = match ds.get(call_id) {
        Some(dialog) => {
            let media = crate::sip::lint::ObservedMedia::from_streams(ss.streams_for(call_id));
            let outcome = crate::sip::lint::Linter::new(crate::sip::lint::LintConfig::new())
                .lint_dialog_with_media_detailed(dialog, &media);
            conformance_text(&outcome, dialog.messages.len())
        }
        None => format!("  Call {call_id} is no longer in the capture.\n"),
    };
    render_text_panel(
        frame,
        area,
        app,
        " RFC conformance ",
        &text,
        app.conformance_scroll,
    )
}

/// Render a dialog's SDP offer/answer timeline. Parameterized by the Call-ID on
/// the view, so — like the message-diff and compare views — it renders straight
/// from the store each frame; a dialog's `sdp_timeline` is a short vector, not a
/// whole-store scan. Returns the clamped scroll.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_sdp_timeline(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    ds: &DialogStore,
    call_id: &str,
) -> u16 {
    let text = match ds.get(call_id) {
        Some(d) => sdp_timeline_text(&d.sdp_timeline),
        None => format!("  Call {call_id} is no longer in the capture.\n"),
    };
    render_text_panel(
        frame,
        area,
        app,
        " SDP offer/answer timeline ",
        &text,
        app.sdp_timeline_scroll,
    )
}

/// Render the two-call comparison view. Parameterized by the two Call-IDs on
/// the view, so — like the message-diff view — it renders straight from the
/// store each frame rather than through a cross-tick cache; the comparison is a
/// handful of field lookups, not a whole-store accumulation.
///
/// # Side effects
/// Draws to `frame` only. Returns the clamped scroll.
pub(in crate::tui) fn render_compare(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    ds: &DialogStore,
    a_id: &str,
    b_id: &str,
) -> u16 {
    let text = compare_dialogs_text(ds, a_id, b_id);
    render_text_panel(
        frame,
        area,
        app,
        " Compare two calls ",
        &text,
        app.compare_scroll,
    )
}

/// Render the per-endpoint rollup view. Serves the cross-tick cache
/// [`crate::tui::state::EndpointCache`] `sync_caches` fills, and falls back to a
/// direct scan on the first frame after the view opens (before the cache is
/// populated) so the panel is never briefly blank. Returns the clamped scroll.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_endpoint(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    ds: &DialogStore,
    ss: &StreamStore,
) -> u16 {
    let fallback;
    let text: &str = if app.endpoint.text.is_empty() {
        fallback = match &app.current_view {
            View::EndpointRollup { ip } => match ip.parse::<std::net::IpAddr>() {
                Ok(addr) => endpoint_text(ds, ss, &crate::sip::endpoint::Selector::Ip(addr)),
                Err(_) => format!("Endpoint {ip}\n\n  (not a valid address)\n"),
            },
            _ => String::new(),
        };
        &fallback
    } else {
        &app.endpoint.text
    };
    render_text_panel(frame, area, app, " Endpoint ", text, app.endpoint_scroll)
}

/// Build the capture-health panel from a
/// [`crate::output::prometheus::CaptureQuality`] snapshot — the same counters
/// `GET /v1/stats` reports under `capture_quality`, spelled for a terminal.
///
/// Taking the snapshot as an argument keeps this pure: `CaptureQuality::current`
/// reads process-global atomics, so the caller passes a value and a test builds
/// its own rather than depending on whatever the process happens to hold.
///
/// STUB — filled in after the failing test.
pub(in crate::tui) fn capture_health_text(q: &crate::output::prometheus::CaptureQuality) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if q.degraded() {
        let _ = writeln!(
            out,
            "  Status: DEGRADED — packets were lost or timestamps corrupted",
        );
    } else {
        let _ = writeln!(out, "  Status: no degradation observed");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "  Loss (packets that never reached the analysis):");
    let _ = writeln!(
        out,
        "    Kernel-dropped (ring full):   {}",
        q.kernel_dropped_packets
    );
    let _ = writeln!(
        out,
        "    Interface/driver-dropped:     {}",
        q.interface_dropped_packets
    );
    let _ = writeln!(
        out,
        "    Incomplete IP datagrams:      {}",
        q.incomplete_ip_datagrams
    );
    let _ = writeln!(
        out,
        "    Corrupt timestamps:           {}",
        q.invalid_timestamps
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "  Decode (frames present but unread):");
    let _ = writeln!(
        out,
        "    Undecodable frames:           {}",
        q.undecodable_frames
    );
    let _ = writeln!(
        out,
        "    Snapped (truncated) frames:   {}",
        q.snapped_frames
    );
    let _ = writeln!(
        out,
        "    Undecrypted TLS records:      {}",
        q.undecrypted_tls_records
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "  Network (media-path signals):");
    let _ = writeln!(
        out,
        "    Unanswered STUN/TURN:         {}",
        q.unanswered_nat_requests
    );
    let _ = writeln!(
        out,
        "    Lapsed TURN allocations:      {}",
        q.lapsed_turn_allocations
    );
    let _ = writeln!(
        out,
        "    Streams on lapsed allocations: {}",
        q.lapsed_turn_allocation_streams
    );
    let _ = writeln!(
        out,
        "    ICE role conflicts:           {}",
        q.ice_role_conflicts
    );
    out
}

/// The widest a call-volume histogram bar renders — the busiest bucket fills
/// it, the rest scale against it.
const VOLUME_BAR_WIDTH: usize = 40;

/// Bucket width for the call-volume histogram, matching `GET /v1/timeline`'s
/// default so the TUI and REST bucket the same way. Shared with `sync_caches`,
/// which fills the cache the view scrolls.
pub(in crate::tui) const VOLUME_BUCKET_SECONDS: u64 = 60;

/// Build the call-volume histogram: dialogs per fixed-width time bucket, the
/// same buckets `GET /v1/timeline` and the MCP `timeline` tool report, drawn as
/// one text bar per bucket. Empty intervals are kept — a lull is information.
/// A span wider than the store's bound is one line saying so, with the
/// store's reason.
pub(in crate::tui) fn volume_histogram_text(ds: &DialogStore, width_seconds: u64) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let buckets = match ds.timeline_buckets(width_seconds) {
        Ok(buckets) => buckets,
        Err(e) => {
            let _ = writeln!(out, "  No histogram: {e}.");
            return out;
        }
    };
    if buckets.is_empty() {
        let _ = writeln!(out, "  No calls in the capture.");
        let _ = writeln!(out, "\n  {PRESS_ESC_TO_RETURN}");
        return out;
    }
    // Scale every bar against the busiest bucket, which fills the width.
    let max = buckets.iter().map(|(_, c)| *c).max().unwrap_or(0).max(1);
    for (ts, count) in &buckets {
        let bar_len = (u128::from(*count) * VOLUME_BAR_WIDTH as u128 / u128::from(max)) as usize;
        let bar = "█".repeat(bar_len);
        let _ = writeln!(
            out,
            "  {}  {bar:<VOLUME_BAR_WIDTH$}  {count}",
            ts.format("%Y-%m-%d %H:%M:%S"),
        );
    }
    out
}

/// Render the call-volume histogram view. Serves the cross-tick cache
/// [`crate::tui::state::VolumeCache`] `sync_caches` fills, falling back to a
/// direct bucketing on the first frame after the view opens. Returns the
/// clamped scroll.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_call_volume(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    ds: &DialogStore,
) -> u16 {
    let fallback;
    let text: &str = if app.call_volume.text.is_empty() {
        fallback = volume_histogram_text(ds, VOLUME_BUCKET_SECONDS);
        &fallback
    } else {
        &app.call_volume.text
    };
    let title = format!(" Call volume ({VOLUME_BUCKET_SECONDS}-second buckets) ");
    render_text_panel(frame, area, app, &title, text, app.call_volume_scroll)
}

/// Render the capture-health view. Reads the process-global counters through
/// `CaptureQuality::current` each frame (cheap — atomics, no store scan) and
/// paints [`capture_health_text`]. Returns the clamped scroll.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_capture_health(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
) -> u16 {
    let q = crate::output::prometheus::CaptureQuality::current();
    let mut text = capture_health_text(&q);
    if let Some(line) = hep_senders_summary(&hep_senders_report(app)) {
        text.push('\n');
        text.push_str(&line);
        text.push('\n');
    }
    render_text_panel(
        frame,
        area,
        app,
        " Capture health ",
        &text,
        app.capture_health_scroll,
    )
}

/// The HEP senders report as this session's capture meter carries it, built
/// by the one function `--hep-senders`, REST and MCP call.
fn hep_senders_report(app: &App) -> crate::output::model::HepSendersReport {
    crate::capture::hep_roster::senders_report(
        app.capture_meter.as_ref().and_then(|m| m.hep_roster()),
        usize::MAX,
    )
}

/// The one line the capture-health panel gives the HEP listener, pointing at
/// the key that opens the rest. `None` when the run has no listener, where
/// the line would only say there is nothing to see.
pub(in crate::tui) fn hep_senders_summary(
    report: &crate::output::model::HepSendersReport,
) -> Option<String> {
    report.listening.then(|| {
        format!(
            "  HEP senders: {} tracked, {} silent, {} refused - press s for the roster",
            report.senders_tracked, report.senders_silent, report.packets_refused
        )
    })
}

/// Render the HEP senders view: the table `--hep-senders` prints, over the
/// roster the listener hung on the capture meter. Returns the clamped scroll.
pub(in crate::tui) fn render_hep_senders(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
) -> u16 {
    let text = hep_senders_report(app).to_text();
    render_text_panel(
        frame,
        area,
        app,
        " HEP senders ",
        &text,
        app.hep_senders_scroll,
    )
}

/// Build the security-findings panel from a
/// [`crate::security::findings::FindingsReport`] — the armed detectors' recorded
/// findings, the same the `GET /v1/security/findings` route and the MCP
/// `security_findings` tool report. Takes the report as an argument so the
/// conversion is pure; a run with no detector armed shows the report's note
/// (which tells "nothing tripped" apart from "nothing was watching") rather than
/// an empty list. A finding's detail is the detector's own raw string.
///
/// STUB — filled in after the failing test.
pub(in crate::tui) fn findings_text(report: &crate::security::findings::FindingsReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if report.armed_kinds.is_empty() {
        let _ = writeln!(out, "  Detectors armed: none");
    } else {
        let _ = writeln!(out, "  Detectors armed: {}", report.armed_kinds.join(", "));
    }
    // Whether the scanners `scanner` above detects are also answered. The
    // TUI never answers one, so this is detect-only or none sent.
    match report.scanner_response {
        "detect_only" => {
            let _ = writeln!(
                out,
                "  Scanner responses: detect-only, scanners are detected and never answered"
            );
        }
        "not_answering" => {
            let _ = writeln!(out, "  Scanner responses: none sent by this run");
        }
        "answering" => {
            let _ = writeln!(out, "  Scanner responses: detected scanners are answered");
        }
        _ => {}
    }
    if let Some(note) = &report.note {
        let _ = writeln!(out);
        let _ = writeln!(out, "  {note}");
    }
    if report.rows.is_empty() {
        if report.detection_armed {
            let _ = writeln!(out);
            let _ = writeln!(out, "  No findings — nothing has tripped a detector.");
        }
        return out;
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  {} (of {}):",
        crate::tui::count_noun(report.rows.len(), "finding", "findings"),
        report.total_matched
    );
    for f in &report.rows {
        let _ = writeln!(out);
        // Raw: the detail is the detector's own string — a scanner rule's is the
        // sender's own User-Agent text — shown as-is for a human reader.
        let _ = writeln!(out, "  [{}]  {}", f.rule_name, f.src_ip);
        let _ = writeln!(out, "    {}", f.detail);
        let _ = writeln!(out, "    at {}", f.timestamp.to_rfc3339());
    }
    if report.truncated {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  … more findings not shown ({} total)",
            report.total_matched
        );
    }
    out
}

/// How many security findings the view renders before it says "more not shown".
const SECURITY_FINDINGS_LIMIT: usize = 200;

/// Render the security-findings view. Builds the report from the shared alert
/// engine each frame (a read lock over a bounded ring — cheap) through
/// [`crate::security::findings::build_report`], the same producer
/// `GET /v1/security/findings` uses, and paints [`findings_text`]. Returns the
/// clamped scroll.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_security(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
) -> u16 {
    let report = {
        let guard = app.alert_engine.as_ref().map(|e| e.read());
        crate::security::findings::build_report(
            guard.as_deref(),
            &app.armed_detections,
            &[],
            None,
            SECURITY_FINDINGS_LIMIT,
        )
        .with_scanner_response(app.scanner_response)
    };
    let text = findings_text(&report);

    render_text_panel(
        frame,
        area,
        app,
        " Security findings ",
        &text,
        app.security_scroll,
    )
}

/// Render the TFPS-observe view: the enforcing peer's banned sources or drop
/// counters. Serves the text the off-thread worker composed (an asked answer, an
/// "asking…" line while it is in flight, or the peer's own not-installed words),
/// so the draw pass never spawns a child process. Returns the clamped scroll.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_tfps(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
) -> u16 {
    use crate::tui::tfps_observe::TfpsMode;
    let title = match &app.current_view {
        View::TfpsObserve {
            mode: TfpsMode::Banned,
        } => " TFPS — banned sources ",
        View::TfpsObserve {
            mode: TfpsMode::Dropped,
        } => " TFPS — dropped packets ",
        _ => " TFPS observe ",
    };
    let text: &str = if app.tfps.text.is_empty() {
        "asking tfps_ctl…"
    } else {
        &app.tfps.text
    };

    render_text_panel(frame, area, app, title, text, app.tfps_scroll)
}

/// Render the relay-statistics view (ST8): the live relay's own counters, the
/// names it knows, or a comparison against this capture.
///
/// Serves the text `sync_caches` composed off the input path (an asked answer,
/// or an ST-S4 classification when the relay could not be reached), so the draw
/// pass never transmits. Returns the clamped scroll.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_relay_stats(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
) -> u16 {
    let title = match &app.current_view {
        View::RelayStats {
            mode: RelayStatsMode::Names,
            ..
        } => " Relay statistics — names the relay knows ",
        View::RelayStats {
            mode: RelayStatsMode::Compare,
            ..
        } => " Relay statistics — relay vs capture ",
        View::RelayStats {
            mode: RelayStatsMode::Sessions,
            ..
        } => " Relay sessions — what the relay holds ",
        View::RelayStats {
            mode: RelayStatsMode::SessionCall,
            ..
        } => " Relay sessions — one call ",
        View::RelayStats {
            mode: RelayStatsMode::SessionCompare,
            ..
        } => " Relay sessions — relay sockets vs capture ",
        _ => " Relay statistics ",
    };
    // The text `sync_caches` composed off the input path: an asked answer, an
    // "asking…" line while a worker is in flight, or an ST-S4 classification.
    let text: &str = if app.relay_stats.text.is_empty() {
        "asking the relay…"
    } else {
        &app.relay_stats.text
    };

    render_text_panel(frame, area, app, title, text, app.relay_stats_scroll)
}

/// Rows the editor's input box occupies at the bottom of the popup: a bordered
/// single-line field (top border, the line, bottom border). The preview takes
/// the rest, so its scroll clamp subtracts this.
pub(in crate::tui) const BPF_INPUT_ROWS: u16 = 3;

/// Render the BPF-filter editor popup: a composed-filter preview above a text
/// input for the appended expression.
///
/// The preview shows the CURRENT filter composed with what the operator has
/// typed (empty input shows the current filter unchanged), wrapped to the width
/// and scrollable — the generated default runs to thousands of columns. The
/// input box below shows the append mode and the typed expression.
///
/// # Returns
/// The scroll offset the preview was clamped to, which the caller stores so an
/// over-eager `End`/`PgDn` self-corrects on the next frame.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_bpf_filter(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
) -> u16 {
    // Preview on top, the input box pinned to the bottom.
    let [preview_area, input_area] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(BPF_INPUT_ROWS)]).areas(area);

    // The preview is the effective filter that applying now would run: the
    // CURRENT filter composed with what the operator has typed. Empty input
    // composes to the current filter unchanged, so an untouched editor shows
    // exactly what is running — and appending always keeps the tunnel
    // scaffolding, which sits inside `current`.
    let effective = app.bpf_editor.compose(&app.bpf_filter);
    let body = if effective.is_empty() {
        "No capture filter is in force — every packet the source delivers reaches the parser."
            .to_string()
    } else {
        effective
    };
    // Wrap to the preview's inner width HERE, then render those exact lines (no
    // ratatui `Wrap`). The scroll then clamps to a row count that matches what
    // renders, so `End` reaches the true bottom — a ceil estimate under-counts
    // word-wrapped text and would hide the tail, the one thing this view exists
    // to show.
    let inner_w = preview_area.width.saturating_sub(2);
    let lines = wrap_to_width(&body, inner_w);
    let viewport = preview_area.height.saturating_sub(2) as usize;
    let max_scroll = lines.len().saturating_sub(viewport).min(u16::MAX as usize) as u16;
    let clamped = app.bpf_scroll.min(max_scroll);

    let text: Vec<Line> = lines.into_iter().map(Line::from).collect();
    let preview = Paragraph::new(text)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Effective capture filter (preview) "),
        )
        .style(Style::default().fg(app.theme.foreground))
        .scroll((clamped, 0));
    frame.render_widget(preview, preview_area);

    // The input box: the append mode and what the operator has typed, with a
    // block cursor. Clipped (not wrapped) — the preview above shows the full
    // composed result.
    let mode = match app.bpf_editor.mode() {
        crate::tui::bpf_editor::AppendMode::And => "AND",
        crate::tui::bpf_editor::AppendMode::Or => "OR",
    };
    let input_line = format!("[{mode}] {}\u{2588}", app.bpf_editor.input());
    let input = Paragraph::new(input_line)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Append — Tab: AND/OR   Enter: check   Esc: cancel "),
        )
        .style(Style::default().fg(app.theme.foreground));
    frame.render_widget(input, input_area);

    clamped
}

/// Word-wrap `text` to `width` columns with a hanging indent: a logical line
/// that overflows continues on rows indented to where its text starts, so an
/// indented explanation stays one readable block. A line shaped like a
/// definition (`  ASR  Answer-seizure ratio: ...`, a short term then two or
/// more spaces) hangs under the definition rather than under the term. A
/// line that fits is left exactly as written (a table row's column gaps
/// included). When the indent would leave fewer than [`HANGING_MIN_TEXT`]
/// columns for text, the line wraps flush left instead. No row is ever wider
/// than `width`. Pure.
fn wrap_hanging(text: &str, width: u16) -> Vec<String> {
    use unicode_width::UnicodeWidthStr;
    let w = width as usize;
    let mut rows = Vec::new();
    for logical in text.split('\n') {
        if logical.width() <= w {
            rows.push(logical.to_string());
            continue;
        }
        let hang = hanging_indent(logical);
        let (head, body) = if w.saturating_sub(hang) >= HANGING_MIN_TEXT {
            logical.split_at(hang)
        } else {
            ("", logical)
        };
        let pad = " ".repeat(head.width());
        let text_width = u16::try_from(w - head.width()).unwrap_or(u16::MAX);
        for (i, row) in wrap_to_width(body, text_width).into_iter().enumerate() {
            let lead = if i == 0 { head } else { pad.as_str() };
            rows.push(format!("{lead}{row}"));
        }
    }
    rows
}

/// Byte offset where a line's wrappable text starts: after its leading
/// spaces, and after a short definition term and its gap when the line has
/// one (a term of at most [`HANGING_MAX_TERM`] characters followed by two or
/// more spaces). Leading spaces and gaps are ASCII, so byte and column
/// offsets agree. Pure.
fn hanging_indent(line: &str) -> usize {
    let lead = line.len() - line.trim_start_matches(' ').len();
    let rest = &line[lead..];
    if let Some(gap) = rest.find("  ")
        && gap > 0
        && gap <= HANGING_MAX_TERM
        && !rest[..gap].contains(' ')
    {
        let after = rest[gap..].len() - rest[gap..].trim_start_matches(' ').len();
        return lead + gap + after;
    }
    lead
}

/// The longest term a definition line may have for its text to hang under
/// the definition.
const HANGING_MAX_TERM: usize = 12;

/// The fewest text columns a hanging indent may leave on a wrapped row.
const HANGING_MIN_TEXT: usize = 8;

/// Draw a bordered, scrollable text panel: the shared body of every analysis
/// view (statistics, talkers, carrier metrics, conformance, and the rest).
///
/// The text is wrapped with [`wrap_hanging`] to the panel's inner width and
/// those exact rows are drawn, so the scroll clamp counts what renders. These
/// panels used to be unwrapped paragraphs: every sentence past the right
/// border was cut off, and the reader never learned what ASR stood for.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Main-pane area for the view.
/// * `app` - Application state (theme).
/// * `title` - Block title, spaces included (`" Carrier metrics "`).
/// * `text` - The panel body.
/// * `scroll` - Requested scroll offset in wrapped rows.
///
/// # Returns
/// The scroll offset clamped to the wrapped content, for `RenderFeedback`.
pub(in crate::tui) fn render_text_panel(
    frame: &mut ratatui::Frame,
    area: ratatui::layout::Rect,
    app: &App,
    title: &str,
    text: &str,
    scroll: u16,
) -> u16 {
    let rows = wrap_hanging(text, area.width.saturating_sub(2));
    let total_rows = u16::try_from(rows.len()).unwrap_or(u16::MAX);
    let viewport = area.height.saturating_sub(2);
    let clamped = scroll.min(total_rows.saturating_sub(viewport));
    let lines: Vec<Line<'_>> = rows.into_iter().map(Line::from).collect();
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title.to_string());
    let paragraph = Paragraph::new(lines)
        .block(block)
        .style(Style::default().fg(app.theme.foreground))
        .scroll((clamped, 0));
    frame.render_widget(paragraph, area);
    clamped
}

/// Greedy word-wrap `text` to `width` display columns, one `String` per visual
/// row, so the row count the scroll clamps against is exactly what renders.
///
/// The BPF popup shows a machine-generated filter that runs to well over a
/// thousand columns. The scroll clamp needs the true wrapped height, and
/// a ceil-of-width row estimate UNDER-counts word-wrapped text,
/// which would leave the tail unreachable in the one view whose whole job is to
/// show the filter in full. Wrapping here and rendering these exact lines keeps
/// the clamp and the render in lockstep — without ratatui's unstable
/// `line_count`. Breaks at spaces; a token wider than `width` is hard-broken so
/// no row exceeds it. Width is measured with `unicode-width`, so a wide glyph
/// counts as two columns. `width == 0` returns the text unwrapped (a degenerate
/// popup the caller never produces); embedded newlines split logical lines
/// first. Pure.
pub(in crate::tui) fn wrap_to_width(text: &str, width: u16) -> Vec<String> {
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    let w = width as usize;
    if w == 0 {
        return vec![text.to_string()];
    }
    let mut rows: Vec<String> = Vec::new();
    for logical in text.split('\n') {
        let mut cur = String::new();
        let mut cur_w = 0usize;
        for word in logical.split(' ') {
            let ww = word.width();
            // If the word (plus a joining space) would overflow the row, break.
            if !cur.is_empty() && cur_w + 1 + ww > w {
                rows.push(std::mem::take(&mut cur));
                cur_w = 0;
            }
            if ww > w {
                // A token wider than the whole row: flush any partial row, then
                // hard-break the token so no row exceeds the width.
                if !cur.is_empty() {
                    rows.push(std::mem::take(&mut cur));
                    cur_w = 0;
                }
                for ch in word.chars() {
                    let cw = ch.width().unwrap_or(0);
                    if !cur.is_empty() && cur_w + cw > w {
                        rows.push(std::mem::take(&mut cur));
                        cur_w = 0;
                    }
                    cur.push(ch);
                    cur_w += cw;
                }
            } else {
                if !cur.is_empty() {
                    cur.push(' ');
                    cur_w += 1;
                }
                cur.push_str(word);
                cur_w += ww;
            }
        }
        rows.push(cur); // the logical line's final (possibly empty) row
    }
    rows
}

/// Align two line sequences by their longest common subsequence, yielding
/// side-by-side rows in order: `(Some, Some)` is a shared (unchanged) line,
/// `(Some, None)` a line only on the left (removed), `(None, Some)` a line
/// only on the right (inserted).
///
/// A positional diff pairs `left[i]` with `right[i]`, so a single inserted
/// line shifts the whole tail out of alignment and flags every following
/// line as changed. LCS alignment instead pairs the shared lines and emits
/// the lone insertion/removal as a one-sided gap, so only that row differs.
/// `O(n·m)` time and space — bounded by the two messages' line counts. Pure.
fn lcs_line_alignment<'a>(
    left: &[&'a str],
    right: &[&'a str],
) -> Vec<(Option<&'a str>, Option<&'a str>)> {
    lcs_alignment(left, right)
}

/// [`lcs_line_alignment`] over any items: lines, or the characters of one
/// line ([`changed_chars_within`]). Pure.
fn lcs_alignment<T: PartialEq + Copy>(left: &[T], right: &[T]) -> Vec<(Option<T>, Option<T>)> {
    let (n, m) = (left.len(), right.len());
    // lcs[i][j] = length of the LCS of left[i..] and right[j..].
    let mut lcs = vec![vec![0u16; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if left[i] == right[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }

    // Walk both sequences, preferring the shared line; otherwise advance the
    // side whose skip keeps the longer remaining common subsequence.
    let mut out = Vec::with_capacity(n.max(m));
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if left[i] == right[j] {
            out.push((Some(left[i]), Some(right[j])));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            out.push((Some(left[i]), None));
            i += 1;
        } else {
            out.push((None, Some(right[j])));
            j += 1;
        }
    }
    while i < n {
        out.push((Some(left[i]), None));
        i += 1;
    }
    while j < m {
        out.push((None, Some(right[j])));
        j += 1;
    }
    out
}

/// Hard-wrap a styled line into rows of at most `width` display columns,
/// keeping each span's style; an empty line stays one (empty) row. A wide
/// glyph that would straddle the boundary moves wholly to the next row;
/// zero-width characters stay on the current row. Pure. The call flow's
/// detail pane wraps with it too.
pub(in crate::tui) fn hard_wrap_line(line: Line<'static>, width: usize) -> Vec<Line<'static>> {
    use unicode_width::UnicodeWidthChar;
    let w = width.max(1);
    let mut rows: Vec<Line<'static>> = Vec::new();
    let mut cur: Vec<Span<'static>> = Vec::new();
    let mut cur_w = 0usize;
    for span in line.spans {
        let style = span.style;
        let mut buf = String::new();
        for ch in span.content.chars() {
            let cw = ch.width().unwrap_or(0);
            if cur_w + cw > w && cur_w > 0 {
                if !buf.is_empty() {
                    cur.push(Span::styled(std::mem::take(&mut buf), style));
                }
                rows.push(Line::from(std::mem::take(&mut cur)));
                cur_w = 0;
            }
            buf.push(ch);
            cur_w += cw;
        }
        if !buf.is_empty() {
            cur.push(Span::styled(buf, style));
        }
    }
    rows.push(Line::from(cur));
    rows
}

/// The diff view's rows: [`lcs_line_alignment`], then each run of changed
/// rows between two shared lines paired in order, the n-th line gone from
/// the left with the n-th line new on the right, so a line that changed sits
/// beside its new form (`CSeq: 101 INVITE` | `CSeq: 102 INVITE`) and
/// [`changed_chars_within`] can mark only what differs. The lines left over in a
/// run stay one-sided. Pure.
fn paired_line_alignment<'a>(
    left: &[&'a str],
    right: &[&'a str],
) -> Vec<(Option<&'a str>, Option<&'a str>)> {
    let mut out = Vec::new();
    let (mut gone, mut new): (Vec<&'a str>, Vec<&'a str>) = (Vec::new(), Vec::new());
    let flush = |out: &mut Vec<_>, gone: &mut Vec<&'a str>, new: &mut Vec<&'a str>| {
        let n = gone.len().max(new.len());
        for k in 0..n {
            out.push((gone.get(k).copied(), new.get(k).copied()));
        }
        gone.clear();
        new.clear();
    };
    for row in lcs_line_alignment(left, right) {
        match row {
            (Some(l), None) => gone.push(l),
            (None, Some(r)) => new.push(r),
            shared => {
                flush(&mut out, &mut gone, &mut new);
                out.push(shared);
            }
        }
    }
    flush(&mut out, &mut gone, &mut new);
    out
}

/// Shorter runs of shared characters inside a changed stretch count as
/// changed: two different values seldom share more than a stray letter, and
/// marking `a1b2` as four separate flecks reads worse than one stretch.
const DIFF_MIN_SHARED_RUN: usize = 3;

/// Lines longer than this (in characters, both sides multiplied) mark their
/// whole middle changed instead of running the character LCS.
const DIFF_MAX_CHAR_CELLS: usize = 250_000;

/// [`changed_chars_within`] for one pair alone, with a budget of its own
/// (the tests' entry point).
#[cfg(test)]
pub(in crate::tui) fn changed_chars(a: &str, b: &str) -> (Vec<bool>, Vec<bool>) {
    let mut budget = DIFF_MAX_CHAR_CELLS;
    changed_chars_within(a, b, &mut budget)
}

/// Which characters of `a` and of `b` differ, one flag per character
/// (`chars()`), for the message diff view: the common prefix and
/// suffix are shared, the middle is aligned by its longest common
/// subsequence of characters, and a shared run shorter than
/// [`DIFF_MIN_SHARED_RUN`] inside it counts as changed. Identical lines have
/// no flag set; `CSeq: 101 INVITE` against `CSeq: 102 INVITE` flags the `1`
/// and the `2`.
///
/// The work draws on a cell budget shared by every pair of one render: the
/// character alignment of a middle of `m x n` characters runs only while
/// `m * n` fits in `budget`, and spends it; past that the whole middle is
/// flagged. The budget never exceeds [`DIFF_MAX_CHAR_CELLS`], so the
/// per-pair cap holds too. Pure.
fn changed_chars_within(a: &str, b: &str, budget: &mut usize) -> (Vec<bool>, Vec<bool>) {
    let (ca, cb): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (mut fa, mut fb) = (vec![false; ca.len()], vec![false; cb.len()]);
    let pre = ca.iter().zip(&cb).take_while(|(x, y)| x == y).count();
    let max_suf = ca.len().min(cb.len()) - pre;
    let suf = ca
        .iter()
        .rev()
        .zip(cb.iter().rev())
        .take(max_suf)
        .take_while(|(x, y)| x == y)
        .count();
    let (ma, mb) = (&ca[pre..ca.len() - suf], &cb[pre..cb.len() - suf]);
    let cells = ma.len().saturating_mul(mb.len());
    if cells > (*budget).min(DIFF_MAX_CHAR_CELLS) || ma.is_empty() || mb.is_empty() {
        fa[pre..ca.len() - suf].iter_mut().for_each(|f| *f = true);
        fb[pre..cb.len() - suf].iter_mut().for_each(|f| *f = true);
        return (fa, fb);
    }
    *budget -= cells;
    // Walk the middle's alignment; a shared run is kept only when long.
    let (mut i, mut j) = (pre, pre);
    let mut run: Vec<(usize, usize)> = Vec::new();
    let end_run = |run: &mut Vec<(usize, usize)>, fa: &mut [bool], fb: &mut [bool]| {
        if run.len() < DIFF_MIN_SHARED_RUN {
            for &(x, y) in run.iter() {
                fa[x] = true;
                fb[y] = true;
            }
        }
        run.clear();
    };
    for pair in lcs_alignment(ma, mb) {
        match pair {
            (Some(_), Some(_)) => {
                run.push((i, j));
                i += 1;
                j += 1;
            }
            (Some(_), None) => {
                end_run(&mut run, &mut fa, &mut fb);
                fa[i] = true;
                i += 1;
            }
            (None, Some(_)) => {
                end_run(&mut run, &mut fa, &mut fb);
                fb[j] = true;
                j += 1;
            }
            (None, None) => {}
        }
    }
    end_run(&mut run, &mut fa, &mut fb);
    (fa, fb)
}

/// One diff-view line: the characters flagged in `changed` in `diff`, the
/// rest in `normal`, as few spans as the runs need. Pure.
fn diff_line(text: &str, changed: &[bool], diff: Style, normal: Style) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut cur = String::new();
    let mut cur_changed = None;
    for (c, &f) in text.chars().zip(changed) {
        if cur_changed != Some(f) && !cur.is_empty() {
            let style = if cur_changed == Some(true) {
                diff
            } else {
                normal
            };
            spans.push(Span::styled(std::mem::take(&mut cur), style));
        }
        cur_changed = Some(f);
        cur.push(c);
    }
    if !cur.is_empty() {
        let style = if cur_changed == Some(true) {
            diff
        } else {
            normal
        };
        spans.push(Span::styled(cur, style));
    }
    Line::from(spans)
}

/// Parameters for the side-by-side message diff view.
pub(in crate::tui) struct MessageDiffView<'a> {
    /// Call-ID of the dialog holding both messages.
    pub(in crate::tui) call_id: &'a str,
    /// Index of the left-hand message in the dialog's message list.
    pub(in crate::tui) msg1_idx: usize,
    /// Index of the right-hand message in the dialog's message list.
    pub(in crate::tui) msg2_idx: usize,
    /// Vertical scroll offset shared by both panes (rows).
    pub(in crate::tui) scroll: u16,
    /// Header-name display form (as captured / expanded / compact).
    pub(in crate::tui) header_form: header_form::HeaderFormMode,
    /// Color theme used for all styling.
    pub(in crate::tui) theme: &'a Theme,
}

/// Render a side-by-side diff of two SIP messages: both texts split into
/// halves and aligned by their longest common subsequence (see
/// `lcs_line_alignment`), so a lone inserted/removed line highlights only
/// that row instead of the whole shifted tail. Both panes always emit the
/// same number of rows (one per aligned pair), keeping the shared scroll in
/// step.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - Main-pane area, split into equal left/right halves.
/// * `store` - Dialog store snapshot the messages are read from.
/// * `view` - Diff parameters (see `MessageDiffView`).
///
/// # Returns
/// The content height in rendered (wrapped) rows of the taller pane —
/// header line included — so the caller can clamp its stored scroll
/// offset to the true bottom; `0` when the dialog or either message is
/// missing (a placeholder notice is drawn instead).
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_message_diff(
    frame: &mut ratatui::Frame,
    area: Rect,
    store: &DialogStore,
    view: &MessageDiffView,
) -> u16 {
    let MessageDiffView {
        call_id,
        msg1_idx,
        msg2_idx,
        scroll,
        header_form: form,
        theme,
    } = *view;
    let dialog = match store.get(call_id) {
        Some(d) => d,
        None => {
            let para = Paragraph::new("Dialog not found.").style(Style::default().fg(theme.bad));
            frame.render_widget(para, area);
            return 0;
        }
    };

    let msg1 = dialog.messages.get(msg1_idx);
    let msg2 = dialog.messages.get(msg2_idx);

    let (Some(msg1), Some(msg2)) = (msg1, msg2) else {
        let para = Paragraph::new("Message not found.").style(Style::default().fg(theme.bad));
        frame.render_widget(para, area);
        return 0;
    };

    let raw1_bytes = String::from_utf8_lossy(&msg1.raw);
    let raw2_bytes = String::from_utf8_lossy(&msg2.raw);
    let raw1 = header_form::reformat_headers(&raw1_bytes, form);
    let raw2 = header_form::reformat_headers(&raw2_bytes, form);

    let lines1: Vec<&str> = raw1.lines().collect();
    let lines2: Vec<&str> = raw2.lines().collect();

    // Split area into two halves
    let half_width = area.width / 2;
    let [left_area, right_area] =
        Layout::horizontal([Constraint::Length(half_width), Constraint::Fill(1)]).areas(area);

    let mut left_lines: Vec<Line<'static>> = Vec::new();
    let mut right_lines: Vec<Line<'static>> = Vec::new();
    // Inner (border-less) widths of the two panes: each pair is wrapped by
    // hand at these widths and the shorter side padded.
    let left_w = half_width.saturating_sub(2).max(1) as usize;
    let right_w = area
        .width
        .saturating_sub(half_width)
        .saturating_sub(2)
        .max(1) as usize;

    // Header lines
    left_lines.push(Line::from(Span::styled(
        format!(" Message {} ", msg1_idx + 1),
        Style::default()
            .fg(theme.header)
            .add_modifier(Modifier::BOLD),
    )));
    right_lines.push(Line::from(Span::styled(
        format!(" Message {} ", msg2_idx + 1),
        Style::default()
            .fg(theme.header)
            .add_modifier(Modifier::BOLD),
    )));

    let diff_style = Style::default()
        .fg(theme.warning)
        .add_modifier(Modifier::BOLD);
    let normal_style = Style::default();

    // LCS alignment pairs the shared lines; a run of changed lines between
    // two shared ones is paired in order, so a changed line sits beside its
    // new form and only its changed characters take the diff color.
    // A line on one side only is colored as a whole. The character work of
    // the whole frame shares one budget, so a message of many long changed
    // lines costs no more per redraw than one capped pair.
    let mut cell_budget = DIFF_MAX_CHAR_CELLS;
    for (l1, l2) in paired_line_alignment(&lines1, &lines2) {
        let (left, right) = match (l1, l2) {
            (Some(a), Some(b)) if a == b => (
                Line::from(Span::styled(a.to_string(), normal_style)),
                Line::from(Span::styled(b.to_string(), normal_style)),
            ),
            (Some(a), Some(b)) => {
                let (fa, fb) = changed_chars_within(a, b, &mut cell_budget);
                (
                    diff_line(a, &fa, diff_style, normal_style),
                    diff_line(b, &fb, diff_style, normal_style),
                )
            }
            (a, b) => (
                Line::from(Span::styled(a.unwrap_or("").to_string(), diff_style)),
                Line::from(Span::styled(b.unwrap_or("").to_string(), diff_style)),
            ),
        };
        // One block per pair, as tall as the side that wraps into more
        // rows; the shorter side gets blank rows (as `diff -y`), so the
        // pairs below stay level on both sides.
        let mut lrows = hard_wrap_line(left, left_w);
        let mut rrows = hard_wrap_line(right, right_w);
        let h = lrows.len().max(rrows.len());
        lrows.resize(h, Line::from(""));
        rrows.resize(h, Line::from(""));
        left_lines.extend(lrows);
        right_lines.extend(rrows);
    }

    let left_block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" Message {} ", msg1_idx + 1));
    let right_block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" Message {} ", msg2_idx + 1));

    // Rows are already wrapped and padded pair by pair, so both panes hold
    // the same number of rows and no further wrapping happens.
    let total_rows = left_lines
        .len()
        .max(right_lines.len())
        .min(u16::MAX as usize) as u16;
    let left_para = Paragraph::new(left_lines)
        .block(left_block)
        .scroll((scroll, 0));
    let right_para = Paragraph::new(right_lines)
        .block(right_block)
        .scroll((scroll, 0));

    frame.render_widget(left_para, left_area);
    frame.render_widget(right_para, right_area);
    total_rows
}

/// Construction and render helpers shared by the render unit tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::capture::parse::TransportProto;
    use crate::sip::SipMessage;
    use crate::sip::parser::parse_sip;
    use chrono::{DateTime, TimeDelta, TimeZone, Utc};
    pub(crate) use ratatui::Terminal;
    pub(crate) use ratatui::backend::TestBackend;
    use std::net::{IpAddr, Ipv4Addr};

    /// Any error a fixture builder or render can fail with; `?` converts
    /// into it.
    pub(crate) type TestError = Box<dyn std::error::Error>;

    /// Fixture caller address (10.0.0.1).
    pub(crate) fn addr_a() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    }

    /// Fixture callee address (10.0.0.2).
    pub(crate) fn addr_b() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
    }

    /// Fixed fixture timestamp (2024-06-15 12:00:00 UTC).
    pub(crate) fn base_ts() -> Result<DateTime<Utc>, TestError> {
        Ok(Utc
            .with_ymd_and_hms(2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("2024-06-15 12:00:00 is one unambiguous UTC instant")?)
    }

    /// Assemble raw SIP bytes from a start line and header lines, with
    /// CRLF endings and the blank header/body separator.
    pub(crate) fn build_sip(first_line: &str, headers: &[&str]) -> Vec<u8> {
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

    /// Build and parse a fixture INVITE from `from` to `to` (A → B) with
    /// the given Call-ID and timestamp.
    pub(crate) fn make_invite(
        call_id: &str,
        from: &str,
        to: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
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

    /// Build and parse a fixture response (B → A) to the INVITE with the
    /// given status code, reason and timestamp.
    pub(crate) fn make_response(
        call_id: &str,
        status: u16,
        reason: &str,
        ts: DateTime<Utc>,
    ) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            &format!("SIP/2.0 {status} {reason}"),
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: \"Bob\" <sip:1002@example.com>;tag=t2",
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
        .map_err(|e| format!("parse response: {e:?}"))?)
    }

    /// Build and parse a fixture BYE (A → B) ending the dialog.
    pub(crate) fn make_bye(call_id: &str, ts: DateTime<Utc>) -> Result<SipMessage, TestError> {
        let raw = build_sip(
            "BYE sip:1002@example.com SIP/2.0",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: \"Bob\" <sip:1002@example.com>;tag=t2",
                &format!("Call-ID: {call_id}"),
                "CSeq: 2 BYE",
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
        .map_err(|e| format!("parse BYE: {e:?}"))?)
    }

    /// App with one populated, completed dialog (INVITE/180/200/BYE).
    pub(crate) fn app_with_dialog() -> Result<App, TestError> {
        let t0 = base_ts()?;
        Ok(App::with_processed_messages(vec![
            make_invite("call-1@test", "1001", "1002", t0)?,
            make_response("call-1@test", 180, "Ringing", t0 + TimeDelta::seconds(1))?,
            make_response("call-1@test", 200, "OK", t0 + TimeDelta::seconds(2))?,
            make_bye("call-1@test", t0 + TimeDelta::seconds(62))?,
        ]))
    }

    /// The statistics view lists the OpenSIPS E_SIPNAB_TH_MAP counts once an
    /// event has arrived, and says nothing about them before.
    #[test]
    fn statistics_list_the_mapping_counts_once_an_event_arrives() {
        use crate::sip::th_mapping::ThMapping;
        let ss = StreamStore::new(10);
        let mut ds = DialogStore::new(10, false);
        assert!(
            !statistics_text(&ds, &ss).contains("Topology hiding"),
            "no event, no section"
        );
        let now = chrono::Utc::now();
        for callee in ["DLGCH_a", "DLGCH_a", "DLGCH_b"] {
            ds.apply_th_mapping(
                Ok(ThMapping {
                    caller_call_id: "a@example.com".into(),
                    callee_call_id: callee.into(),
                }),
                now,
            );
        }
        let text = statistics_text(&ds, &ss);
        for line in [
            "Topology hiding (E_SIPNAB_TH_MAP):",
            "  Accepted          1",
            "  Duplicate         1",
            "  Conflicting       1",
            "  Held now          1",
            "  Waiting for SIP   1",
        ] {
            assert!(text.contains(line), "`{line}` missing from:\n{text}");
        }
    }

    /// Below the minimum size the layout collapses to nothing usable; the
    /// user must get an explicit notice instead of a blank/garbled screen.
    #[test]
    fn tiny_terminal_shows_min_size_notice() -> Result<(), TestError> {
        let mut app = App::new_test();
        let text = render_to_string(&mut app, 30, 4)?;
        assert!(
            text.contains("too small"),
            "expected a terminal-too-small notice, got: {text}"
        );
        Ok(())
    }

    /// The empty-state hint must match the capture source: "may not
    /// contain SIP traffic" only makes sense for a pcap file, not for a
    /// live capture waiting for its first packet.
    #[test]
    fn empty_state_hint_matches_capture_source() -> Result<(), TestError> {
        let mut app = App::new_test(); // capture mode defaults to Online
        let text = render_to_string(&mut app, 80, 20)?;
        assert!(
            text.contains("Waiting for SIP traffic"),
            "live empty state must say it is waiting: {text}"
        );
        assert!(
            !text.contains("pcap file"),
            "live empty state must not talk about pcap files: {text}"
        );

        app.set_capture_mode("Offline (foo.pcap)".to_string());
        let text = render_to_string(&mut app, 80, 20)?;
        assert!(
            text.contains("may not contain SIP traffic"),
            "offline empty state keeps the pcap hint: {text}"
        );
        Ok(())
    }

    /// Render one full tick of `app` (cache sync, render, feedback
    /// write-back — the event loop's sequence) at the given size and
    /// return the buffer as a string.
    pub(crate) fn render_to_string(app: &mut App, w: u16, h: u16) -> Result<String, TestError> {
        let mut terminal = Terminal::new(TestBackend::new(w, h))
            .map_err(|e| format!("create the test terminal: {e}"))?;
        app.sync_caches();
        let mut fb = RenderFeedback::default();
        let dialogs = app.dialog_store.clone();
        let streams = app.stream_store.clone();
        let (ds, ss) = (dialogs.read(), streams.read());
        terminal
            .draw(|frame| fb = render_app(frame, app, &ds, &ss))
            .map_err(|e| format!("draw the frame: {e}"))?;
        drop((ds, ss));
        app.apply_render_feedback(fb);
        let buf = terminal.backend().buffer();
        let area = buf.area;
        let mut out = String::new();
        for y in 0..area.height {
            for x in 0..area.width {
                let cell = buf
                    .cell((x, y))
                    .ok_or_else(|| format!("cell ({x}, {y}) is inside the buffer area"))?;
                out.push_str(cell.symbol());
            }
            out.push('\n');
        }
        Ok(out)
    }

    // ── render_app dispatch across views & widths ──────────────────
}

/// Full-frame `render_app` dispatch tests: every view, status line
/// variants, popup overlays, and direct diff edge cases.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::SaveFormat;
    use crate::tui::render::test_support::*;
    type TestError = Box<dyn std::error::Error>;

    /// Success: an empty call list drawn during a file load says the file
    /// is being read.
    #[test]
    fn an_empty_call_list_during_a_load_says_so() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.pcap_load = Some(std::sync::Arc::new(
            crate::tui::state::PcapLoadProgress::new("big.pcap"),
        ));
        let out = render_to_string(&mut app, 80, 24)?;
        assert!(out.contains("Reading the file"), "{out}");
        Ok(())
    }

    /// The call list's header row drawn at `cols` columns.
    fn call_list_header(cols: u16) -> Result<String, TestError> {
        let mut app = app_with_dialog()?;
        let out = render_to_string(&mut app, cols, 24)?;
        Ok(out
            .lines()
            .find(|l| l.contains("Method"))
            .ok_or("no header row")?
            .to_string())
    }

    /// Success: at 80 columns the call list's header shows `Duration`
    /// whole. It showed `Duratio`.
    #[test]
    fn the_call_list_header_shows_duration_whole_at_80_columns() -> Result<(), TestError> {
        let header = call_list_header(80)?;
        assert!(header.contains("Duration"), "{header:?}");
        Ok(())
    }

    /// Edge: at 69 columns, the narrowest width that carries it, the header
    /// shows `Duration` whole beside From and To.
    #[test]
    fn the_call_list_header_shows_duration_whole_at_69_columns() -> Result<(), TestError> {
        let header = call_list_header(69)?;
        assert!(header.contains("Duration"), "{header:?}");
        assert!(header.contains("From"), "{header:?}");
        Ok(())
    }

    /// Edge: at 68 columns the Duration column is dropped whole; no part of
    /// its header is drawn.
    #[test]
    fn the_call_list_header_has_no_part_of_duration_at_68_columns() -> Result<(), TestError> {
        let header = call_list_header(68)?;
        assert!(!header.contains("Dur"), "{header:?}");
        assert!(header.contains("PDD"), "{header:?}");
        Ok(())
    }

    /// Success: from 40 to 60 columns the header row is the same on every
    /// one of 30 draws, and names the columns that are never dropped. Below
    /// 59 columns the row used to claim more cells than the terminal had and
    /// the solver cut a different column from run to run.
    #[test]
    fn the_narrow_call_list_header_is_the_same_on_every_draw() -> Result<(), TestError> {
        for cols in 40u16..=60 {
            let first = call_list_header(cols)?;
            for name in ["Method", "From", "To", "State"] {
                assert!(first.contains(name), "{name} missing at {cols}: {first:?}");
            }
            for draw in 1..30 {
                assert_eq!(call_list_header(cols)?, first, "draw {draw} at {cols} cols");
            }
        }
        Ok(())
    }

    /// Edge: at 120 columns, the wide layout, the header shows every
    /// column name whole.
    #[test]
    fn the_call_list_header_shows_every_name_at_120_columns() -> Result<(), TestError> {
        let header = call_list_header(120)?;
        for name in [
            "Method",
            "From",
            "To",
            "Source",
            "Destination",
            "State",
            "Msgs",
            "PDD",
        ] {
            assert!(header.contains(name), "{name} missing: {header:?}");
        }
        assert!(header.contains("Duration"), "{header:?}");
        Ok(())
    }

    /// Failure: at the 40-column floor the frame is drawn, not the "too
    /// small" notice, and the row has the five columns that are never
    /// dropped and none of the four that are.
    #[test]
    fn the_call_list_draws_at_the_40_column_floor() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        let out = render_to_string(&mut app, 40, 24)?;
        assert!(!out.contains("too small"), "{out}");
        let header = call_list_header(40)?;
        for name in ["Method", "From", "To", "State"] {
            assert!(header.contains(name), "{name} missing: {header:?}");
        }
        for name in ["Msgs", "PDD", "Dur", "Prev"] {
            assert!(!header.contains(name), "{name} drawn: {header:?}");
        }
        Ok(())
    }

    /// How many times `text` holds the way-out line.
    fn way_out_lines(text: &str) -> usize {
        text.matches(PRESS_ESC_TO_RETURN).count()
    }

    /// Success: the call volume view over no calls says how to leave.
    #[test]
    fn an_empty_call_volume_view_says_how_to_leave() {
        let text = volume_histogram_text(&DialogStore::new(10, false), 60);
        assert!(text.contains("No calls in the capture."), "{text}");
        assert_eq!(way_out_lines(&text), 1, "{text}");
    }

    /// Success: the SDP timeline of a call with no SDP says how to leave.
    #[test]
    fn an_empty_sdp_timeline_says_how_to_leave() {
        let text = sdp_timeline_text(&[]);
        assert!(
            text.contains("No SDP offers or answers in this call."),
            "{text}"
        );
        assert_eq!(way_out_lines(&text), 1, "{text}");
    }

    /// Success: a clean conformance report says how to leave.
    #[test]
    fn a_clean_conformance_report_says_how_to_leave() {
        use crate::sip::lint::{LintOutcome, WithheldCounts};
        let outcome = LintOutcome {
            findings: Vec::new(),
            withheld: WithheldCounts::default(),
        };
        let text = conformance_text(&outcome, 4);
        assert!(text.contains("this call is clean"), "{text}");
        assert_eq!(way_out_lines(&text), 1, "{text}");
    }

    /// Failure: a comparison whose calls are both gone names each and says
    /// how to leave, once.
    #[test]
    fn a_comparison_of_two_gone_calls_says_how_to_leave_once() {
        let text = compare_dialogs_text(
            &DialogStore::new(10, false),
            "a@example.com",
            "b@example.com",
        );
        assert!(
            text.contains("Call A (a@example.com) is no longer in the capture."),
            "{text}"
        );
        assert!(
            text.contains("Call B (b@example.com) is no longer in the capture."),
            "{text}"
        );
        assert_eq!(way_out_lines(&text), 1, "{text}");
    }

    /// Edge: the views that already said how to leave say it once, in the
    /// same words.
    #[test]
    fn the_talkers_and_carrier_views_keep_one_way_out_line() {
        let ds = DialogStore::new(10, false);
        assert_eq!(way_out_lines(&talkers_text(&ds)), 1, "talkers");
        let ss = StreamStore::new(64);
        assert_eq!(
            way_out_lines(&carrier_metrics_text(&ds, &ss)),
            1,
            "carrier metrics"
        );
    }

    /// Edge: a call volume view with a call in it draws the histogram and
    /// no way-out line; the line is for an empty view.
    #[test]
    fn a_call_volume_view_with_calls_has_no_way_out_line() -> Result<(), TestError> {
        let app = app_with_dialog()?;
        let text = volume_histogram_text(&app.dialog_store.read(), 60);
        assert!(!text.contains("No calls in the capture."), "{text}");
        assert_eq!(way_out_lines(&text), 0, "{text}");
        Ok(())
    }

    /// Empty app renders the chrome; a populated one shows "Dialogs: 1".
    #[test]
    fn render_app_call_list_empty_and_populated() -> Result<(), TestError> {
        let mut empty = App::new_test();
        let out = render_to_string(&mut empty, 80, 24)?;
        assert!(out.contains("Live capture:"));
        assert!(out.contains("Dialogs:"));

        let mut app = app_with_dialog()?;
        let out = render_to_string(&mut app, 80, 24)?;
        // The dialog count should reflect one dialog.
        assert!(out.contains("Dialogs: 1"));
        Ok(())
    }

    /// The talkers ranking puts the busiest sender first. A discriminating
    /// fixture (one IP sends two dialogs, the other one), because the shared
    /// snapshot fixture's talkers tie and would not reveal a broken sort.
    #[test]
    fn talkers_text_ranks_the_busiest_first() -> Result<(), TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        use crate::test_utils::build_sip_message as build_sip;
        use chrono::TimeZone;
        use std::net::{IpAddr, Ipv4Addr};

        let ts = chrono::Utc
            .with_ymd_and_hms(2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let busy = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let quiet = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let mut ds = DialogStore::new(1000, true);
        // Two INVITEs from `busy`, one from `quiet` (senders only, so the
        // destination is never credited a dialog).
        for (i, src) in [(0u8, busy), (1, busy), (2, quiet)] {
            let raw = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    &format!("Call-ID: tk{i}@h"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            ds.process_message(
                parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                    .map_err(|e| format!("parse: {e:?}"))?,
            );
        }

        let text = talkers_text(&ds);
        let busy_pos = text.find("10.0.0.1").ok_or("the busy talker is listed")?;
        let quiet_pos = text.find("10.0.0.2").ok_or("the quiet talker is listed")?;
        assert!(
            busy_pos < quiet_pos,
            "the busier sender (2 dialogs) must rank above the quieter (1):\n{text}"
        );
        Ok(())
    }

    /// The carrier-metrics view reads each dialog's streams from one grouping
    /// of the store, not from a pass over every stream per dialog.
    #[test]
    fn carrier_metrics_text_groups_the_streams_once_not_once_per_dialog() -> Result<(), TestError> {
        let (ds, ss) = crate::test_utils::calls_with_media(6)?;
        crate::rtp::stream_store::STREAMS_FOR_CALLS.with(|c| c.set(0));
        let text = carrier_metrics_text(&ds, &ss);
        assert_eq!(
            crate::rtp::stream_store::STREAMS_FOR_CALLS.with(std::cell::Cell::get),
            0,
            "no per-dialog scan of the stream store"
        );
        assert!(
            text.contains("198.51.100.1"),
            "the one destination is listed:\n{text}"
        );
        Ok(())
    }

    /// The carrier-metrics table groups by destination IP, ranks the busiest
    /// route first, and carries the ASR/NER/ACD columns. A discriminating
    /// fixture (two calls to one destination, one to another), because the
    /// shared snapshot fixture's routes tie.
    #[test]
    fn carrier_metrics_text_ranks_the_busiest_destination_first() -> Result<(), TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        use crate::test_utils::build_sip_message as build_sip;
        use chrono::TimeZone;
        use std::net::{IpAddr, Ipv4Addr};

        let ts = chrono::Utc
            .with_ymd_and_hms(2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let busy_dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let quiet_dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
        let mut ds = DialogStore::new(1000, true);
        let ss = StreamStore::new(100);
        for (i, dst) in [(0u8, busy_dst), (1, busy_dst), (2, quiet_dst)] {
            let raw = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    &format!("Call-ID: cm{i}@h"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            ds.process_message(
                parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                    .map_err(|e| format!("parse: {e:?}"))?,
            );
        }

        let text = carrier_metrics_text(&ds, &ss);
        let busy_pos = text
            .find("10.0.0.9")
            .ok_or("the busy destination is listed")?;
        let quiet_pos = text
            .find("10.0.0.8")
            .ok_or("the quiet destination is listed")?;
        assert!(
            busy_pos < quiet_pos,
            "the busier route (2 calls) must rank above the quieter (1):\n{text}"
        );
        assert!(
            text.contains("ASR"),
            "the table carries the ASR column:\n{text}"
        );
        Ok(())
    }

    /// The comparison view names exactly the fields that differ. One call is
    /// answered (200 OK), the other never gets a final response, so `state`,
    /// `final_status_code` and `msg_count` differ while the request methods
    /// match. The output must flag the differing rows and list those fields —
    /// and must not claim a methods difference. This exercises the formatter's
    /// own field→row marker mapping, not just the shared `compare_dialogs` rule.
    #[test]
    fn compare_dialogs_text_marks_the_differing_fields() -> Result<(), TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        use crate::test_utils::build_sip_message as build_sip;
        use chrono::TimeZone;
        use std::net::{IpAddr, Ipv4Addr};

        let ts = chrono::Utc
            .with_ymd_and_hms(2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let mut ds = DialogStore::new(1000, true);

        // Call A: INVITE then 200 OK (answered).
        let invite_a = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                "Call-ID: cmp-a@h",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        ds.process_message(
            parse_sip(&invite_a, ts, src, dst, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("parse: {e:?}"))?,
        );
        let ok_a = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=s1",
                "Call-ID: cmp-a@h",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        ds.process_message(
            parse_sip(&ok_a, ts, dst, src, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("parse: {e:?}"))?,
        );

        // Call B: INVITE only (never answered).
        let invite_b = build_sip(
            "INVITE sip:bob@example.com SIP/2.0",
            &[
                "From: <sip:alice@example.com>;tag=t2",
                "To: <sip:bob@example.com>",
                "Call-ID: cmp-b@h",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        ds.process_message(
            parse_sip(&invite_b, ts, src, dst, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("parse: {e:?}"))?,
        );

        let text = compare_dialogs_text(&ds, "cmp-a@h", "cmp-b@h");

        // Both Call-IDs identify their side.
        assert!(
            text.contains("cmp-a@h") && text.contains("cmp-b@h"),
            "both call-ids present:\n{text}"
        );

        // The differences line lists the fields that moved and not the ones
        // that matched (methods are identical: INVITE on both).
        let diff_line = text
            .lines()
            .find(|l| l.contains("Differences:"))
            .ok_or("a differences line")?;
        assert!(
            diff_line.contains("final status") && !diff_line.contains("final_status_code"),
            "differences names the final status in words, not its JSON key: {diff_line}"
        );
        assert!(
            !diff_line.contains("methods"),
            "methods match, so must not be listed: {diff_line}"
        );

        // The formatter flags the differing rows and leaves the matching one
        // unflagged — its own field→row mapping, distinct from the shared rule.
        let fs_row = text
            .lines()
            .find(|l| l.contains("Final status"))
            .ok_or("a final-status row")?;
        assert!(
            fs_row.contains("(differs)"),
            "the differing final-status row is flagged: {fs_row}"
        );
        let methods_row = text
            .lines()
            .find(|l| l.trim_start().starts_with("Methods"))
            .ok_or("a methods row")?;
        assert!(
            !methods_row.contains("(differs)"),
            "the matching methods row is not flagged: {methods_row}"
        );
        Ok(())
    }

    /// A request of `method` on `call_id` and its final `code` response, parsed.
    fn request_and_final(
        method: &str,
        call_id: &str,
        code: u16,
    ) -> Result<Vec<crate::sip::SipMessage>, TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        use crate::test_utils::build_sip_message as build_sip;
        use std::net::{IpAddr, Ipv4Addr};

        let ts = base_ts()?;
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let cseq = format!("CSeq: 1 {method}");
        let cid = format!("Call-ID: {call_id}");
        let request = build_sip(
            &format!("{method} sip:bob@example.com SIP/2.0"),
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>",
                &cid,
                &cseq,
                "Content-Length: 0",
            ],
            b"",
        );
        let response = build_sip(
            &format!("SIP/2.0 {code} Final"),
            &[
                "From: <sip:alice@example.com>;tag=t1",
                "To: <sip:bob@example.com>;tag=s1",
                &cid,
                &cseq,
                "Content-Length: 0",
            ],
            b"",
        );
        Ok(vec![
            parse_sip(&request, ts, src, dst, 5060, 5060, TransportProto::Udp)
                .map_err(|e| format!("parse: {e:?}"))?,
            parse_sip(
                &response,
                ts + chrono::TimeDelta::milliseconds(20),
                dst,
                src,
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))?,
        ])
    }

    /// The compare view's final-status cell shows a non-INVITE request's final
    /// response. A PUBLISH refused with 489 showed `—` there while its own
    /// hints line named the 489, because the final status was read from
    /// INVITE responses only. Each non-INVITE method is drawn through the
    /// real render path, failed on side A and accepted on side B.
    #[test]
    fn compare_view_shows_the_final_status_of_non_invite_requests() -> Result<(), TestError> {
        for (method, code) in [
            ("PUBLISH", 489_u16),
            ("SUBSCRIBE", 489),
            ("MESSAGE", 403),
            ("OPTIONS", 404),
            ("REGISTER", 403),
        ] {
            let mut messages = request_and_final(method, "cmp-fail@h", code)?;
            messages.extend(request_and_final(method, "cmp-ok@h", 200)?);
            let mut app = App::with_processed_messages(messages);
            app.current_view = View::CompareDialogs {
                a: "cmp-fail@h".to_string(),
                b: "cmp-ok@h".to_string(),
            };
            let text = render_to_string(&mut app, 120, 30)?;
            let row = text
                .lines()
                .find(|l| l.contains("Final status"))
                .ok_or_else(|| format!("{method}: a final-status row in\n{text}"))?;
            assert!(
                row.contains(&format!("A: {code} ")) && row.contains("B: 200"),
                "{method}: the final-status cells show {code} and 200: {row}"
            );
            assert!(!row.contains('—'), "{method}: no empty cell: {row}");
        }
        Ok(())
    }

    /// The SDP timeline renders each offer and answer with its codecs and media
    /// anchor, and flags a mid-call event. A three-exchange fixture — an offer,
    /// its answer, then a re-offer that puts the call on hold — exercises the
    /// direction labels, the codec and anchor columns, and the event marker.
    #[test]
    fn sdp_timeline_text_shows_offers_answers_and_mid_call_events() -> Result<(), TestError> {
        use crate::sip::sdp_timeline::{OfferAnswer, SdpEvent, SdpExchange, SdpSender};
        use chrono::TimeZone;

        let t = |s: u32| {
            chrono::Utc
                .with_ymd_and_hms(2024, 6, 15, 12, 0, s)
                .single()
                .ok_or("a valid UTC time")
        };
        let exchanges = vec![
            SdpExchange {
                timestamp: t(0)?,
                direction: OfferAnswer::Offer,
                from_request: true,
                sender: SdpSender {
                    tag: None,
                    addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                },
                codecs: vec!["PCMU".to_string(), "PCMA".to_string()],
                media_addr: Some("10.0.0.1".to_string()),
                media_port: Some(5004),
                mode: "sendrecv".to_string(),
                is_t38: false,
                event: None,
            },
            SdpExchange {
                timestamp: t(1)?,
                direction: OfferAnswer::Answer,
                from_request: false,
                sender: SdpSender {
                    tag: None,
                    addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                },
                codecs: vec!["PCMU".to_string()],
                media_addr: Some("10.0.0.9".to_string()),
                media_port: Some(6000),
                mode: "sendrecv".to_string(),
                is_t38: false,
                event: None,
            },
            SdpExchange {
                timestamp: t(30)?,
                direction: OfferAnswer::Offer,
                from_request: true,
                sender: SdpSender {
                    tag: None,
                    addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                },
                codecs: vec!["PCMU".to_string()],
                media_addr: Some("10.0.0.1".to_string()),
                media_port: Some(5004),
                mode: "sendonly".to_string(),
                is_t38: false,
                event: Some(SdpEvent::Hold),
            },
        ];

        let text = sdp_timeline_text(&exchanges);
        assert!(
            text.contains("OFFER") && text.contains("ANSWER"),
            "both the offer and the answer are labeled:\n{text}"
        );
        assert!(
            text.contains("PCMU,PCMA"),
            "the offer's codec set renders:\n{text}"
        );
        assert!(
            text.contains("10.0.0.9:6000"),
            "the answer's media anchor renders:\n{text}"
        );
        assert!(
            text.contains("on hold"),
            "the mid-call hold event is flagged:\n{text}"
        );
        Ok(())
    }

    /// The conformance panel renders each finding's severity, RFC citation, rule
    /// id and observed evidence. A two-finding outcome — one MUST error, one
    /// SHOULD warning — exercises the severity labels, the citation formatting
    /// and the evidence lines.
    #[test]
    fn conformance_text_lists_findings_with_severity_and_citation() -> Result<(), TestError> {
        use crate::sip::lint::{Basis, Finding, LintOutcome, Severity, WithheldCounts};

        let outcome = LintOutcome {
            findings: vec![
                Finding {
                    rule_id: "via-branch-missing",
                    severity: Severity::Error,
                    basis: Basis::Must,
                    rfc: 3261,
                    section: "8.1.1.7",
                    message_index: 2,
                    observed: "Via has no branch parameter".to_string(),
                    expected: "every Via carries a branch starting z9hG4bK".to_string(),
                    explanation: "a proxy cannot match responses without it".to_string(),
                },
                Finding {
                    rule_id: "max-forwards-missing",
                    severity: Severity::Warning,
                    basis: Basis::Should,
                    rfc: 3261,
                    section: "8.1.1.6",
                    message_index: 0,
                    observed: "no Max-Forwards header".to_string(),
                    expected: "requests should carry Max-Forwards".to_string(),
                    explanation: "loops are not bounded without it".to_string(),
                },
            ],
            withheld: WithheldCounts::default(),
        };

        let text = conformance_text(&outcome, 4);
        assert!(
            text.lines().any(|l| l.trim() == "via-branch-missing"),
            "the rule id renders on its own line:\n{text}"
        );
        // Counted from 1, like the ladder: index 2 is the third message.
        assert!(
            text.contains("message 3 of 4") && text.contains("message 1 of 4"),
            "the message is named 1-based, out of the dialog's count:\n{text}"
        );
        assert!(
            !text.contains("msg #"),
            "the zero-based form is back:\n{text}"
        );
        assert!(
            text.to_uppercase().contains("ERROR") && text.to_uppercase().contains("WARNING"),
            "both severities render:\n{text}"
        );
        assert!(
            text.contains("RFC 3261 §8.1.1.7"),
            "the RFC citation renders:\n{text}"
        );
        assert!(
            text.contains("Via has no branch parameter"),
            "the observed evidence renders:\n{text}"
        );
        Ok(())
    }

    /// The security-findings panel lists each finding's detector, source and
    /// evidence, and — when no detector is armed — shows the note that tells
    /// "nothing tripped" apart from "nothing was watching".
    #[test]
    fn findings_text_lists_findings_and_flags_no_detectors() -> Result<(), TestError> {
        use crate::security::findings::{FindingRow, FindingsReport, NO_DETECTOR_NOTE};
        use chrono::TimeZone;

        let t = chrono::Utc
            .with_ymd_and_hms(2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let armed = FindingsReport {
            rows: vec![
                FindingRow {
                    rule_name: "scanner".to_string(),
                    src_ip: "10.0.0.1".parse()?,
                    detail: "ua=sipvicious".to_string(),
                    timestamp: t,
                },
                FindingRow {
                    rule_name: "fraud".to_string(),
                    src_ip: "10.0.0.2".parse()?,
                    detail: "dest=+19005551212".to_string(),
                    timestamp: t,
                },
            ],
            total_matched: 2,
            armed_kinds: vec!["scanner".to_string(), "fraud".to_string()],
            detection_armed: true,
            note: None,
            truncated: false,
            observation_gaps: Vec::new(),
            scanner_response: "off",
        };
        let text = findings_text(&armed);
        assert!(
            text.contains("scanner") && text.contains("fraud"),
            "both detectors' findings render:\n{text}"
        );
        assert!(
            text.contains("10.0.0.1"),
            "the source address renders:\n{text}"
        );
        assert!(
            text.contains("ua=sipvicious"),
            "the detector's evidence renders:\n{text}"
        );

        let idle = FindingsReport {
            rows: Vec::new(),
            total_matched: 0,
            armed_kinds: Vec::new(),
            detection_armed: false,
            note: Some(NO_DETECTOR_NOTE.to_string()),
            truncated: false,
            observation_gaps: Vec::new(),
            scanner_response: "off",
        };
        let idle_text = findings_text(&idle);
        assert!(
            idle_text.contains(NO_DETECTOR_NOTE),
            "the no-detector note distinguishes idle from clean:\n{idle_text}"
        );
        assert!(
            !idle_text.contains("Scanner responses"),
            "no scanner detection, so no scanner-response line:\n{idle_text}"
        );
        Ok(())
    }

    /// With scanner detection armed, the view says whether scanners are
    /// answered, and a detect-only run says detect-only.
    #[test]
    fn findings_text_states_detect_only() {
        use crate::security::findings::FindingsReport;
        let report = |response| FindingsReport {
            rows: Vec::new(),
            total_matched: 0,
            armed_kinds: vec!["scanner".to_string()],
            detection_armed: true,
            note: None,
            truncated: false,
            observation_gaps: Vec::new(),
            scanner_response: response,
        };
        let text = findings_text(&report("detect_only"));
        assert!(
            text.contains(
                "Scanner responses: detect-only, scanners are detected and never answered"
            ),
            "{text}"
        );
        let text = findings_text(&report("not_answering"));
        assert!(
            text.contains("Scanner responses: none sent by this run"),
            "{text}"
        );
        let text = findings_text(&report("answering"));
        assert!(
            text.contains("Scanner responses: detected scanners are answered"),
            "{text}"
        );
    }

    /// The security view states the app's own scanner response: the state
    /// the run set reaches the panel, not a default.
    #[test]
    fn the_security_view_states_the_runs_scanner_response() -> Result<(), TestError> {
        use crate::security::findings::ScannerResponse;
        let mut app = App::with_processed_messages(Vec::new());
        app.armed_detections = vec!["scanner".to_string()];
        app.current_view = View::SecurityFindings;
        app.scanner_response = ScannerResponse::DetectOnly;
        let text = render_to_string(&mut app, 120, 30)?;
        assert!(
            text.contains("detect-only, scanners are detected and never answered"),
            "{text}"
        );
        app.scanner_response = ScannerResponse::NotAnswering;
        let text = render_to_string(&mut app, 120, 30)?;
        assert!(text.contains("none sent by this run"), "{text}");
        assert!(!text.contains("detect-only"), "{text}");
        Ok(())
    }

    /// The endpoint rollup renders the shared `describe` report: the endpoint's
    /// address, its dialog count, the per-method breakdown, and the INVITE
    /// outcomes. A discriminating fixture — one IP that placed two calls, one
    /// answered (200) and one failed (503) — so the outcome counts are non-zero
    /// and distinguishable, exercising the formatter's rendering of the report's
    /// fields (not just `describe`, which owns the scan).
    #[test]
    fn endpoint_text_reports_the_dialogs_and_invite_outcomes() -> Result<(), TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        use crate::test_utils::build_sip_message as build_sip;
        use chrono::TimeZone;
        use std::net::{IpAddr, Ipv4Addr};

        let ts = chrono::Utc
            .with_ymd_and_hms(2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let ua = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let mut ds = DialogStore::new(1000, true);
        let ss = StreamStore::new(100);

        // Two INVITEs from the same source: one answered, one 503.
        for (i, code, reason) in [(0u8, 200u16, "OK"), (1, 503, "Service Unavailable")] {
            let invite = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    &format!("Call-ID: ep{i}@h"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            ds.process_message(
                parse_sip(&invite, ts, ua, dst, 5060, 5060, TransportProto::Udp)
                    .map_err(|e| format!("parse: {e:?}"))?,
            );
            let resp = build_sip(
                &format!("SIP/2.0 {code} {reason}"),
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>;tag=s1",
                    &format!("Call-ID: ep{i}@h"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            ds.process_message(
                parse_sip(&resp, ts, dst, ua, 5060, 5060, TransportProto::Udp)
                    .map_err(|e| format!("parse: {e:?}"))?,
            );
        }

        let text = endpoint_text(&ds, &ss, &crate::sip::endpoint::Selector::Ip(ua));

        assert!(
            text.contains("10.0.0.7"),
            "names the endpoint address:\n{text}"
        );
        assert!(
            text.contains("Dialogs: 2"),
            "reports the two dialogs it took part in:\n{text}"
        );
        assert!(
            text.contains("INVITE 2"),
            "the per-method breakdown counts both INVITEs:\n{text}"
        );
        assert!(
            text.contains("failed: 1"),
            "exactly one of the two INVITEs failed (503):\n{text}"
        );
        Ok(())
    }

    /// The capture-health panel marks a degraded capture and renders each loss
    /// counter, and a clean snapshot is not marked degraded. The snapshot is a
    /// constructed fixture, not `CaptureQuality::current` — the counters are
    /// process globals another test could move, so the formatter is exercised
    /// on a value of the test's own.
    #[test]
    fn capture_health_text_reports_degradation_and_the_loss_counters() -> Result<(), TestError> {
        use crate::output::prometheus::CaptureQuality;

        let degraded = CaptureQuality {
            kernel_dropped_packets: 7,
            interface_dropped_packets: 3,
            undecodable_frames: 11,
            ..Default::default()
        };
        let text = capture_health_text(&degraded);
        assert!(
            text.contains("DEGRADED"),
            "a capture with kernel drops reads degraded:\n{text}"
        );
        assert!(
            text.contains('7'),
            "the kernel-drop count is shown:\n{text}"
        );
        assert!(
            text.contains("11"),
            "the undecodable-frame count is shown:\n{text}"
        );

        let clean = capture_health_text(&CaptureQuality::default());
        assert!(
            !clean.contains("DEGRADED"),
            "a clean capture is not marked degraded:\n{clean}"
        );
        Ok(())
    }

    /// Issue #926: the panel shows datagrams whose later fragments never
    /// arrived, with the loss counters.
    #[test]
    fn capture_health_text_shows_incomplete_ip_datagrams() -> Result<(), TestError> {
        use crate::output::prometheus::CaptureQuality;

        let q = CaptureQuality {
            incomplete_ip_datagrams: 926,
            ..Default::default()
        };
        let text = capture_health_text(&q);
        assert!(
            text.contains("Incomplete IP datagrams:      926"),
            "the incomplete-datagram count is a row of its own:\n{text}"
        );
        Ok(())
    }

    /// The call-volume histogram scales each bucket's bar against the busiest
    /// and keeps empty intervals. A fixture with five calls in one 60s bucket,
    /// none in the next and two in the third: the busy bar fills the width, the
    /// quiet bar is shorter, and the empty middle bucket is still a row.
    #[test]
    fn volume_histogram_text_scales_bars_and_keeps_empty_buckets() -> Result<(), TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        use crate::test_utils::build_sip_message as build_sip;
        use chrono::TimeZone;
        use std::net::{IpAddr, Ipv4Addr};

        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let base = chrono::Utc
            .with_ymd_and_hms(2024, 6, 15, 12, 0, 0)
            .single()
            .ok_or("a valid UTC time")?;
        let mut ds = DialogStore::new(1000, true);
        // 5 in bucket 0 (12:00), 2 in bucket 2 (12:02) — bucket 1 (12:01) empty.
        let mut i = 0u32;
        for (offset_secs, n) in [(0i64, 5), (120, 2)] {
            for _ in 0..n {
                let raw = build_sip(
                    "INVITE sip:bob@example.com SIP/2.0",
                    &[
                        "From: <sip:alice@example.com>;tag=t1",
                        "To: <sip:bob@example.com>",
                        &format!("Call-ID: vh{i}@h"),
                        "CSeq: 1 INVITE",
                        "Content-Length: 0",
                    ],
                    b"",
                );
                let ts = base + chrono::TimeDelta::seconds(offset_secs);
                ds.process_message(
                    parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                        .map_err(|e| format!("parse: {e:?}"))?,
                );
                i += 1;
            }
        }

        let text = volume_histogram_text(&ds, 60);
        let rows: Vec<&str> = text.lines().filter(|l| l.contains("2024-")).collect();
        assert_eq!(
            rows.len(),
            3,
            "three buckets including the empty middle:\n{text}"
        );
        let busy = rows
            .iter()
            .find(|l| l.trim_end().ends_with(" 5"))
            .ok_or("the busy bucket row")?;
        let quiet = rows
            .iter()
            .find(|l| l.trim_end().ends_with(" 2"))
            .ok_or("the quiet bucket row")?;
        assert_eq!(
            busy.matches('█').count(),
            VOLUME_BAR_WIDTH,
            "the busiest bucket fills the bar:\n{text}"
        );
        assert!(
            quiet.matches('█').count() < busy.matches('█').count(),
            "a quieter bucket's bar is shorter:\n{text}"
        );
        Ok(())
    }

    /// Two calls decades apart are more one-minute intervals than one
    /// histogram holds. The view says so and names a width that fits, rather
    /// than drawing tens of millions of rows on every refresh.
    #[test]
    fn volume_histogram_text_reports_a_span_wider_than_the_bound() -> Result<(), TestError> {
        use crate::net::TransportProto;
        use crate::sip::parser::parse_sip;
        use crate::test_utils::build_sip_message as build_sip;
        use std::net::{IpAddr, Ipv4Addr};

        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let mut ds = DialogStore::new(1000, true);
        for (i, at) in [1i64, 1_700_000_000].into_iter().enumerate() {
            let raw = build_sip(
                "INVITE sip:bob@example.com SIP/2.0",
                &[
                    "From: <sip:alice@example.com>;tag=t1",
                    "To: <sip:bob@example.com>",
                    &format!("Call-ID: wide{i}@h"),
                    "CSeq: 1 INVITE",
                    "Content-Length: 0",
                ],
                b"",
            );
            let ts = chrono::DateTime::from_timestamp(at, 0).ok_or("a valid instant")?;
            ds.process_message(
                parse_sip(&raw, ts, src, dst, 5060, 5060, TransportProto::Udp)
                    .map_err(|e| format!("parse: {e:?}"))?,
            );
        }

        let text = volume_histogram_text(&ds, 60);
        assert!(
            text.lines().count() < 5,
            "a refusal, not a row per interval: {} lines",
            text.lines().count()
        );
        assert!(text.contains("at most 100000"), "{text}");
        assert!(text.contains("s or more fits"), "{text}");
        Ok(())
    }

    /// The call-list f-key bar drops low-priority items when narrow and
    /// advertises the Open hotkey when wide.
    #[test]
    fn render_app_call_list_narrow_and_wide() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        let narrow = render_to_string(&mut app, 60, 12)?;
        assert!(narrow.contains("Esc"));
        let wide = render_to_string(&mut app, 130, 40)?;
        // Wide call list f-key bar advertises the Open hotkey.
        assert!(wide.contains("Open"));
        Ok(())
    }

    /// The stream-list view renders with its Tab-to-Calls f-key hint.
    #[test]
    fn render_app_stream_list_view() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.current_view = View::StreamList;
        let out = render_to_string(&mut app, 100, 24)?;
        // Stream-list f-key bar advertises Calls (Tab to switch back).
        assert!(out.contains("Calls"));
        Ok(())
    }

    /// Call flow renders in both split (raw preview) and full-width
    /// layouts, with the mode hints on status line 3.
    #[test]
    fn render_app_call_flow_view_split_and_nosplit() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.current_view = View::CallFlow("call-1@test".to_string());
        // Default raw_preview = true → split layout; renders detail panel.
        let split = render_to_string(&mut app, 120, 30)?;
        assert!(split.contains("Back"));
        // status line 3 shows the call-flow mode hints
        assert!(split.contains("Time:") || split.contains("SDP:"));

        // No split.
        app.flow.raw_preview = false;
        let nosplit = render_to_string(&mut app, 120, 30)?;
        assert!(nosplit.contains("Back"));
        Ok(())
    }

    /// Extended (merged multi-dialog) call flow renders without panic.
    #[test]
    fn render_app_call_flow_extended_flow() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.current_view = View::CallFlow("call-1@test".to_string());
        app.flow.extended = true;
        let out = render_to_string(&mut app, 120, 30)?;
        assert!(out.contains("Back"));
        Ok(())
    }

    /// The raw-message view renders with its Highlight f-key hint.
    #[test]
    fn render_app_raw_message_view() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.current_view = View::RawMessage {
            call_id: "call-1@test".to_string(),
            message_index: 0,
        };
        let out = render_to_string(&mut app, 90, 30)?;
        // Raw message f-key bar advertises Highlight.
        assert!(out.contains("Highlight"));
        Ok(())
    }

    /// The diff view shows both message panes with their index titles.
    #[test]
    fn render_app_message_diff_view() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.current_view = View::MessageDiff {
            call_id: "call-1@test".to_string(),
            msg1_idx: 0,
            msg2_idx: 1,
        };
        let out = render_to_string(&mut app, 100, 30)?;
        assert!(out.contains("Message 1"));
        assert!(out.contains("Message 2"));
        Ok(())
    }

    /// Help renders non-empty; statistics shows its title and counts.
    #[test]
    fn render_app_help_and_statistics_views() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.current_view = View::Help;
        let help = render_to_string(&mut app, 80, 30)?;
        assert!(!help.is_empty());

        app.current_view = View::Statistics;
        let stats = render_to_string(&mut app, 80, 30)?;
        assert!(stats.contains("Statistics"));
        assert!(stats.contains("Dialogs:"));
        Ok(())
    }

    // ── Status line variants ───────────────────────────────────────

    /// Status line 1 shows PAUSED and says autoscroll is on.
    #[test]
    fn render_app_status_line1_paused_and_autoscroll() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.paused = true;
        let out = render_to_string(&mut app, 100, 24)?;
        assert!(out.contains("PAUSED"));
        // Autoscroll defaults to on for the call list, and says so in words.
        assert!(out.contains("Autoscroll: on"));
        Ok(())
    }

    /// Status line 1 shows the Offline capture mode text.
    #[test]
    fn render_app_status_line1_offline_mode() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.capture_mode = "Offline (capture.pcap)".to_string();
        let out = render_to_string(&mut app, 100, 24)?;
        assert!(out.contains("File: capture.pcap"));
        Ok(())
    }

    /// With search active, status line 3 shows the `/query` overlay.
    #[test]
    fn render_app_status_line3_search_active() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.search_active = true;
        app.search_query = "invite".to_string();
        let out = render_to_string(&mut app, 100, 24)?;
        assert!(out.contains("/invite"));
        Ok(())
    }

    /// A message raised as an error renders on line 3 via the error color
    /// path.
    #[test]
    fn render_app_status_line3_error_message() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.set_status_error("save failed: disk full");
        let out = render_to_string(&mut app, 100, 24)?;
        assert!(out.contains("save failed"));
        Ok(())
    }

    /// A neutral status message renders on line 3 via the info
    /// (foreground) color path.
    #[test]
    fn render_app_status_line3_info_message() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        // Written directly, not raised: the information color path.
        app.status_error = Some("saved 3 dialogs".to_string());
        let out = render_to_string(&mut app, 100, 24)?;
        assert!(out.contains("saved 3 dialogs"));
        Ok(())
    }

    /// Line 2 shows the capture filter and line 3 the view filter.
    #[test]
    fn render_app_status_line2_filter_and_bpf() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.active_filter_text = "method == 'INVITE'".to_string();
        app.bpf_filter = "udp port 5060".to_string();
        let out = render_to_string(&mut app, 120, 24)?;
        assert!(out.contains("Capture filter (BPF): udp port 5060"));
        assert!(out.contains("View filter: method == 'INVITE'"));
        Ok(())
    }

    /// An analysis paragraph that overflows continues under its own first
    /// word, so an indented explanation stays readable as one block instead
    /// of being cut at the right border (the old unwrapped panels lost the
    /// tail of every sentence past 80 columns).
    #[test]
    fn wrap_hanging_keeps_a_continuation_under_its_first_word() -> Result<(), TestError> {
        assert_eq!(
            wrap_hanging("    alpha beta gamma", 14),
            vec!["    alpha beta".to_string(), "    gamma".to_string()]
        );
        Ok(())
    }

    /// A definition line hangs its continuation under the definition, not
    /// under the term, so the term stays alone in its column.
    #[test]
    fn wrap_hanging_hangs_a_definition_under_its_text() -> Result<(), TestError> {
        assert_eq!(
            wrap_hanging("  ASR  answered share of attempts", 22),
            vec![
                "  ASR  answered share".to_string(),
                "       of attempts".to_string()
            ]
        );
        Ok(())
    }

    /// A line that fits is left exactly as written, internal spacing (a
    /// table's column gaps) included.
    #[test]
    fn wrap_hanging_leaves_a_fitting_line_untouched() -> Result<(), TestError> {
        assert_eq!(
            wrap_hanging("  10.0.0.2      3    66.7%", 40),
            vec!["  10.0.0.2      3    66.7%".to_string()]
        );
        Ok(())
    }

    /// No wrapped row is ever wider than the panel, even when the indent
    /// leaves almost no room for text.
    #[test]
    fn wrap_hanging_never_exceeds_the_width() -> Result<(), TestError> {
        let text = "          Via is one of the six fields calls mandatory in all requests";
        for width in [4u16, 8, 12, 20, 40, 80] {
            for row in wrap_hanging(text, width) {
                assert!(
                    unicode_width::UnicodeWidthStr::width(row.as_str()) <= width as usize,
                    "row {row:?} is wider than {width}"
                );
            }
        }
        Ok(())
    }

    /// Each logical line wraps on its own; blank lines survive.
    #[test]
    fn wrap_hanging_splits_on_newlines() -> Result<(), TestError> {
        assert_eq!(
            wrap_hanging("a\n\n  bbbb cccc dddd", 12),
            vec![
                "a".to_string(),
                String::new(),
                "  bbbb cccc".to_string(),
                "  dddd".to_string()
            ]
        );
        Ok(())
    }

    /// The text panel clamps its scroll against the WRAPPED row count, so the
    /// last wrapped row of a long paragraph is reachable.
    #[test]
    fn text_panel_scroll_clamps_to_the_wrapped_rows() -> Result<(), TestError> {
        let app = App::new_test();
        let text = "word ".repeat(40); // 200 columns, one logical line
        let mut terminal = Terminal::new(TestBackend::new(22, 6))?;
        let mut clamped = 0;
        terminal.draw(|frame| {
            clamped =
                render_text_panel(frame, Rect::new(0, 0, 22, 6), &app, " T ", &text, u16::MAX);
        })?;
        // 20 inner columns hold four "word" tokens per row: 10 rows, 4 visible.
        let rows = wrap_hanging(&text, 20).len() as u16;
        assert_eq!(rows, 10, "fixture assumption");
        assert_eq!(clamped, rows - 4, "scroll must reach the last wrapped row");
        Ok(())
    }

    /// A short filter that fits stays on one row, unchanged.
    #[test]
    fn wrap_to_width_keeps_short_text_on_one_row() -> Result<(), TestError> {
        assert_eq!(
            wrap_to_width("udp port 5060", 40),
            vec!["udp port 5060".to_string()]
        );
        Ok(())
    }

    /// Words break at spaces: "aaaa bbbb" (9) fills a width-9 row, and "cccc"
    /// starts the next.
    #[test]
    fn wrap_to_width_breaks_at_spaces() -> Result<(), TestError> {
        assert_eq!(
            wrap_to_width("aaaa bbbb cccc", 9),
            vec!["aaaa bbbb".to_string(), "cccc".to_string()]
        );
        Ok(())
    }

    /// A single token wider than the row is hard-broken so no row overflows.
    #[test]
    fn wrap_to_width_hard_breaks_an_overlong_token() -> Result<(), TestError> {
        assert_eq!(
            wrap_to_width("aaaaaaaa", 3),
            vec!["aaa".to_string(), "aaa".to_string(), "aa".to_string()]
        );
        Ok(())
    }

    /// Property: no wrapped row ever exceeds the width, across a real slice of a
    /// generated filter at several widths.
    #[test]
    fn wrap_to_width_never_exceeds_the_width() -> Result<(), TestError> {
        use unicode_width::UnicodeWidthStr;
        let filter = "portrange 10000-20000 or ((ether proto 0x0800) and \
             (ip[9]==17 and (udp[0:2]>=10000 or udp[2:2]<=20000))) or udp port 5060";
        for width in [8u16, 16, 30, 77] {
            for row in wrap_to_width(filter, width) {
                assert!(
                    row.width() <= width as usize,
                    "row {row:?} exceeds width {width}"
                );
            }
        }
        Ok(())
    }

    /// Embedded newlines split logical lines before wrapping.
    #[test]
    fn wrap_to_width_splits_on_newlines() -> Result<(), TestError> {
        assert_eq!(
            wrap_to_width("ab\ncd", 10),
            vec!["ab".to_string(), "cd".to_string()]
        );
        Ok(())
    }

    /// The full-BPF popup clamps its scroll to the wrapped content height, so an
    /// over-eager `End` lands with the LAST wrapped row on screen — the point of
    /// the view is to read the whole filter, tail included.
    #[test]
    fn render_bpf_filter_scroll_reaches_the_wrapped_bottom() -> Result<(), TestError> {
        // A filter far taller than a short popup once wrapped. The tail token
        // is unique so its presence on screen is unambiguous.
        let filter = (0..40)
            .map(|i| format!("udp port {}", 5000 + i))
            .collect::<Vec<_>>()
            .join(" or ");
        let mut app = app_with_dialog()?;
        app.bpf_filter = filter.clone();

        // Narrow + short: 40 columns, 12 rows. The input box takes the bottom
        // BPF_INPUT_ROWS; the preview keeps the rest, minus its own borders.
        let (cols, rows) = (40u16, 12u16);
        let inner_w = cols - 2;
        let total = wrap_to_width(&filter, inner_w).len();
        let viewport = (rows - BPF_INPUT_ROWS - 2) as usize;
        assert!(
            total > viewport,
            "test needs an overflowing filter: {total} rows vs {viewport} viewport"
        );

        // End sets the sentinel; render clamps it to the true bottom and
        // returns the clamped offset.
        app.bpf_scroll = u16::MAX;
        let mut terminal = Terminal::new(TestBackend::new(cols, rows))?;
        let mut clamped = 0u16;
        terminal.draw(|frame| clamped = render_bpf_filter(frame, frame.area(), &app))?;
        assert_eq!(
            clamped as usize,
            total - viewport,
            "End clamps to content height minus the inner viewport"
        );

        // The last wrapped row's final token must be on screen at that offset.
        let last_row = wrap_to_width(&filter, inner_w).pop().ok_or("a last row")?;
        let tail_token = last_row
            .trim()
            .split(' ')
            .next_back()
            .ok_or("a last token")?
            .to_string();
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell is inside the buffer")?
                        .symbol(),
                );
            }
        }
        assert!(
            text.contains(&tail_token),
            "the tail token {tail_token:?} must be visible at the clamped bottom;\n{text}"
        );
        Ok(())
    }

    /// The editor popup previews the COMPOSED effective filter (current AND/OR
    /// typed), echoes the typed expression in the input box, and shows the mode.
    #[test]
    fn render_bpf_filter_shows_the_composed_preview_and_the_input() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.bpf_filter = "udp port 5060".to_string();
        for c in "host 192.0.2.5".chars() {
            app.bpf_editor.insert(c);
        }
        let mut terminal = Terminal::new(TestBackend::new(80, 16))?;
        terminal.draw(|frame| {
            render_bpf_filter(frame, frame.area(), &app);
        })?;
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell is inside the buffer")?
                        .symbol(),
                );
            }
        }
        assert!(
            out.contains("(udp port 5060) and (host 192.0.2.5)"),
            "preview shows the composed effective filter:\n{out}"
        );
        assert!(
            out.contains("host 192.0.2.5"),
            "the input box echoes the typed expression:\n{out}"
        );
        assert!(out.contains("AND"), "the append mode is shown:\n{out}");
        Ok(())
    }

    // ── Popups via render_app overlay ──────────────────────────────

    /// The save popup overlays the frame with title and typed path.
    #[test]
    fn render_app_save_popup_overlay() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.active_popup = Some(Popup::SaveDialog);
        app.set_save_path("/tmp/out.pcap");
        let out = render_to_string(&mut app, 90, 30)?;
        assert!(out.contains("Save capture"));
        assert!(out.contains("/tmp/out.pcap"));
        Ok(())
    }

    /// Field report: the save popup was fixed at 20 rows, so the last
    /// format category (RTP/Media: WAV + RTP JSON) was clipped — the
    /// "save the stream as a WAV file" hint pointed at an option the
    /// popup never showed. On a tall terminal every format must render.
    #[test]
    fn render_app_save_popup_shows_every_format() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.active_popup = Some(Popup::SaveDialog);
        app.set_save_path("/tmp/out.pcap");
        let out = render_to_string(&mut app, 90, 40)?;
        for label in [
            "PCAP", "TXT", "SIPp", "JSON", "CSV", "HTML", "Markdown", "WAV", "RTP JSON",
        ] {
            assert!(out.contains(label), "format {label} missing:\n{out}");
        }
        // The Enter/Tab/Esc controls line must also survive.
        assert!(out.contains("Cancel"), "controls line missing:\n{out}");
        Ok(())
    }

    /// On a terminal too short for the whole list, the SELECTED format
    /// must be scrolled into view — stream views default to WAV, which
    /// lived in the clipped tail.
    #[test]
    fn render_app_save_popup_selected_format_visible_when_short() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.active_popup = Some(Popup::SaveDialog);
        app.save.format = SaveFormat::Wav;
        app.set_save_path("/tmp/out.wav");
        let out = render_to_string(&mut app, 90, 18)?;
        assert!(
            out.contains("WAV"),
            "selected WAV must be scrolled into view:\n{out}"
        );
        Ok(())
    }

    /// The file-open popup in browser mode shows the directory header.
    #[test]
    fn render_app_file_open_browser_overlay() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.active_popup = Some(Popup::FileOpenDialog);
        app.file_open.manual_mode = false;
        let out = render_to_string(&mut app, 100, 30)?;
        assert!(out.contains("Open capture file"));
        assert!(out.contains("Dir:"));
        Ok(())
    }

    /// The file-open popup in manual mode shows the Path input.
    #[test]
    fn render_app_file_open_manual_overlay() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.active_popup = Some(Popup::FileOpenDialog);
        app.file_open.manual_mode = true;
        let out = render_to_string(&mut app, 100, 30)?;
        assert!(out.contains("Open capture file"));
        assert!(out.contains("Path:"));
        Ok(())
    }

    /// The settings popup overlays with its title and first setting row.
    #[test]
    fn render_app_settings_popup_overlay() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.active_popup = Some(Popup::SettingsDialog);
        let out = render_to_string(&mut app, 100, 30)?;
        assert!(out.contains("Settings"));
        assert!(out.contains("Colors:"));
        Ok(())
    }

    /// The filter popup overlays with its title and From user field.
    #[test]
    fn render_app_filter_popup_overlay() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.active_popup = Some(Popup::FilterDialog);
        let out = render_to_string(&mut app, 100, 30)?;
        assert!(out.contains("Filter"));
        assert!(out.contains("From user:"));
        Ok(())
    }

    // ── Direct popup function tests ────────────────────────────────

    /// A missing Call-ID renders the "Dialog not found" placeholder.
    #[test]
    fn render_message_diff_dialog_not_found() -> Result<(), TestError> {
        let app = App::new_test();
        let store = app.dialog_store.read();
        let theme = Theme::default();
        let mut terminal = Terminal::new(TestBackend::new(80, 20))?;
        terminal.draw(|frame| {
            let area = frame.area();
            render_message_diff(
                frame,
                area,
                &store,
                &MessageDiffView {
                    call_id: "missing",
                    msg1_idx: 0,
                    msg2_idx: 1,
                    scroll: 0,
                    header_form: header_form::HeaderFormMode::AsCaptured,
                    theme: &theme,
                },
            );
        })?;
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell is inside the buffer")?
                        .symbol(),
                );
            }
        }
        assert!(text.contains("Dialog not found"));
        Ok(())
    }

    /// A header that wraps on one side only must not push the rows below it
    /// out of level: the line both messages share after it sits on the same
    /// screen row in both panes (each pair padded to its taller side).
    #[test]
    fn render_message_diff_pairs_stay_level_after_a_one_sided_wrap() -> Result<(), TestError> {
        use crate::capture::parse::TransportProto;
        use crate::sip::parser::parse_sip;

        let t0 = base_ts()?;
        let long = format!("Contact: <sip:1001@10.0.0.1;thinfo={}>", "a".repeat(70));
        let raw1 = build_sip(
            "INVITE sip:1002@example.com SIP/2.0",
            &[
                "Call-ID: level@test",
                "CSeq: 1 INVITE",
                &long,
                "Max-Forwards: 70",
                "Content-Length: 0",
            ],
        );
        let raw2 = build_sip(
            "INVITE sip:1002@example.com SIP/2.0",
            &[
                "Call-ID: level@test",
                "CSeq: 1 INVITE",
                "Contact: <sip:1001@10.0.0.2>",
                "Max-Forwards: 70",
                "Content-Length: 0",
            ],
        );
        let msg1 = parse_sip(
            &raw1,
            t0,
            addr_a(),
            addr_b(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse left: {e:?}"))?;
        let msg2 = parse_sip(
            &raw2,
            t0 + chrono::TimeDelta::seconds(1),
            addr_a(),
            addr_b(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse right: {e:?}"))?;
        let app = App::with_processed_messages(vec![msg1, msg2]);
        let store = app.dialog_store.read();
        let theme = Theme::default();
        // 80 cols -> 40-wide panes (38 inner): the long Contact wraps to 3 rows.
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        terminal.draw(|frame| {
            render_message_diff(
                frame,
                frame.area(),
                &store,
                &MessageDiffView {
                    call_id: "level@test",
                    msg1_idx: 0,
                    msg2_idx: 1,
                    scroll: 0,
                    header_form: header_form::HeaderFormMode::AsCaptured,
                    theme: &theme,
                },
            );
        })?;
        let buf = terminal.backend().buffer();
        let row_of = |x0: u16, x1: u16| -> Result<u16, TestError> {
            for y in 0..buf.area.height {
                let mut line = String::new();
                for x in x0..x1 {
                    line.push_str(
                        buf.cell((x, y))
                            .ok_or("the cell is inside the buffer")?
                            .symbol(),
                    );
                }
                if line.contains("Max-Forwards: 70") {
                    return Ok(y);
                }
            }
            Err("Max-Forwards not on screen".into())
        };
        let (left, right) = (row_of(0, 40)?, row_of(40, 80)?);
        assert_eq!(
            left, right,
            "the shared line must sit on the same row in both panes"
        );
        Ok(())
    }

    /// The text of each row `hard_wrap_line` makes.
    fn wrapped(text: &str, width: usize) -> Vec<String> {
        hard_wrap_line(Line::from(text.to_string()), width)
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect()
    }

    /// Edge: a wide glyph that would straddle the boundary moves wholly to
    /// the next row.
    #[test]
    fn hard_wrap_moves_a_wide_glyph_to_the_next_row() {
        assert_eq!(
            wrapped("ab\u{4e2d}", 3),
            ["ab", "\u{4e2d}"],
            "the 2-column glyph moves"
        );
        assert_eq!(
            wrapped("abcd", 2),
            ["ab", "cd"],
            "plain text wraps at the width"
        );
    }

    /// Edge: an empty line is one empty row, so row counts stay exact.
    #[test]
    fn hard_wrap_keeps_an_empty_line_as_one_row() {
        assert_eq!(wrapped("", 10), [""], "one empty row");
    }

    /// Edge: at width 1 every character is a row, and a glyph wider than
    /// the pane is a row of its own with no empty row before it.
    #[test]
    fn hard_wrap_at_width_one() {
        assert_eq!(wrapped("abc", 1), ["a", "b", "c"], "one character per row");
        assert_eq!(
            wrapped("\u{4e2d}", 1),
            ["\u{4e2d}"],
            "no empty row before a wide glyph"
        );
        assert_eq!(wrapped("ab", 0), ["a", "b"], "width 0 is taken as 1");
    }

    /// The characters `changed_chars` flags, as a string of `^` / `.`.
    fn marks(flags: &[bool]) -> String {
        flags.iter().map(|&f| if f { '^' } else { '.' }).collect()
    }

    /// A change in the middle of a line flags only those characters.
    #[test]
    fn changed_chars_middle() {
        let (a, b) = changed_chars("CSeq: 101 INVITE", "CSeq: 102 INVITE");
        assert_eq!(marks(&a), "........^.......", "left: only the 1");
        assert_eq!(marks(&b), "........^.......", "right: only the 2");
        let (a, b) = changed_chars(
            "Via: SIP/2.0/UDP 10.0.0.1:5060",
            "Via: SIP/2.0/TCP 10.0.0.1:5060",
        );
        assert_eq!(marks(&a), ".............^^...............", "left: only UD");
        assert_eq!(
            marks(&b),
            ".............^^...............",
            "right: only TC"
        );
    }

    /// A change at the end (a tag added, a value changed) flags only
    /// the end.
    #[test]
    fn changed_chars_end() {
        let (a, b) = changed_chars(
            "To: <sip:9021@example.com>",
            "To: <sip:9021@example.com>;tag=b1",
        );
        assert_eq!(
            marks(&a),
            "..........................",
            "left: nothing changed"
        );
        assert_eq!(
            marks(&b),
            "..........................^^^^^^^",
            "right: only the added tag"
        );
        let (a, b) = changed_chars("Content-Length: 229", "Content-Length: 177");
        assert_eq!(marks(&a), "................^^^", "left: the whole value");
        assert_eq!(marks(&b), "................^^^", "right: the whole value");
    }

    /// Two lines with nothing in common are changed as a whole (a
    /// stray shared letter or two is not kept plain).
    #[test]
    fn changed_chars_whole_line() {
        let (a, b) = changed_chars(
            "INVITE sip:9021@example.com SIP/2.0",
            "SIP/2.0 183 Session Progress",
        );
        assert!(
            a.iter().filter(|f| !**f).count() <= 8,
            "left mostly changed: {}",
            marks(&a)
        );
        let (a, b2) = changed_chars("abc", "xyz");
        assert_eq!(
            (marks(&a), marks(&b2)),
            ("^^^".to_string(), "^^^".to_string()),
            "nothing shared: every character changed"
        );
        assert!(b.iter().any(|f| *f), "right: something is changed");
    }

    /// Identical lines flag nothing.
    #[test]
    fn changed_chars_identical() {
        let (a, b) = changed_chars("Call-ID: x@example.com", "Call-ID: x@example.com");
        assert!(
            !a.iter().any(|f| *f) && !b.iter().any(|f| *f),
            "identical lines flag nothing"
        );
        let (a, b) = changed_chars("", "");
        assert!(a.is_empty() && b.is_empty(), "empty lines have no flags");
    }

    /// Edge: a pair above the cell cap is not aligned character by
    /// character; its whole middle (between the shared prefix and suffix)
    /// is flagged.
    #[test]
    fn changed_chars_over_the_cell_cap_flags_the_whole_middle() {
        let n = 600; // 600 * 600 = 360,000 cells, above DIFF_MAX_CHAR_CELLS
        assert!(n * n > DIFF_MAX_CHAR_CELLS, "the pair must be over the cap");
        let left = format!("X-Big: <{}>", "ab".repeat(n / 2));
        let right = format!("X-Big: <{}>", "ba".repeat(n / 2));
        let (a, b) = changed_chars(&left, &right);
        let middle = |f: &[bool]| f[8..f.len() - 1].iter().all(|x| *x);
        assert!(
            middle(&a) && middle(&b),
            "over the cap: the whole middle is flagged"
        );
        assert!(!a[..8].iter().any(|x| *x), "the shared prefix stays plain");
        assert!(!a[a.len() - 1], "the shared suffix stays plain");
    }

    /// The character work of one render is bounded as a whole, not per
    /// pair: once the shared budget is spent, a later pair has its whole
    /// middle flagged without the character alignment. A message of many
    /// long changed lines then costs one budget per frame, not one per line.
    #[test]
    fn changed_chars_within_spends_one_budget_across_pairs() {
        let left = format!("X-A: <{}>", "ab".repeat(200)); // 400-char middle
        let right = format!("X-A: <{}>", "ba".repeat(200));
        let mut budget = 200_000; // one 400 x 400 pair (160,000) fits, two do not
        let (a1, _) = changed_chars_within(&left, &right, &mut budget);
        assert_eq!(
            budget,
            200_000 - 400 * 400,
            "the first pair spends its cells"
        );
        assert!(
            a1[6..a1.len() - 1].iter().any(|x| !*x),
            "inside the budget the alignment keeps shared runs plain: {}",
            marks(&a1)
        );
        let (a2, b2) = changed_chars_within(&left, &right, &mut budget);
        assert!(
            a2[6..a2.len() - 1].iter().all(|x| *x) && b2[6..b2.len() - 1].iter().all(|x| *x),
            "past the budget the whole middle is flagged"
        );
        assert_eq!(
            budget,
            200_000 - 400 * 400,
            "a pair past the budget spends nothing"
        );
        assert_eq!(
            changed_chars(&left, &right).0,
            a1,
            "changed_chars alone starts from a fresh budget"
        );
    }

    /// Edge: a multi-byte character gets one flag, not one per byte.
    #[test]
    fn changed_chars_flags_a_multibyte_character_once() {
        let (a, b) = changed_chars("Subject: café ok", "Subject: cafe ok");
        assert_eq!(
            a.len(),
            "Subject: café ok".chars().count(),
            "one flag per char"
        );
        assert_eq!(marks(&a), "............^...", "left: only the é");
        assert_eq!(marks(&b), "............^...", "right: only the e");
    }

    /// Edge: a run with more removed than added lines pairs in order and
    /// leaves the extra removed lines one-sided.
    #[test]
    fn paired_line_alignment_more_removed_than_added() {
        let left = ["A", "X-1: a", "X-2: b", "X-3: c", "B"];
        let right = ["A", "Y-1: z", "B"];
        assert_eq!(
            paired_line_alignment(&left, &right),
            vec![
                (Some("A"), Some("A")),
                (Some("X-1: a"), Some("Y-1: z")),
                (Some("X-2: b"), None),
                (Some("X-3: c"), None),
                (Some("B"), Some("B")),
            ],
            "the first removed line pairs with the one added line"
        );
    }

    /// A changed line is paired with its new form; extra lines of a
    /// run stay one-sided, shared lines stay shared.
    #[test]
    fn paired_line_alignment_pairs_changed_runs() {
        let left = ["A", "CSeq: 1 INVITE", "B", "C"];
        let right = ["A", "CSeq: 2 INVITE", "X-New: 1", "B", "C"];
        assert_eq!(
            paired_line_alignment(&left, &right),
            vec![
                (Some("A"), Some("A")),
                (Some("CSeq: 1 INVITE"), Some("CSeq: 2 INVITE")),
                (None, Some("X-New: 1")),
                (Some("B"), Some("B")),
                (Some("C"), Some("C")),
            ],
            "the changed line pairs with its new form; the extra line is one-sided"
        );
    }

    /// The diff view draws a changed line beside its new form with
    /// only the changed characters in the diff color; shared lines plain,
    /// a line on one side only colored as a whole.
    #[test]
    fn render_message_diff_colors_only_changed_characters() -> Result<(), TestError> {
        use crate::capture::parse::TransportProto;
        use crate::sip::parser::parse_sip;
        let t0 = base_ts()?;
        let head = |cseq: &str| {
            vec![
                "From: <sip:1001@example.com>;tag=t1".to_string(),
                "To: <sip:1002@example.com>".to_string(),
                "Call-ID: chars@test".to_string(),
                format!("CSeq: {cseq} INVITE"),
            ]
        };
        let h1 = head("101");
        let mut h2 = head("102");
        h2.push("X-Only-Right: yes".to_string());
        let r1: Vec<&str> = h1.iter().map(String::as_str).collect();
        let r2: Vec<&str> = h2.iter().map(String::as_str).collect();
        let raw1 = build_sip("INVITE sip:1002@example.com SIP/2.0", &r1);
        let raw2 = build_sip("INVITE sip:1002@example.com SIP/2.0", &r2);
        let parse = |raw: &[u8], dt| {
            parse_sip(
                raw,
                t0 + chrono::TimeDelta::seconds(dt),
                addr_a(),
                addr_b(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("parse: {e:?}"))
        };
        let app = App::with_processed_messages(vec![parse(&raw1, 0)?, parse(&raw2, 1)?]);
        let store = app.dialog_store.read();
        let theme = Theme::default();
        let mut terminal = Terminal::new(TestBackend::new(100, 16))?;
        terminal.draw(|frame| {
            render_message_diff(
                frame,
                frame.area(),
                &store,
                &MessageDiffView {
                    call_id: "chars@test",
                    msg1_idx: 0,
                    msg2_idx: 1,
                    scroll: 0,
                    header_form: header_form::HeaderFormMode::AsCaptured,
                    theme: &theme,
                },
            );
        })?;
        let buf = terminal.backend().buffer().clone();
        let row_of = |x0: u16, x1: u16, text: &str| -> Option<u16> {
            (0..buf.area.height).find(|&y| {
                let line: String = (x0..x1).map(|x| buf[(x, y)].symbol().to_string()).collect();
                line.contains(text)
            })
        };
        let cell_fg = |x0: u16, y: u16, text: &str, at: usize| -> Option<ratatui::style::Color> {
            // one char per cell (the border is multi-byte): search by chars
            let cells: Vec<char> = (x0..x0 + 49)
                .map(|x| buf[(x, y)].symbol().chars().next().unwrap_or(' '))
                .collect();
            let want: Vec<char> = text.chars().collect();
            let col = cells
                .windows(want.len())
                .position(|w| w == want.as_slice())?
                + at;
            Some(buf[(x0 + col as u16, y)].fg)
        };
        let y = row_of(0, 50, "CSeq: 101").ok_or("no CSeq row on the left")?;
        assert_eq!(
            row_of(50, 100, "CSeq: 102"),
            Some(y),
            "the changed line sits beside its new form"
        );
        let warn = theme.warning;
        assert_eq!(
            cell_fg(0, y, "CSeq: 101", 8),
            Some(warn),
            "the changed 1 is colored"
        );
        assert_eq!(
            cell_fg(50, y, "CSeq: 102", 8),
            Some(warn),
            "the changed 2 is colored"
        );
        assert_ne!(
            cell_fg(0, y, "CSeq: 101", 6),
            Some(warn),
            "the shared 1 stays plain"
        );
        assert_ne!(
            cell_fg(50, y, "CSeq: 102", 0),
            Some(warn),
            "CSeq: stays plain"
        );
        assert_ne!(
            cell_fg(50, y, "CSeq: 102", 10),
            Some(warn),
            "INVITE stays plain"
        );
        let yc = row_of(0, 50, "Call-ID").ok_or("no Call-ID row")?;
        assert_ne!(
            cell_fg(0, yc, "Call-ID", 0),
            Some(warn),
            "a shared line stays plain"
        );
        let yr = row_of(50, 100, "X-Only-Right").ok_or("no right-only row")?;
        assert_eq!(
            cell_fg(50, yr, "X-Only-Right", 0),
            Some(warn),
            "a one-sided line is colored"
        );
        assert_eq!(
            cell_fg(50, yr, "X-Only-Right", 14),
            Some(warn),
            "as a whole"
        );
        Ok(())
    }

    /// The diff panes wrap long lines, but the returned content height
    /// used to count UNWRAPPED lines — so the caller's scroll clamp could
    /// never reach the true (wrapped) bottom when a long header wraps to
    /// multiple rows.
    #[test]
    fn render_message_diff_scroll_reaches_the_wrapped_bottom() -> Result<(), TestError> {
        use crate::capture::parse::TransportProto;
        use crate::sip::parser::parse_sip;

        let t0 = base_ts()?;
        // The long header is one unbroken token so word-wrap and the
        // ceil-of-width row estimate agree exactly.
        let long = format!("X-Long:{}ZZZEND", "a".repeat(120));
        let raw1 = build_sip(
            "INVITE sip:1002@example.com SIP/2.0",
            &[
                "From: <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@example.com>",
                "Call-ID: wrap@test",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
        );
        let raw2 = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@example.com>",
                "Call-ID: wrap@test",
                "CSeq: 1 INVITE",
                &long,
            ],
        );
        let unwrapped_max = String::from_utf8_lossy(&raw1)
            .lines()
            .count()
            .max(String::from_utf8_lossy(&raw2).lines().count()) as u16;
        let msg1 = parse_sip(
            &raw1,
            t0,
            addr_a(),
            addr_b(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse INVITE: {e:?}"))?;
        let msg2 = parse_sip(
            &raw2,
            t0 + chrono::TimeDelta::seconds(1),
            addr_b(),
            addr_a(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse 200 OK: {e:?}"))?;
        let app = App::with_processed_messages(vec![msg1, msg2]);
        let store = app.dialog_store.read();
        let theme = Theme::default();

        // 64 cols → 32-wide panes (30 inner): the long header wraps to 5
        // rows, so the content is taller than its unwrapped line count.
        let mut terminal = Terminal::new(TestBackend::new(64, 12))?;
        let view = |scroll| MessageDiffView {
            call_id: "wrap@test",
            msg1_idx: 0,
            msg2_idx: 1,
            scroll,
            header_form: header_form::HeaderFormMode::AsCaptured,
            theme: &theme,
        };
        let mut total_rows = 0;
        terminal.draw(|frame| {
            total_rows = render_message_diff(frame, frame.area(), &store, &view(0));
        })?;
        assert!(
            total_rows > unwrapped_max + 1,
            "content height must count wrapped rows: got {total_rows}, \
             unwrapped max+header is {}",
            unwrapped_max + 1
        );

        // The caller clamps to total_rows − viewport; at that offset the
        // tail of the wrapped long header must actually be on screen.
        let viewport = 12u16.saturating_sub(2);
        let clamped = total_rows.saturating_sub(viewport);
        terminal.draw(|frame| {
            render_message_diff(frame, frame.area(), &store, &view(clamped));
        })?;
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell is inside the buffer")?
                        .symbol(),
                );
            }
        }
        assert!(
            text.contains("ZZZEND"),
            "clamped scroll must reach the wrapped bottom:\n{text}"
        );
        Ok(())
    }

    /// An out-of-range message index renders "Message not found".
    #[test]
    fn render_message_diff_message_index_out_of_range() -> Result<(), TestError> {
        let app = app_with_dialog()?;
        let store = app.dialog_store.read();
        let theme = Theme::default();
        let mut terminal = Terminal::new(TestBackend::new(80, 20))?;
        terminal.draw(|frame| {
            let area = frame.area();
            // msg index way past the end.
            render_message_diff(
                frame,
                area,
                &store,
                &MessageDiffView {
                    call_id: "call-1@test",
                    msg1_idx: 0,
                    msg2_idx: 999,
                    scroll: 0,
                    header_form: header_form::HeaderFormMode::AsCaptured,
                    theme: &theme,
                },
            );
        })?;
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(
                    buf.cell((x, y))
                        .ok_or("the cell is inside the buffer")?
                        .symbol(),
                );
            }
        }
        assert!(text.contains("Message not found"));
        Ok(())
    }

    /// A positional diff highlights every line after a single inserted
    /// header (the tail all shifts by one), which is wrong: only the
    /// inserted line actually changed. An LCS-based diff aligns the shared
    /// lines so the lone insertion is the ONLY highlighted row.
    #[test]
    fn render_message_diff_single_insert_highlights_only_that_line() -> Result<(), TestError> {
        use crate::capture::parse::TransportProto;
        use crate::sip::parser::parse_sip;

        let t0 = base_ts()?;
        // msg2 is msg1 with one extra header inserted after Via; every
        // other line is byte-identical so an LCS diff isolates the insert.
        let common_tail: &[&str] = &[
            "From: <sip:1001@example.com>;tag=t1",
            "To: <sip:1002@example.com>",
            "Call-ID: diffins@test",
            "CSeq: 1 INVITE",
            "Content-Length: 0",
        ];
        let mut h1 = vec!["Via: SIP/2.0/UDP host:5060"];
        h1.extend_from_slice(common_tail);
        let mut h2 = vec!["Via: SIP/2.0/UDP host:5060", "X-Inserted: marker-line"];
        h2.extend_from_slice(common_tail);
        let raw1 = build_sip("INVITE sip:1002@example.com SIP/2.0", &h1);
        let raw2 = build_sip("INVITE sip:1002@example.com SIP/2.0", &h2);

        let msg1 = parse_sip(
            &raw1,
            t0,
            addr_a(),
            addr_b(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse msg1: {e:?}"))?;
        let msg2 = parse_sip(
            &raw2,
            t0 + chrono::TimeDelta::seconds(1),
            addr_a(),
            addr_b(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("parse msg2: {e:?}"))?;
        let app = App::with_processed_messages(vec![msg1, msg2]);
        let store = app.dialog_store.read();
        let theme = Theme::default();

        // Wide enough that no line wraps (one row per display line).
        let mut terminal = Terminal::new(TestBackend::new(120, 20))?;
        terminal.draw(|frame| {
            render_message_diff(
                frame,
                frame.area(),
                &store,
                &MessageDiffView {
                    call_id: "diffins@test",
                    msg1_idx: 0,
                    msg2_idx: 1,
                    scroll: 0,
                    header_form: header_form::HeaderFormMode::AsCaptured,
                    theme: &theme,
                },
            );
        })?;

        // A diff-highlighted content row carries the warning fg + BOLD; the
        // pane-title rows use the (cyan) header fg, so they don't count.
        let buf = terminal.backend().buffer();
        let mut highlighted_rows = 0usize;
        let mut marker_row_highlighted = false;
        for y in 0..buf.area.height {
            let mut row_highlighted = false;
            let mut row_text = String::new();
            for x in 0..buf.area.width {
                let cell = buf.cell((x, y)).ok_or("the cell is inside the buffer")?;
                row_text.push_str(cell.symbol());
                if cell.fg == theme.warning && cell.modifier.contains(Modifier::BOLD) {
                    row_highlighted = true;
                }
            }
            if row_highlighted {
                highlighted_rows += 1;
                if row_text.contains("X-Inserted") {
                    marker_row_highlighted = true;
                }
            }
        }

        assert_eq!(
            highlighted_rows, 1,
            "only the inserted line must be highlighted, not the shifted tail"
        );
        assert!(
            marker_row_highlighted,
            "the highlighted row must be the inserted X-Inserted header"
        );
        Ok(())
    }
}
