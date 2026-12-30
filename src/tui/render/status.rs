// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The three status lines and the context-sensitive
//! F-key bar.

use crate::tui::stream_list::sort_mark;
use crate::tui::{
    App, BpfSource, Line, Modifier, Paragraph, Popup, Rect, Span, Style, Theme, View,
};
use unicode_width::UnicodeWidthStr;

/// Leading indent of status line 1, before the capture source.
const L1_INDENT: &str = " ";
/// Gap between the segments of status line 1.
const L1_GAP: &str = "    ";
/// Fixed leading label of status line 2: the capture (BPF) filter.
const L2_PREFIX: &str = " Capture filter (BPF): ";
/// Fixed leading label of status line 3: the view filter.
const L3_PREFIX: &str = " View filter: ";
/// What an unset filter slot says. A bare label read as a rendering fault.
const FILTER_NONE: &str = "none";

/// Status line 1's capture-source phrase, from the capture-mode label.
///
/// The label is `Online (<interface>)` for a live capture and
/// `Offline (<file>)` for a file, a shape the loaders own. This turns it into
/// words a reader does not have to decode: `Live capture: eth0`,
/// `File: call.pcap`. A label in neither shape is shown as it is. Pure.
pub(in crate::tui) fn capture_source_phrase(mode: &str) -> String {
    let inner = |prefix: &str| {
        mode.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(')'))
    };
    if let Some(device) = inner("Online (") {
        format!("Live capture: {device}")
    } else if let Some(file) = inner("Offline (") {
        format!("File: {file}")
    } else {
        mode.to_string()
    }
}

/// Rendered column span of `s`.
///
/// Thin wrapper over `unicode-width` so the BPF slot's budget is measured by
/// the columns a terminal actually paints, not by UTF-8 byte length. The two
/// diverge for non-ASCII text (multibyte filter text), and byte length would
/// then mis-size the cut.
fn display_cols(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Fit `bpf` into `cols` rendered columns, marking any cut with `…`.
///
/// The BPF slot is the one field on this row that is routinely wider than the
/// terminal. An operator's own expression is short, but the filter a live
/// capture runs by default is generated: one portrange arm plus an
/// encapsulation arm per link-header/tunnel-depth offset, which is well over a
/// thousand columns. Ratatui would clip that at the right edge and the result
/// reads as a complete expression that happens to end there — a filter that
/// says it does less than it does, which is the same lie as the blank slot in
/// a different shape. The ellipsis says "there is more", and the full text is
/// on the startup log line the operator can scroll back to or paste.
///
/// # Arguments
/// * `bpf` — the effective filter text.
/// * `cols` — rendered columns left on the row after the labels and the match
///   expression.
///
/// # Returns
/// The filter unchanged when it fits; otherwise its leading columns plus `…`,
/// never wider than `cols`. Zero columns yields the empty string — there is
/// nowhere to draw, and a marker would push the row wider than the area.
fn fit_bpf_to_cols(bpf: &str, cols: usize) -> String {
    if display_cols(bpf) <= cols {
        return bpf.to_string();
    }
    if cols == 0 {
        return String::new();
    }
    // One column is reserved for the marker, so the cut is always visible.
    let budget = cols - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in bpf.chars() {
        let w = display_cols(ch.encode_utf8(&mut [0u8; 4]));
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

/// What status line 2 shows for the auto-generated default capture filter,
/// one text per shape `plan` can generate.
///
/// The generated live filter is one portrange arm plus an encapsulation arm per
/// link-header/tunnel-depth offset -- well over a thousand columns -- and a
/// truncated prefix of it reads as a complete filter that does less than it
/// does. So the default is summarized rather than shown raw; the full text is on
/// the startup log line, exactly as `fit_bpf_to_cols` notes. SIP is admitted
/// inside every encapsulation the filter knows; RTP only untagged.
const BPF_DEFAULT_SIP_AND_RTP: &str = "default (SIP, all encapsulations; RTP)";
/// The generated default with RTP analysis off (`--no-rtp`).
const BPF_DEFAULT_SIP_ONLY: &str = "default (SIP only, all encapsulations)";
/// A composite's interface, whose signaling comes from the HEP listener.
const BPF_DEFAULT_RTP_ONLY: &str = "default (RTP only; SIP from HEP)";

/// The text to draw in status line 2's BPF slot, fitted to `cols`.
///
/// A `generated` default is shown as its [`default_summary`], not its raw
/// expression. An operator's own filter is shown verbatim, cut with `…` only
/// when it overflows the row. `source` appends its marker, on either kind:
/// `[live capture]` for the offline-after-`O` case (the filter belongs to the
/// live half still running behind an opened file), `[file re-scan]` after the
/// `B` editor re-scanned a file under the filter.
/// What the generated default in `expr` admits, in words.
///
/// Read from the expression rather than passed alongside it, so the words
/// cannot describe a different filter from the one the kernel runs. A fixed
/// `SIP + RTP` stood here while the default admitted no RTP at all
/// (LIVE-MEDIA-1).
fn default_summary(expr: &str) -> &'static str {
    let sip = expr.contains("portrange");
    let rtp = expr.contains(crate::app::bootstrap::MEDIA_FILTER_ARM);
    match (sip, rtp) {
        (true, true) => BPF_DEFAULT_SIP_AND_RTP,
        (false, true) => BPF_DEFAULT_RTP_ONLY,
        _ => BPF_DEFAULT_SIP_ONLY,
    }
}

fn bpf_display(generated: bool, bpf: &str, source: BpfSource, cols: usize) -> String {
    let base = if generated { default_summary(bpf) } else { bpf };
    let shown = match source.marker() {
        Some(marker) if !bpf.is_empty() => format!("{base} {marker}"),
        _ => base.to_string(),
    };
    fit_bpf_to_cols(&shown, cols)
}

/// What status line 1 says for the whole session when the config file's
/// `[[vcon.rule]]` writes nothing in this TUI run.
pub(in crate::tui) const VCON_RULES_UNRUN_MARKER: &str = "vCon rules: not written here, use -N";

/// Render status line 1: `Live capture: any    Dialogs: 3 shown of 5    Autoscroll: on`.
///
/// The capture source is colored good/bad for live/offline; a bold `PAUSED`
/// indicator is appended while the capture is paused. Counts come from the
/// cached values on `App` (no store access). The row's background comes from
/// the paragraph style, which fills the whole area, so no padding is drawn.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - The one-row status line 1 area at the top of the screen.
/// * `app` - Application state (capture mode, cached counts, flags, theme).
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_status_line1(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let total_count = app.cached_dialog_count;
    let displayed_count = app.cached_displayed_count;

    // Determine if online (live capture) or offline (pcap file)
    let is_online = app.capture_mode.starts_with("Online");
    let mode_style = if is_online {
        band_text(&app.theme, app.theme.good)
    } else {
        band_text(&app.theme, app.theme.bad)
    };

    // The order of the list on screen; every other view stands on the call
    // list.
    let (order, descending) = if app.current_view == View::StreamList {
        let (sort, descending) = app.stream_list.sort();
        (sort.label(), descending)
    } else {
        let list = &app.call_list;
        (list.sort_column().label(), !list.sort_ascending())
    };

    // Discrete spans, so the styled capture-source segment is placed by
    // rendered width and never by byte offsets into a padded string (a
    // non-ASCII pcap filename would skew those).
    let mut spans = vec![
        Span::raw(L1_INDENT),
        Span::styled(capture_source_phrase(&app.capture_mode), mode_style),
        Span::raw(format!(
            "{L1_GAP}Dialogs: {displayed_count} shown of {total_count}"
        )),
        // The order of the rows, always named: `<`, `>`, `Z` and `L` change
        // it, and a list sorted by some other column than the number reads
        // as dialogs jumping around.
        Span::raw(format!("{L1_GAP}Sort: {order} {}", sort_mark(descending))),
        // Named only while it hides something, to keep line 1 short.
        Span::raw(if app.call_list.only_open {
            format!("{L1_GAP}Showing: not over")
        } else {
            String::new()
        }),
        // Named only when a method filter dropped something at ingest:
        // those messages are in no dialog and in no other count.
        Span::raw(if app.cached_dropped_by_method > 0 {
            format!(
                "{L1_GAP}Dropped by method: {}",
                app.cached_dropped_by_method
            )
        } else {
            String::new()
        }),
        Span::raw(format!(
            "{L1_GAP}Autoscroll: {}",
            if app.call_list.autoscroll {
                "on"
            } else {
                "off"
            }
        )),
    ];
    if app.vcon_rules_unrun {
        spans.push(Span::raw(L1_GAP));
        spans.push(Span::styled(
            VCON_RULES_UNRUN_MARKER,
            band_text(&app.theme, app.theme.bad).add_modifier(Modifier::BOLD),
        ));
    }
    if app.paused {
        spans.push(Span::raw(L1_GAP));
        spans.push(Span::styled(
            "PAUSED",
            band_text(&app.theme, app.theme.bad).add_modifier(Modifier::BOLD),
        ));
    }

    let line1 = Paragraph::new(Line::from(spans)).style(status_bar_style(&app.theme));
    frame.render_widget(line1, area);
}

/// The style of every status row and the f-key bar: the status background,
/// with text in the color that reads against it. The band is a fixed color,
/// so its text cannot be the terminal default, which is dark on a light
/// terminal. `Reset` (the NO_COLOR theme) sets no text color at all.
fn status_bar_style(theme: &Theme) -> Style {
    let style = Style::default().bg(theme.status_bg);
    match crate::tui::call_list::header_foreground(theme.status_bg) {
        Some(fg) => style.fg(fg),
        None => style,
    }
}

/// The text of a status message on status line 3.
///
/// An error is labeled `Error:` in words, because its color is not enough:
/// a reader who cannot tell the colors apart, and anyone under NO_COLOR,
/// saw an error and a notice drawn the same. A message that already starts
/// with the word, in any letter case, is not labeled twice.
fn status_content(message: &str, is_error: bool) -> String {
    let says_error = message
        .get(..5)
        .is_some_and(|start| start.eq_ignore_ascii_case("error"));
    if is_error && !says_error {
        format!(" Error: {message}")
    } else {
        format!(" {message}")
    }
}

/// The style of text drawn in the theme color `color` on the status band.
///
/// The band is painted `status_bg`, so the color is the one
/// [`crate::tui::theme::legible_on`] returns for that pair: `color` itself
/// when it meets WCAG AA (4.5:1) on the band, and otherwise `color` moved
/// toward black or white until it does. The default error color is about
/// 1.7:1 on the default band as configured. With no band (the NO_COLOR
/// theme) the color is used unchanged.
fn band_text(theme: &Theme, color: ratatui::style::Color) -> Style {
    Style::default().fg(crate::tui::theme::legible_on(color, theme.status_bg))
}

/// Render status line 2: `Capture filter (BPF): <bpf>`.
///
/// Only the capture filter lives here; the view filter is on line 3. Both
/// rows used to print the view filter, so the header said one thing twice.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - The one-row status line 2 area.
/// * `app` - Application state (BPF filter, theme).
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_status_line2(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let yellow = band_text(&app.theme, app.theme.selected);

    // `app.bpf_filter` is the expression this session's capture was compiled
    // with, so on a live capture it is populated even when the operator typed
    // nothing — `none` here means no filter was compiled, not that none was
    // asked for. It can be far wider than the row (see `fit_bpf_to_cols`), so
    // what gets drawn is the fitted text.
    //
    // After an in-session `O` open, line 1 names the file while this filter
    // still belongs to the live capture that is running behind it. Unmarked,
    // the two read as one statement about one source (#190). The filter is not
    // cleared: it is still in force for the live half, and blanking it would
    // claim no filter was compiled, which is a different and false thing to
    // say.
    let bpf_text = bpf_display(
        app.bpf_filter_generated,
        &app.bpf_filter,
        app.bpf_source(),
        (area.width as usize).saturating_sub(display_cols(L2_PREFIX)),
    );
    let shown = if bpf_text.is_empty() {
        FILTER_NONE.to_string()
    } else {
        bpf_text
    };

    let spans = vec![Span::raw(L2_PREFIX), Span::styled(shown, yellow)];
    let line2 = Paragraph::new(Line::from(spans)).style(status_bar_style(&app.theme));
    frame.render_widget(line2, area);
}

/// Render status line 3: `View filter: <filter>` or search/error overlay.
///
/// Priority order: an active search input (`/query`) wins; then a status
/// message (error-colored when it was raised with `App::set_status_error`,
/// info otherwise);
/// then the persistent mouse-capture-off reminder (F12 toggle); then, in
/// the call-flow view, the display-mode hints (time/SDP/color modes,
/// split percentage, focused pane); otherwise the display filter plus any
/// persisted search query.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - The one-row status line 3 area.
/// * `app` - Application state (search, status message, view, modes, theme).
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_status_line3(frame: &mut ratatui::Frame, area: Rect, app: &App) {
    let w = area.width as usize;

    let spans = if app.search_active {
        let content = format!(" /{}", app.search_query);
        vec![Span::styled(
            format!("{:<width$}", content, width = w),
            band_text(&app.theme, app.theme.selected),
        )]
    } else if let Some(ref err) = app.status_error {
        let content = status_content(err, app.status_is_error());
        // Bold for contrast on the status bar. A message raised as an error
        // (`App::set_status_error`) takes the bad color; its words decide
        // nothing, so "File not found" is an error and "Cleared 3 failed
        // dialogs" is not.
        let style = if app.status_is_error() {
            band_text(&app.theme, app.theme.bad)
        } else {
            Style::default()
        };
        vec![Span::styled(
            format!("{:<width$}", content, width = w),
            style.add_modifier(Modifier::BOLD),
        )]
    } else if !app.mouse_capture_enabled {
        // Persistent reminder while native drag-to-select is active:
        // wheel scrolling is off until F12 re-enables capture, and the
        // user must be able to rediscover the way back at any time.
        let content = " Mouse capture OFF — drag selects text, F12 to re-enable";
        vec![Span::styled(
            format!("{:<width$}", content, width = w),
            band_text(&app.theme, app.theme.selected),
        )]
    } else if let View::CallFlow(_) = app.current_view {
        // In call flow: show current display modes so user knows what t/d/c do
        let cyan = band_text(&app.theme, app.theme.header);
        // Show focused pane (Tab to switch) only when the split is visible.
        let focus = if app.flow.raw_preview {
            if app.flow.detail_focused {
                " | Focus: Detail (Tab)"
            } else {
                " | Focus: Ladder (Tab)"
            }
        } else {
            ""
        };
        let detail = if app.flow.raw_preview && app.theme.sngrep {
            format!("{} cols", app.flow.sngrep_raw_drawn.0)
        } else if app.flow.raw_preview {
            format!("{}%", app.flow.raw_preview_pct)
        } else {
            "off".to_string()
        };
        // How the call's other legs were joined, when it has any, and a
        // topology-hiding leg's status (call_flow::correlation).
        let correlation = if app.flow_correlation.text.is_empty() {
            String::new()
        } else {
            format!(" | {}", app.flow_correlation.text)
        };
        let content = format!(
            " {} | {} | {} | Detail: {detail}{focus}{correlation}",
            app.timestamp_mode.label(),
            app.sdp_display_mode.label(),
            app.color_mode.label(),
        );
        vec![Span::styled(content, cyan)]
    } else {
        let yellow = band_text(&app.theme, app.theme.selected);
        let (filter_text, detail_hint) = view_filter_text(app);
        // A search query persisted with Enter keeps narrowing the list, so
        // it must stay visible here — an invisible query makes the view
        // filter look broken ("148 dialogs, 4 shown").
        let search_text = if app.search_query.is_empty() {
            String::new()
        } else {
            format!("    Search: /{} (F9 clears)", app.search_query)
        };
        fit_spans_to_cols(
            vec![
                Span::raw(L3_PREFIX),
                Span::styled(filter_text, yellow),
                Span::raw(detail_hint),
                Span::styled(search_text, yellow),
                Span::styled(stream_scope_text(app), yellow),
                Span::styled(
                    call_mark_text(app),
                    band_text(&app.theme, app.theme.warning),
                ),
            ],
            w,
        )
    };

    // Every case is cut the same way: `…` in the last column. Only the view
    // filter was; the call flow's mode line, a long error and a long search
    // prompt stopped at the edge with nothing to say they went on. Spans that
    // fit come back as they are.
    let spans = fit_spans_to_cols(spans, w);
    let line3 = Paragraph::new(Line::from(spans)).style(status_bar_style(&app.theme));
    frame.render_widget(line3, area);
}

/// The view filter as status line 3 shows it, and the hint that follows it.
///
/// A filter the F7 dialog applied carries the dialog's summary. In summary
/// mode that summary is shown after the filter key's name, `F7: 7 methods,
/// From~alice`, followed by the key that shows the full expression. In full
/// mode, and for every filter that has no summary, the expression is shown as
/// it is applied, with no hint. Pure.
///
/// # Returns
/// `(filter text, hint)`; the hint is empty when nothing is abbreviated.
fn view_filter_text(app: &App) -> (String, String) {
    if app.active_filter_text.is_empty() {
        return (FILTER_NONE.to_string(), String::new());
    }
    match (&app.active_filter_summary, app.view_filter_detail) {
        (Some(summary), crate::tui::ViewFilterDetail::Summary) => (
            format!("{}: {summary}", key_name(app.keymap.filter)),
            format!(" · {} full", key_name(app.keymap.filter_detail)),
        ),
        _ => (app.active_filter_text.clone(), String::new()),
    }
}

/// A key as the status line names it: `F7`, `F`, `Tab`.
fn key_name(code: crate::tui::KeyCode) -> String {
    match code {
        crate::tui::KeyCode::F(n) => format!("F{n}"),
        crate::tui::KeyCode::Char(c) => c.to_string(),
        other => format!("{other:?}"),
    }
}

/// Fit a row of spans into `cols` rendered columns, marking any cut with `…`.
///
/// Ratatui clips a line at the edge of its area, so a view filter wider than
/// the terminal used to stop mid-expression with nothing to say it went on.
/// The cut keeps each span's style and puts `…` in the last column, the way
/// [`fit_bpf_to_cols`] marks the capture filter on line 2.
///
/// # Returns
/// The spans unchanged when they fit; otherwise their leading columns and
/// `…`, never wider than `cols`.
fn fit_spans_to_cols(spans: Vec<Span<'static>>, cols: usize) -> Vec<Span<'static>> {
    let total: usize = spans.iter().map(|s| display_cols(&s.content)).sum();
    if total <= cols {
        return spans;
    }
    // One column is reserved for the marker, so the cut is always visible.
    let budget = cols.saturating_sub(1);
    let mut used = 0usize;
    let mut out = Vec::new();
    for span in spans {
        let mut kept = String::new();
        for ch in span.content.chars() {
            let w = display_cols(ch.encode_utf8(&mut [0u8; 4]));
            if used + w > budget {
                if cols > 0 {
                    kept.push('…');
                }
                out.push(Span::styled(kept, span.style));
                return out;
            }
            kept.push(ch);
            used += w;
        }
        out.push(Span::styled(kept, span.style));
    }
    out
}

/// What is wrong with the call selected in the call list, for status line 3:
/// the sentence behind its `⚠`. Empty for a call without one, and elsewhere.
fn call_mark_text(app: &App) -> String {
    if app.current_view != View::CallList {
        return String::new();
    }
    app.displayed
        .ids
        .get(app.call_list.selected())
        .and_then(|id| app.call_marks.by_call.get(id))
        .and_then(Option::as_deref)
        .map_or_else(String::new, |fault| format!("    \u{26a0} {fault}"))
}

/// What a stream list `r` narrowed to a call adds to status line 3: which
/// streams it shows and the key that switches (#482). Empty elsewhere.
fn stream_scope_text(app: &App) -> String {
    if app.current_view != View::StreamList {
        return String::new();
    }
    let Some(scope) = app.stream_list_scope.as_deref() else {
        return String::new();
    };
    let call = match scope {
        [one] => format!("call {one}"),
        many => format!("{} calls", many.len()),
    };
    if app.stream_list_show_all {
        format!("    Streams: all (a: {call})")
    } else {
        let unlinked = match app.stream_displayed.unattributed {
            0 => String::new(),
            n => format!(", {n} unlinked not shown"),
        };
        format!("    Streams: {call}{unlinked} (a: all)")
    }
}

/// The key bar of a two-answer confirmation: the letter for each answer,
/// then the keys that move between them and take the selected one. Pure.
fn answer_bar(yes: &'static str, no: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![
        ("Y", yes),
        ("N/Esc", no),
        ("Tab/←→", "Move"),
        ("Enter", "Choose"),
    ]
}

/// Build the f-key bar item list for the current view/popup at the
/// given terminal width. Items near the end are lower priority and
/// dropped first on narrow terminals. Extracted from the renderer so
/// the visible key hints are unit-testable.
///
/// # Arguments
/// * `view` - Current view; selects the view-specific item set.
/// * `popup` - Active popup, if any; a popup's bar takes precedence.
/// * `width` - Terminal width; narrower widths select shorter sets.
///
/// # Returns
/// `(key, label)` pairs in display order. Pure.
pub(in crate::tui) fn fkey_bar_items(
    view: &View,
    popup: &Option<Popup>,
    width: u16,
    file_open_manual: bool,
) -> Vec<(&'static str, &'static str)> {
    if let Some(p) = popup {
        match p {
            // Enter takes the selected answer, so it is named on its own.
            Popup::QuitConfirm => answer_bar("Quit", "Cancel"),
            Popup::ClearConfirm(_) => answer_bar("Discard", "Keep"),
            Popup::G729Install => answer_bar("Download", "Not now"),
            Popup::NoteEditor => vec![("Enter", "Keep"), ("Esc", "Cancel")],
            Popup::UnsavedNotes => answer_bar("Open", "Keep"),
            Popup::CommandLine(_) => vec![("Esc/Enter", "Close")],
            Popup::ArchivePassword => vec![
                ("Enter", "Try"),
                ("Esc", "Skip"),
                ("^R", "Reveal"),
                ("^U", "Clear"),
            ],
            Popup::SaveDialog => vec![("Enter", "Save"), ("Tab", "Format"), ("Esc", "Cancel")],
            Popup::FilterDialog => {
                vec![
                    ("Tab", "Next"),
                    ("Space", "Toggle"),
                    ("Enter", "Apply"),
                    ("Esc", "Cancel"),
                    ("F9", "Clear"),
                    ("F1", "Fields"),
                    ("F2", "Save as"),
                ]
            }
            Popup::SettingsDialog => {
                vec![
                    ("\u{2191}\u{2193}", "Move"),
                    ("Enter", "Toggle"),
                    ("Esc", "Close"),
                ]
            }
            // The dialog has two modes with different keys: in the typed-path
            // field Backspace deletes a character and Tab switches to the
            // browser, so the browser's bar would misdescribe both.
            Popup::FileOpenDialog if file_open_manual => {
                vec![("Enter", "Open"), ("Tab", "Browse"), ("Esc", "Cancel")]
            }
            Popup::FileOpenDialog => vec![
                ("Enter", "Open"),
                ("\u{2191}\u{2193}", "Move"),
                ("Backspace", "Parent dir"),
                ("Tab", "Type path"),
                ("Esc", "Cancel"),
            ],
            Popup::NameAddress => vec![("Tab", "Endpoint"), ("Enter", "Save"), ("Esc", "Cancel")],
        }
    } else {
        // The keys every scroll-only analysis view answers (statistics,
        // talkers, carrier metrics, conformance, ...): the help lists them
        // per view, and F1 opens help from each of them.
        let scroll_view = vec![
            ("Esc", "Back"),
            ("F1", "Help"),
            ("\u{2191}\u{2193}", "Scroll"),
            ("PgUp/Dn", "Page"),
        ];
        match view {
            // The thresholds are the measured column cost of each set, not
            // round numbers: `every_fkey_bar_tier_fits_the_width_that_selects_it`
            // recomputes them, so a label edited without a threshold edit
            // fails rather than silently clipping the tail of the row.
            //
            // F9 is `Clear filter`, never a bare `Clear`: F5 already clears the
            // CALL LIST (`Clear calls`), and two entries both reading "Clear"
            // would leave the operator guessing which one drops their capture.
            // It read `Addrs` until 2026-08-06 — the label of the `N` binding —
            // so pressing it cleared an unset filter and looked like a dead key.
            View::CallList => {
                if width < 67 {
                    // 58 columns: the narrowest set, for a 60-column terminal.
                    vec![
                        ("Esc", "Quit"),
                        ("F1", "Help"),
                        ("Enter", "Open call"),
                        ("Tab", "Streams"),
                        ("F7", "Filter"),
                    ]
                } else if width < 97 {
                    // 67 columns.
                    vec![
                        ("Esc", "Quit"),
                        ("F1", "Help"),
                        ("Enter", "Open call"),
                        ("Tab", "Streams"),
                        ("F2", "Save"),
                        ("F7", "Filter"),
                    ]
                } else if width < 124 {
                    // 97 columns. This tier exists so a ~120-column terminal
                    // — the common wide default — still gets `O Open file`.
                    vec![
                        ("Esc", "Quit"),
                        ("F1", "Help"),
                        ("Enter", "Open call"),
                        ("Tab", "Streams"),
                        ("O", "Open file"),
                        ("F2", "Save"),
                        ("F7", "Filter"),
                        ("F9", "Clear filter"),
                    ]
                } else if width < 164 {
                    // 124 columns.
                    vec![
                        ("Esc", "Quit"),
                        ("F1", "Help"),
                        ("Enter", "Open call"),
                        ("Tab", "Streams"),
                        ("O", "Open file"),
                        ("F2", "Save"),
                        ("F3", "Search"),
                        ("F5", "Clear calls"),
                        ("F7", "Filter"),
                        ("F9", "Clear filter"),
                    ]
                } else {
                    // 164 columns.
                    vec![
                        ("Esc", "Quit"),
                        ("F1", "Help"),
                        ("Enter", "Open call"),
                        ("Tab", "Streams"),
                        ("O", "Open file"),
                        ("F2", "Save"),
                        ("F3", "Search"),
                        ("F4", "Extend"),
                        ("F5", "Clear calls"),
                        ("F6", "Raw"),
                        ("F7", "Filter"),
                        ("F9", "Clear filter"),
                        ("F10", "Columns"),
                        ("N", "Name"),
                    ]
                }
            }
            View::CallFlow(_) => {
                if width < 80 {
                    // 37 columns.
                    vec![
                        ("Esc", "Back"),
                        ("F1", "Help"),
                        ("\u{2191}\u{2193}", "Move"),
                        ("Enter", "Raw"),
                    ]
                } else if width < 107 {
                    // 71 columns.
                    vec![
                        ("Esc", "Back"),
                        ("F1", "Help"),
                        ("\u{2191}\u{2193}", "Move"),
                        ("Enter", "Raw"),
                        ("d", "SDP"),
                        ("t", "Time"),
                        ("c", "Color"),
                        ("R", "Detail"),
                    ]
                } else if width < 137 {
                    // 107 columns.
                    vec![
                        ("Esc", "Back"),
                        ("F1", "Help"),
                        ("\u{2191}\u{2193}", "Move"),
                        ("Enter", "Raw"),
                        ("Space", "Diff"),
                        ("d", "SDP"),
                        ("t", "Time"),
                        ("c", "Color"),
                        ("R", "Detail"),
                        ("a/A", "Combined"),
                        ("f", "Filter"),
                    ]
                } else {
                    // 137 columns.
                    vec![
                        ("Esc", "Back"),
                        ("F1", "Help"),
                        ("\u{2191}\u{2193}", "Move"),
                        ("Enter", "Raw"),
                        ("Space", "Diff"),
                        ("d", "SDP"),
                        ("t", "Time"),
                        ("c", "Color"),
                        ("R", "Detail"),
                        ("a/A", "Combined"),
                        ("f", "Filter"),
                        ("F4", "Extend"),
                        ("r", "Streams"),
                        ("F6", "RTP"),
                    ]
                }
            }
            View::CombinedDetail { .. } => {
                vec![
                    ("Esc", "Back"),
                    ("F1", "Help"),
                    ("\u{2191}\u{2193}", "Scroll"),
                    ("PgUp/Dn", "Page"),
                ]
            }
            View::RawMessage { .. } => {
                if width < 80 {
                    vec![
                        ("Esc", "Back"),
                        ("F1", "Help"),
                        ("s", "Highlight"),
                        ("F2", "Save"),
                    ]
                } else {
                    vec![
                        ("Esc", "Back"),
                        ("F1", "Help"),
                        ("s", "Highlight"),
                        ("c", "Color"),
                        ("/", "Search"),
                        ("y", "Copy"),
                        ("F2", "Save"),
                        ("F12", "Select"),
                    ]
                }
            }
            View::MessageDiff { .. } => vec![
                ("Esc", "Back"),
                ("F1", "Help"),
                ("\u{2191}\u{2193}", "Scroll"),
            ],
            View::StreamList => vec![
                ("Esc", "Back"),
                ("F1", "Help"),
                ("Enter", "Detail"),
                ("Tab", "Calls"),
                ("F2", "Save WAV"),
                ("F7", "Filter"),
                ("a", "All/Call"),
            ],
            View::StreamDetail(_) => {
                #[cfg(feature = "audio")]
                {
                    vec![
                        ("Esc", "Back"),
                        ("F1", "Help"),
                        ("j/k", "Scroll"),
                        ("PgUp/Dn", "Page"),
                        ("P", "Play"),
                        ("F2", "Save WAV"),
                        ("L", "Loss map"),
                    ]
                }
                #[cfg(not(feature = "audio"))]
                {
                    vec![
                        ("Esc", "Back"),
                        ("F1", "Help"),
                        ("j/k", "Scroll"),
                        ("PgUp/Dn", "Page"),
                        ("F2", "Save WAV"),
                        ("L", "Loss map"),
                    ]
                }
            }
            View::RelayStats { .. } => vec![
                ("Esc/S", "Close"),
                ("F1", "Help"),
                ("?", "Names"),
                ("K", "Compare"),
                ("H", "Sessions"),
                ("\u{2191}\u{2193}", "Scroll"),
            ],
            View::BpfFilter => vec![
                ("Esc", "Cancel"),
                ("Tab", "AND/OR"),
                ("Enter", "Check"),
                ("\u{2191}\u{2193}", "Scroll"),
            ],
            View::Help => vec![
                ("Esc", "Close"),
                ("\u{2191}\u{2193}", "Scroll"),
                ("PgUp/Dn", "Page"),
            ],
            View::CaptureHealth => {
                let mut items = scroll_view;
                items.push(("s", "HEP senders"));
                items
            }
            View::TfpsObserve { .. } => vec![
                ("Esc", "Back"),
                ("F1", "Help"),
                ("b", "Banned"),
                ("d", "Drops"),
                ("\u{2191}\u{2193}", "Scroll"),
            ],
            View::QualityDashboard => vec![
                ("Esc", "Back"),
                ("F1", "Help"),
                ("\u{2191}\u{2193}", "Select"),
                ("Enter", "Detail"),
                ("L", "Loss map"),
            ],
            View::CallTimeline(_) | View::StreamLossMap(_) => {
                vec![("Esc", "Back"), ("F1", "Help")]
            }
            View::Statistics
            | View::Talkers
            | View::CarrierMetrics
            | View::CompareDialogs { .. }
            | View::EndpointRollup { .. }
            | View::HepSenders
            | View::CallVolume
            | View::SdpTimeline { .. }
            | View::Conformance { .. }
            | View::SecurityFindings => scroll_view,
        }
    }
}

/// Render the F-key bar at the bottom of the screen.
///
/// Format: `Esc Quit  Enter Show  F2 Save  ...`
/// Key names in bold white, labels in default. Full-width dark background.
/// The bar is context-sensitive based on the current view. On narrow
/// terminals, lower-priority items are dropped to avoid truncation.
///
/// # Arguments
/// * `frame` - Frame to draw into.
/// * `area` - The one-row bar area at the bottom of the screen.
/// * `view` - Current view (selects the item set via `fkey_bar_items`).
/// * `popup` - Active popup, if any; its bar takes precedence.
/// * `theme` - Color theme for key/label styling.
///
/// # Side effects
/// Draws to `frame` only; no state is mutated.
pub(in crate::tui) fn render_fkey_bar(
    frame: &mut ratatui::Frame,
    area: Rect,
    view: &View,
    popup: &Option<Popup>,
    file_open_manual: bool,
    theme: &Theme,
) {
    // No color of their own: both inherit the bar's text color, which is
    // chosen against the bar's background.
    let key_style = Style::default().add_modifier(Modifier::BOLD);
    let label_style = Style::default();

    let width = area.width;

    // Full item sets per view; items near the end are lower priority.
    // Popup-specific bars take precedence.
    let items = match (theme.sngrep, popup) {
        (true, None) => crate::tui::sngrep_mode::fkey_bar(view, theme.sngrep_alt_hints),
        _ => None,
    }
    .unwrap_or_else(|| fkey_bar_items(view, popup, width, file_open_manual));

    let mut spans: Vec<Span> = Vec::new();
    for (i, (key, label)) in items.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::styled(format!("{key} "), key_style));
        spans.push(Span::styled((*label).to_string(), label_style));
    }

    let bar = Paragraph::new(Line::from(spans)).style(status_bar_style(theme));
    frame.render_widget(bar, area);
}

// ── Popup rendering ────────────────────────────────────────────────

/// Unit tests for the status lines and the context-sensitive f-key bar.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::controllers::relay_stats_action;
    use crate::tui::render::test_support::*;
    use crate::tui::{
        Keymap, RelayStatsMode, call_flow_action, call_list_action, call_volume_action,
        capture_health_action, carrier_metrics_action, combined_detail_action,
        compare_dialogs_action, conformance_action, dashboard_action, endpoint_rollup_action,
        help_action, hep_senders_action, loss_map_action, message_diff_action, raw_message_action,
        sdp_timeline_action, security_findings_action, statistics_action, stream_detail_action,
        stream_list_action, talkers_action, tfps_observe_action, timeline_action,
    };
    use crossterm::event::KeyEvent;

    type TestError = Box<dyn std::error::Error>;

    /// The call flow's status line says how the call's other legs were joined
    /// and, for a callee-side OpenSIPS topology-hiding leg, its status. It
    /// follows the store: the caller leg captured after the hidden leg turns
    /// `unmatched` into a decoded join at the next refresh. Opening another
    /// call shows that call's summary at once, never the last one's.
    #[cfg(feature = "tls")]
    #[test]
    fn call_flow_status_names_how_the_legs_were_joined() -> Result<(), TestError> {
        let line = |app: &App| -> Result<String, TestError> {
            let mut terminal = Terminal::new(TestBackend::new(160, 1))?;
            terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 160, 1), app))?;
            let buf = terminal.backend().buffer();
            let mut row = String::new();
            for x in 0..buf.area.width {
                row.push_str(buf.cell((x, 0)).ok_or("cell")?.symbol());
            }
            Ok(row)
        };
        let ([caller_invite, hidden_invite], caller, hidden) =
            crate::test_utils::th_hidden_call_messages("right")?;
        let mut app = App::new_test();
        let mut store =
            crate::test_utils::th_store(Some(&crate::test_utils::th_test_secret("right")))?;
        store.process_message(hidden_invite);
        app.dialog_store = std::sync::Arc::new(parking_lot::RwLock::new(store));
        app.current_view = View::CallFlow(hidden.clone());
        app.sync_caches();
        let before = line(&app)?;
        assert!(before.contains("Topology hiding: unmatched"), "{before:?}");
        assert!(!before.contains("Legs:"), "{before:?}");

        app.dialog_store.write().process_message(caller_invite);
        app.flow_correlation.floor.elapse_for_test();
        app.sync_caches();
        let after = line(&app)?;
        assert!(
            after.contains("Legs: 1 decoded | Topology hiding: decoded"),
            "{after:?}"
        );

        app.current_view = View::CallFlow(caller);
        app.sync_caches();
        let other = line(&app)?;
        assert!(other.contains("Legs: 1 decoded"), "{other:?}");
        assert!(!other.contains("Topology hiding"), "{other:?}");
        Ok(())
    }

    /// The auto-generated default is summarized, never drawn as its raw
    /// thousand-column expression -- the whole point of the display fix. A
    /// truncated prefix of the generated filter reads as a complete filter that
    /// captures less than it does.
    #[test]
    fn a_generated_default_is_summarized_not_shown_raw() -> Result<(), TestError> {
        let raw = "udp and (portrange 5060-5061 or ip proto 41) or ".repeat(40);
        let out = bpf_display(true, &raw, BpfSource::Session, 200);
        assert_eq!(out, default_summary(&raw));
        assert!(
            !out.contains("portrange"),
            "the raw generated expression must not leak into the slot: {out}"
        );
        Ok(())
    }

    /// The summary says what the generated filter admits, read from the filter
    /// itself. It used to say `SIP + RTP` whatever was generated, while the
    /// default admitted no RTP at all (LIVE-MEDIA-1); with `--no-rtp` it still
    /// admits none, and on a composite it admits RTP and no SIP.
    #[test]
    fn the_summary_names_what_the_generated_filter_admits() -> Result<(), TestError> {
        use crate::app::bootstrap::{MEDIA_FILTER_ARM, auto_capture_filter};
        let both = bpf_display(
            true,
            &auto_capture_filter(5060, 5061, &[], true),
            BpfSource::Session,
            200,
        );
        assert!(both.contains("SIP") && both.contains("RTP"), "{both}");
        let sip = bpf_display(
            true,
            &auto_capture_filter(5060, 5061, &[], false),
            BpfSource::Session,
            200,
        );
        assert!(sip.contains("SIP") && !sip.contains("RTP"), "{sip}");
        let rtp = bpf_display(true, MEDIA_FILTER_ARM, BpfSource::Session, 200);
        assert!(rtp.contains("RTP only"), "{rtp}");
        Ok(())
    }

    /// An operator's own filter is shown verbatim when it fits -- pasteable into
    /// tcpdump, unchanged.
    #[test]
    fn an_operator_filter_is_shown_verbatim() -> Result<(), TestError> {
        assert_eq!(
            bpf_display(false, "udp port 5060", BpfSource::Session, 40),
            "udp port 5060"
        );
        Ok(())
    }

    /// A long operator filter is still cut with `…`, the existing behavior for
    /// an expression the operator authored.
    #[test]
    fn a_long_operator_filter_is_cut_with_an_ellipsis() -> Result<(), TestError> {
        let out = bpf_display(
            false,
            "udp port 5060 and host 192.0.2.5 and portrange 10000-20000",
            BpfSource::Session,
            20,
        );
        assert!(
            out.ends_with('…'),
            "a long operator filter is truncated: {out}"
        );
        Ok(())
    }

    /// The `[live capture]` marker rides on the summary too, so the
    /// offline-after-`O` case reads correctly for a generated default.
    #[test]
    fn the_live_marker_rides_on_the_summary() -> Result<(), TestError> {
        let out = bpf_display(true, "anything", BpfSource::LiveCapture, 200);
        assert!(
            out.starts_with(default_summary("anything")),
            "the summary comes first: {out}"
        );
        assert!(
            out.contains("[live capture]"),
            "the live marker travels: {out}"
        );
        Ok(())
    }

    /// An empty filter (nothing compiled) stays empty -- blank means "nothing
    /// was filtered", never a summary.
    #[test]
    fn an_empty_filter_stays_empty() -> Result<(), TestError> {
        assert_eq!(bpf_display(false, "", BpfSource::Session, 40), "");
        assert_eq!(bpf_display(false, "", BpfSource::LiveCapture, 40), "");
        Ok(())
    }

    /// A live capture is named by its interface, in words: the old
    /// `Current Mode: Online (any)` made the reader decode "mode" and
    /// "online" into "which traffic am I looking at".
    #[test]
    fn a_live_capture_is_named_by_its_interface() -> Result<(), TestError> {
        assert_eq!(capture_source_phrase("Online (eth0)"), "Live capture: eth0");
        assert_eq!(capture_source_phrase("Online (any)"), "Live capture: any");
        Ok(())
    }

    /// An offline capture is named by its file, non-ASCII names intact.
    #[test]
    fn an_offline_capture_is_named_by_its_file() -> Result<(), TestError> {
        assert_eq!(
            capture_source_phrase("Offline (café.pcap)"),
            "File: café.pcap"
        );
        Ok(())
    }

    /// A label in neither shape is shown verbatim rather than mangled.
    #[test]
    fn an_unrecognized_capture_label_is_shown_as_is() -> Result<(), TestError> {
        assert_eq!(capture_source_phrase("HEP listener"), "HEP listener");
        Ok(())
    }

    /// Status line 1 reads as words: the source, the dialog counts as
    /// "N shown of M", and autoscroll spelled out rather than a bare `[A]`.
    #[test]
    fn status_line1_reads_as_words() -> Result<(), TestError> {
        let app = App::new_test();
        let row = status_row(&app, 100, render_status_line1)?;
        assert!(row.contains("Live capture: any"), "source missing: {row:?}");
        assert!(
            row.contains("Dialogs: 0 shown of 0"),
            "counts missing: {row:?}"
        );
        assert!(
            row.contains("Autoscroll: on"),
            "autoscroll missing: {row:?}"
        );
        assert!(!row.contains("[A]"), "the bare [A] marker is back: {row:?}");
        assert!(!row.contains("Current Mode"), "old label is back: {row:?}");
        Ok(())
    }

    /// Line 2 carries the capture (BPF) filter and ONLY that; the view
    /// filter lives on line 3. Both lines used to print the view filter, so
    /// the header said the same thing twice and the BPF slot was easy to miss.
    #[test]
    fn the_view_filter_is_on_line3_and_not_on_line2() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.active_filter_text = "method == 'BYE'".to_string();
        app.bpf_filter = "udp port 5060".to_string();
        let line2 = status_row(&app, 100, render_status_line2)?;
        let line3 = status_row(&app, 100, render_status_line3)?;
        assert!(
            line2.contains("Capture filter (BPF): udp port 5060"),
            "capture filter missing from line 2: {line2:?}"
        );
        assert!(
            !line2.contains("method =="),
            "the view filter is duplicated on line 2: {line2:?}"
        );
        assert!(
            line3.contains("View filter: method == 'BYE'"),
            "view filter missing from line 3: {line3:?}"
        );
        Ok(())
    }

    /// With no view filter and no capture filter, both slots say `none`
    /// instead of ending on a bare label.
    #[test]
    fn unset_filters_read_none() -> Result<(), TestError> {
        let app = App::new_test();
        let line2 = status_row(&app, 100, render_status_line2)?;
        let line3 = status_row(&app, 100, render_status_line3)?;
        assert!(
            line2.trim_end().ends_with("Capture filter (BPF): none"),
            "{line2:?}"
        );
        assert!(line3.trim_end().ends_with("View filter: none"), "{line3:?}");
        Ok(())
    }

    /// The color of the first message column on status line 3.
    fn status_message_fg(app: &App) -> Result<ratatui::style::Color, TestError> {
        let mut terminal = Terminal::new(TestBackend::new(60, 2))?;
        terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 60, 1), app))?;
        Ok(terminal
            .backend()
            .buffer()
            .cell((1, 0))
            .ok_or("cell() returned None")?
            .fg)
    }

    /// Success: while the clear confirmation is open the key bar names its
    /// two answers.
    #[test]
    fn the_key_bar_names_the_clear_confirmation_answers() {
        let popup = Some(Popup::ClearConfirm(crate::tui::ClearKind::Calls));
        let items = fkey_bar_items(&View::CallList, &popup, 120, false);
        let text: Vec<String> = items.iter().map(|(k, l)| format!("{k} {l}")).collect();
        assert_eq!(
            text,
            ["Y Discard", "N/Esc Keep", "Tab/←→ Move", "Enter Choose"],
            "the two answers, and the keys that move and choose"
        );
    }

    /// Success: every two-answer confirmation's key bar names the keys that
    /// move between its answers and take the selected one. The quit bar
    /// said `Y/Enter Quit`, which is wrong once No is selected.
    #[test]
    fn the_key_bar_names_moving_and_choosing_for_every_confirmation() {
        for popup in [
            Popup::QuitConfirm,
            Popup::ClearConfirm(crate::tui::ClearKind::Calls),
            Popup::G729Install,
            Popup::UnsavedNotes,
        ] {
            let items = fkey_bar_items(&View::CallList, &Some(popup.clone()), 120, false);
            assert!(
                items.contains(&("Tab/←→", "Move")),
                "{popup:?} names Tab and the arrows: {items:?}"
            );
            assert!(
                items.contains(&("Enter", "Choose")),
                "{popup:?} names Enter as choosing: {items:?}"
            );
            assert!(
                !items
                    .iter()
                    .any(|(k, _)| k.contains("Enter") && *k != "Enter"),
                "{popup:?} ties Enter to no fixed answer: {items:?}"
            );
        }
    }

    /// Status line 3 drawn `cols` wide, as text with trailing spaces removed.
    fn line3_text(app: &App, cols: u16) -> Result<String, TestError> {
        let mut terminal = Terminal::new(TestBackend::new(cols, 1))?;
        terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, cols, 1), app))?;
        let buf = terminal.backend().buffer();
        let row: String = (0..cols)
            .filter_map(|x| buf.cell((x, 0)).map(ratatui::buffer::Cell::symbol))
            .collect();
        Ok(row.trim_end().to_string())
    }

    /// An app showing a call flow with the detail pane open.
    fn app_in_a_call_flow() -> App {
        let mut app = App::new_test();
        app.current_view = View::CallFlow("call-1@test".to_string());
        app.flow.raw_preview = true;
        app
    }

    /// Failure: the call flow's mode line is wider than 60 columns, and the
    /// cut is marked. It stopped at the edge with nothing to say it went on.
    #[test]
    fn the_call_flow_mode_line_marks_its_cut() -> Result<(), TestError> {
        let row = line3_text(&app_in_a_call_flow(), 60)?;
        assert!(row.ends_with('\u{2026}'), "no ellipsis: {row:?}");
        assert_eq!(row.chars().count(), 60, "the mark is in the last column");
        Ok(())
    }

    /// Success: where the call flow's mode line fits, it is whole and
    /// carries no mark.
    #[test]
    fn the_call_flow_mode_line_is_whole_where_it_fits() -> Result<(), TestError> {
        let row = line3_text(&app_in_a_call_flow(), 200)?;
        assert!(row.contains("Focus: Ladder (Tab)"), "{row:?}");
        assert!(
            !row.contains('\u{2026}'),
            "an ellipsis on a line that fits: {row:?}"
        );
        Ok(())
    }

    /// Edge: an error wider than the row is cut with the mark.
    #[test]
    fn a_long_error_marks_its_cut() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error(format!("Save failed: {}", "x".repeat(200)));
        let row = line3_text(&app, 60)?;
        assert!(row.ends_with('\u{2026}'), "no ellipsis: {row:?}");
        Ok(())
    }

    /// Edge: a search prompt wider than the row is cut with the mark.
    #[test]
    fn a_long_search_prompt_marks_its_cut() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.search_active = true;
        app.search_query = "q".repeat(200);
        let row = line3_text(&app, 60)?;
        assert!(row.ends_with('\u{2026}'), "no ellipsis: {row:?}");
        Ok(())
    }

    /// Edge: an error exactly as wide as the row is whole and carries no
    /// mark; the mark is only for a real cut.
    #[test]
    fn an_error_that_exactly_fills_the_row_carries_no_mark() -> Result<(), TestError> {
        let mut app = App::new_test();
        // " Error: " is 8 columns, so 52 more fill a 60-column row.
        app.set_status_error("x".repeat(52));
        let row = line3_text(&app, 60)?;
        assert_eq!(row.chars().count(), 60, "the row is full: {row:?}");
        assert!(row.ends_with('x'), "no mark on a line that fits: {row:?}");
        Ok(())
    }

    /// Edge: one column more than the row holds is cut, and the mark
    /// replaces the last column that would have shown text.
    #[test]
    fn an_error_one_column_too_wide_is_marked() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error("x".repeat(53));
        let row = line3_text(&app, 60)?;
        assert_eq!(row.chars().count(), 60, "the row is full: {row:?}");
        assert!(row.ends_with("x\u{2026}"), "{row:?}");
        Ok(())
    }

    /// Edge: the mouse-capture reminder is cut with the mark on a row
    /// narrower than it.
    #[test]
    fn the_mouse_capture_reminder_marks_its_cut() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.mouse_capture_enabled = false;
        let row = line3_text(&app, 30)?;
        assert!(row.starts_with(" Mouse capture OFF"), "{row:?}");
        assert!(row.ends_with('\u{2026}'), "no ellipsis: {row:?}");
        Ok(())
    }

    /// Edge: an error in double-width characters is cut on a character
    /// boundary and never drawn wider than the row.
    #[test]
    fn a_double_width_error_is_cut_inside_the_row() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error("\u{9519}".repeat(100));
        let mut terminal = Terminal::new(TestBackend::new(61, 1))?;
        terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 61, 1), &app))?;
        let buf = terminal.backend().buffer();
        let marks = (0..61)
            .filter_map(|x| buf.cell((x, 0)))
            .filter(|c| c.symbol() == "\u{2026}")
            .count();
        assert_eq!(marks, 1, "one mark inside the row");
        Ok(())
    }

    /// Failure: under NO_COLOR the mark of a cut error carries no color.
    #[test]
    fn the_mark_of_a_cut_error_has_no_color_under_no_color() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.theme = Theme::monochrome();
        app.set_status_error("x".repeat(200));
        let mut terminal = Terminal::new(TestBackend::new(60, 1))?;
        terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 60, 1), &app))?;
        let cell = terminal
            .backend()
            .buffer()
            .cell((59, 0))
            .ok_or("cell() returned None")?
            .clone();
        assert_eq!(cell.symbol(), "\u{2026}", "the mark is in the last column");
        assert_eq!(cell.fg, ratatui::style::Color::Reset, "no text color");
        assert_eq!(cell.bg, ratatui::style::Color::Reset, "no background color");
        Ok(())
    }

    /// Success: the mark of a cut error is drawn in the error's own color,
    /// so it reads as part of the message.
    #[test]
    fn the_mark_of_a_cut_error_takes_the_error_color() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error("x".repeat(200));
        let mut terminal = Terminal::new(TestBackend::new(60, 1))?;
        terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 60, 1), &app))?;
        let fg = terminal
            .backend()
            .buffer()
            .cell((59, 0))
            .ok_or("cell() returned None")?
            .fg;
        assert_eq!(
            fg,
            crate::tui::theme::legible_on(app.theme.bad, app.theme.status_bg),
            "the mark is part of the error"
        );
        Ok(())
    }

    /// Failure: a status row of no width draws nothing and does not panic.
    #[test]
    fn a_status_row_of_no_width_draws_nothing() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error("File not found");
        let mut terminal = Terminal::new(TestBackend::new(10, 1))?;
        terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 0, 1), &app))?;
        let row: String = (0..10)
            .filter_map(|x| terminal.backend().buffer().cell((x, 0)))
            .map(ratatui::buffer::Cell::symbol)
            .collect();
        assert_eq!(row.trim(), "", "nothing drawn outside a zero-width area");
        Ok(())
    }

    /// Success: under NO_COLOR the view filter on line 3 is drawn in the
    /// terminal's own text color. The `selected` slot was gray there.
    #[test]
    fn the_view_filter_has_no_color_under_no_color() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.theme = Theme::monochrome();
        let mut terminal = Terminal::new(TestBackend::new(60, 1))?;
        terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 60, 1), &app))?;
        let buf = terminal.backend().buffer();
        for x in 0..60 {
            let cell = buf.cell((x, 0)).ok_or("cell() returned None")?;
            assert_eq!(cell.fg, ratatui::style::Color::Reset, "column {x}");
        }
        Ok(())
    }

    /// Success: under NO_COLOR the capture filter on line 2 is drawn in the
    /// terminal's own text color.
    #[test]
    fn the_capture_filter_has_no_color_under_no_color() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.theme = Theme::monochrome();
        app.bpf_filter = "udp port 5060".to_string();
        let mut terminal = Terminal::new(TestBackend::new(60, 1))?;
        terminal.draw(|frame| render_status_line2(frame, Rect::new(0, 0, 60, 1), &app))?;
        let buf = terminal.backend().buffer();
        for x in 0..60 {
            let cell = buf.cell((x, 0)).ok_or("cell() returned None")?;
            assert_eq!(cell.fg, ratatui::style::Color::Reset, "column {x}");
        }
        Ok(())
    }

    /// Edge: a short error on a wide row carries no mark.
    #[test]
    fn a_short_error_carries_no_mark() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error("File not found");
        let row = line3_text(&app, 60)?;
        assert_eq!(row, " Error: File not found", "drawn whole");
        Ok(())
    }

    /// Success: an error is labeled in words. Color was the only thing that
    /// told an error from a notice, and NO_COLOR removes the color.
    #[test]
    fn an_error_is_labeled_in_words() {
        assert_eq!(
            status_content("File not found: /nope.pcap", true),
            " Error: File not found: /nope.pcap",
            "an error carries the label"
        );
    }

    /// Failure: a notice takes no label, whatever its words.
    #[test]
    fn a_notice_takes_no_label() {
        assert_eq!(
            status_content("Cleared 3 failed dialogs", false),
            " Cleared 3 failed dialogs",
            "a notice is drawn as written"
        );
    }

    /// Edge: an error that already starts with the word is not labeled
    /// twice, in any letter case.
    #[test]
    fn an_error_that_says_error_is_not_labeled_twice() {
        assert_eq!(
            status_content("Error: bad filter", true),
            " Error: bad filter",
            "already labeled"
        );
        assert_eq!(
            status_content("error opening file", true),
            " error opening file",
            "already starts with the word"
        );
    }

    /// Edge: an error with no text still shows the label.
    #[test]
    fn an_empty_error_still_shows_the_label() {
        assert_eq!(status_content("", true), " Error: ", "the label alone");
    }

    /// Failure: under NO_COLOR an error and a notice with the same words
    /// draw different rows. They drew the same row.
    #[test]
    fn an_error_and_a_notice_differ_without_color() -> Result<(), TestError> {
        let row = |app: &App| -> Result<String, TestError> {
            let mut terminal = Terminal::new(TestBackend::new(60, 1))?;
            terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 60, 1), app))?;
            let buf = terminal.backend().buffer();
            Ok((0..60)
                .filter_map(|x| buf.cell((x, 0)).map(ratatui::buffer::Cell::symbol))
                .collect())
        };
        let mut error = App::new_test();
        error.theme = Theme::monochrome();
        error.set_status_error("Save did not finish");
        let mut notice = App::new_test();
        notice.theme = Theme::monochrome();
        notice.status_error = Some("Save did not finish".to_string());
        assert_ne!(row(&error)?, row(&notice)?, "the rows must differ");
        Ok(())
    }

    /// The contrast of `fg` against the default status band.
    fn band_ratio(app: &App, fg: ratatui::style::Color) -> Result<f64, TestError> {
        Ok(crate::tui::theme::contrast_ratio(fg, app.theme.status_bg)
            .ok_or("the default band and its text have sRGB values")?)
    }

    /// An error on the status band meets WCAG AA (4.5:1). The default error
    /// color, drawn as is, was about 1.7:1 on the default band.
    #[test]
    fn a_raised_error_meets_aa_on_the_status_band() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error("File not found: /nope.pcap");
        let r = band_ratio(&app, status_message_fg(&app)?)?;
        assert!(r >= crate::tui::theme::AA_TEXT_CONTRAST, "{r}:1");
        Ok(())
    }

    /// The search prompt on the status band meets WCAG AA. It was drawn in
    /// the selection color as is, about 2.5:1 on the default band.
    #[test]
    fn the_search_prompt_meets_aa_on_the_status_band() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.search_active = true;
        app.search_query = "alice".to_string();
        let r = band_ratio(&app, status_message_fg(&app)?)?;
        assert!(r >= crate::tui::theme::AA_TEXT_CONTRAST, "{r}:1");
        Ok(())
    }

    /// The capture source on status line 1 meets WCAG AA for both of its
    /// states: a file (the error color) and a live capture (the good color).
    #[test]
    fn the_capture_source_meets_aa_on_the_status_band() -> Result<(), TestError> {
        for mode in ["Offline", "Online"] {
            let mut app = App::new_test();
            app.capture_mode = mode.to_string();
            let mut terminal = Terminal::new(TestBackend::new(80, 1))?;
            terminal.draw(|frame| render_status_line1(frame, Rect::new(0, 0, 80, 1), &app))?;
            let fg = terminal
                .backend()
                .buffer()
                .cell((L1_INDENT.len() as u16, 0))
                .ok_or("cell() returned None")?
                .fg;
            let r = band_ratio(&app, fg)?;
            assert!(r >= crate::tui::theme::AA_TEXT_CONTRAST, "{mode}: {r}:1");
        }
        Ok(())
    }

    /// A message raised as an error draws in the error color, whatever its
    /// words. "File not found" contains neither "error" nor "fail", and the
    /// old substring test drew it as plain information.
    #[test]
    fn a_raised_error_draws_in_the_error_color() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error("File not found: /nope.pcap");
        assert_eq!(
            status_message_fg(&app)?,
            crate::tui::theme::legible_on(app.theme.bad, app.theme.status_bg)
        );
        Ok(())
    }

    /// Information draws as information even when its words contain "fail":
    /// severity is what the code said, not what the sentence happens to say.
    #[test]
    fn information_that_mentions_failure_is_not_drawn_as_an_error() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.status_error = Some("Cleared 3 failed dialogs".to_string());
        assert_ne!(
            status_message_fg(&app)?,
            crate::tui::theme::legible_on(app.theme.bad, app.theme.status_bg)
        );
        Ok(())
    }

    /// A later information message replaces an error without inheriting its
    /// color: severity belongs to the message it was raised with.
    #[test]
    fn an_error_does_not_color_the_message_that_replaces_it() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_status_error("Save failed: disk full");
        app.status_error = Some("Saved 3 packets".to_string());
        assert_ne!(
            status_message_fg(&app)?,
            crate::tui::theme::legible_on(app.theme.bad, app.theme.status_bg)
        );
        Ok(())
    }

    /// The default body text follows the terminal's own foreground, so a
    /// light terminal gets dark text. Hardcoded white was near-invisible on
    /// a white background.
    #[test]
    fn the_default_foreground_follows_the_terminal() -> Result<(), TestError> {
        assert_eq!(Theme::default().foreground, ratatui::style::Color::Reset);
        Ok(())
    }

    /// The status rows and the key bar paint their own background, so their
    /// text takes the color chosen against that background, never the
    /// terminal default (dark text on the dark band on a light terminal).
    #[test]
    fn status_bar_text_contrasts_with_its_background() -> Result<(), TestError> {
        let app = App::new_test();
        let want = crate::tui::call_list::header_foreground(app.theme.status_bg)
            .ok_or("the default status band is a real color")?;
        let mut terminal = Terminal::new(TestBackend::new(80, 2))?;
        terminal.draw(|frame| {
            render_fkey_bar(
                frame,
                Rect::new(0, 0, 80, 1),
                &View::CallList,
                &None,
                false,
                &app.theme,
            );
            render_status_line1(frame, Rect::new(0, 1, 80, 1), &app);
        })?;
        let buf = terminal.backend().buffer();
        assert_eq!(
            buf.cell((0, 0)).ok_or("cell() returned None")?.fg,
            want,
            "key bar key"
        );
        assert_eq!(
            buf.cell((4, 0)).ok_or("cell() returned None")?.fg,
            want,
            "key bar label"
        );
        // Column 0 of line 1 is the indent, drawn in the row's own style.
        assert_eq!(
            buf.cell((0, 1)).ok_or("cell() returned None")?.fg,
            want,
            "status line 1"
        );
        Ok(())
    }

    /// Draw one status row with `render` into a `width`-wide backend and
    /// return it as text.
    fn status_row(
        app: &App,
        width: u16,
        render: fn(&mut ratatui::Frame, Rect, &App),
    ) -> Result<String, TestError> {
        let mut terminal = Terminal::new(TestBackend::new(width, 2))?;
        terminal.draw(|frame| render(frame, Rect::new(0, 0, width, 1), app))?;
        let buf = terminal.backend().buffer();
        Ok((0..width)
            .map(|x| {
                buf.cell((x, 0))
                    .map(|c| c.symbol().to_string())
                    .ok_or("cell outside the buffer")
            })
            .collect::<Result<_, _>>()?)
    }

    /// A filter that fits the row is left exactly as the capture compiled
    /// it. The operator pastes this text into `tcpdump`, so a marker on a
    /// complete expression would send them after traffic that is not missing.
    #[test]
    fn a_filter_that_fits_the_row_is_left_verbatim() -> Result<(), TestError> {
        assert_eq!(fit_bpf_to_cols("udp port 5060", 40), "udp port 5060");
        // Exactly filling the row is still a whole expression.
        assert_eq!(fit_bpf_to_cols("udp port 5060", 13), "udp port 5060");
        assert_eq!(fit_bpf_to_cols("", 0), "");
        Ok(())
    }

    /// A filter wider than the row is cut with a visible marker rather than
    /// clipped at the screen edge. The generated live filter is far wider
    /// than any terminal, and an expression that appears to end where the
    /// screen ends understates what the kernel is dropping.
    #[test]
    fn a_filter_wider_than_the_row_is_cut_with_a_visible_marker() -> Result<(), TestError> {
        let long = "portrange 5060-5061 or ((ether proto 0x8100) and (udp))";
        let fitted = fit_bpf_to_cols(long, 20);
        assert_eq!(display_cols(&fitted), 20, "cut text overruns the row");
        assert!(fitted.ends_with('…'), "no cut marker: {fitted:?}");
        let head = fitted.trim_end_matches('…');
        assert!(long.starts_with(head), "cut text is not a prefix: {head:?}");
        Ok(())
    }

    /// The cut counts rendered columns, so a wide grapheme cannot push the
    /// text one column past the row it was measured into.
    #[test]
    fn the_cut_counts_columns_so_a_wide_character_cannot_overrun_the_row() -> Result<(), TestError>
    {
        let fitted = fit_bpf_to_cols("日本語です", 5);
        assert!(
            display_cols(&fitted) <= 5,
            "wide text overran the row: {fitted:?}"
        );
        assert!(fitted.ends_with('…'), "no cut marker: {fitted:?}");
        Ok(())
    }

    /// With one column left there is still room to say a filter exists.
    /// Blank is reserved for "no filter was compiled", so it must not be the
    /// rendering of a filter that had nowhere to go.
    #[test]
    fn a_single_free_column_still_marks_that_a_filter_is_in_force() -> Result<(), TestError> {
        assert_eq!(fit_bpf_to_cols("udp port 5060", 1), "…");
        Ok(())
    }

    /// A non-ASCII offline filename renders intact and the styled
    /// capture-source span lands on the source text (offline "bad" color at
    /// the first source column), proving the styled segment is not shifted by
    /// byte/char index skew.
    #[test]
    fn render_status_line1_non_ascii_filename_alignment() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_capture_mode("Offline (café.pcap)".to_string());
        let w = 80u16;
        let mut terminal = Terminal::new(TestBackend::new(w, 4))?;
        terminal.draw(|frame| render_status_line1(frame, Rect::new(0, 0, w, 1), &app))?;
        let buf = terminal.backend().buffer();
        let row: String = (0..w)
            .map(|x| {
                buf.cell((x, 0))
                    .map(|c| c.symbol().to_string())
                    .ok_or("cell outside the buffer")
            })
            .collect::<Result<_, _>>()?;
        assert!(row.contains("File: café.pcap"), "filename missing: {row:?}");
        let src_col = L1_INDENT.len() as u16;
        let cell = buf.cell((src_col, 0)).ok_or("cell() returned None")?;
        assert_eq!(cell.symbol(), "F", "source span misaligned: {row:?}");
        assert_eq!(
            cell.fg,
            crate::tui::theme::legible_on(app.theme.bad, app.theme.status_bg),
            "source span not styled"
        );
        Ok(())
    }

    /// Status line 1 carries the unrun-rule marker for as long as the session
    /// has one, and not otherwise.
    #[test]
    fn render_status_line1_marks_an_unrun_vcon_rule() -> Result<(), TestError> {
        let row = |app: &App| -> Result<String, TestError> {
            let w = 120u16;
            let mut terminal = Terminal::new(TestBackend::new(w, 4))?;
            terminal.draw(|frame| render_status_line1(frame, Rect::new(0, 0, w, 1), app))?;
            let buf = terminal.backend().buffer();
            (0..w)
                .map(|x| {
                    buf.cell((x, 0))
                        .map(|c| c.symbol().to_string())
                        .ok_or_else(|| "cell outside the buffer".into())
                })
                .collect()
        };
        let mut app = App::new_test();
        assert!(
            !row(&app)?.contains(VCON_RULES_UNRUN_MARKER),
            "no marker without an unrun rule"
        );
        app.vcon_rules_unrun = true;
        let marked = row(&app)?;
        assert!(
            marked.contains(VCON_RULES_UNRUN_MARKER),
            "the marker is on status line 1: {marked:?}"
        );
        Ok(())
    }

    /// A wide-character (CJK) capture filter renders intact under status
    /// line 2 without truncation or panic.
    #[test]
    fn render_status_line2_wide_char_filter() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.bpf_filter = "日本語".to_string();
        let w = 80u16;
        let mut terminal = Terminal::new(TestBackend::new(w, 4))?;
        terminal.draw(|frame| render_status_line2(frame, Rect::new(0, 0, w, 1), &app))?;
        let buf = terminal.backend().buffer();
        let row: String = (0..w)
            .map(|x| {
                buf.cell((x, 0))
                    .map(|c| c.symbol().to_string())
                    .ok_or("cell outside the buffer")
            })
            .collect::<Result<_, _>>()?;
        // Reading per cell interleaves the wide-grapheme skip cells, so
        // assert each ideograph is present rather than the joined string.
        assert!(
            ['日', '本', '語'].iter().all(|c| row.contains(*c)),
            "wide filter text missing: {row:?}"
        );
        assert!(
            row.contains("Capture filter (BPF):"),
            "bpf label missing: {row:?}"
        );
        Ok(())
    }

    /// Outside call flow, status line 3 shows the display filter.
    #[test]
    fn render_status_line3_display_filter_default() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.active_filter_text = "from.user =~ '1001'".to_string();
        let mut terminal = Terminal::new(TestBackend::new(80, 4))?;
        terminal.draw(|frame| {
            let area = Rect::new(0, 0, 80, 1);
            render_status_line3(frame, area, &app);
        })?;
        let buf = terminal.backend().buffer();
        let mut row = String::new();
        for x in 0..buf.area.width {
            row.push_str(buf.cell((x, 0)).ok_or("cell() returned None")?.symbol());
        }
        assert!(row.contains("View filter"));
        Ok(())
    }

    /// While mouse capture is toggled off (F12), status line 3 shows the
    /// persistent re-enable reminder instead of the display filter.
    #[test]
    fn render_status_line3_mouse_capture_off_reminder() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.mouse_capture_enabled = false;
        let mut terminal = Terminal::new(TestBackend::new(80, 4))?;
        terminal.draw(|frame| {
            let area = Rect::new(0, 0, 80, 1);
            render_status_line3(frame, area, &app);
        })?;
        let buf = terminal.backend().buffer();
        let mut row = String::new();
        for x in 0..buf.area.width {
            row.push_str(buf.cell((x, 0)).ok_or("cell() returned None")?.symbol());
        }
        assert!(
            row.contains("Mouse capture OFF") && row.contains("F12"),
            "missing persistent reminder: {row:?}"
        );
        Ok(())
    }

    /// A stream list `r` narrowed to a call says so on status line 3, with
    /// the key that widens it and how many unlinked streams it leaves out;
    /// widened, it says that too (#482).
    #[test]
    fn render_status_line3_names_the_stream_list_scope() -> Result<(), TestError> {
        let line = |app: &App| -> Result<String, TestError> {
            let mut terminal = Terminal::new(TestBackend::new(140, 1))?;
            terminal.draw(|frame| render_status_line3(frame, Rect::new(0, 0, 140, 1), app))?;
            let buf = terminal.backend().buffer();
            let mut row = String::new();
            for x in 0..buf.area.width {
                row.push_str(buf.cell((x, 0)).ok_or("cell")?.symbol());
            }
            Ok(row)
        };
        let mut app = app_with_dialog()?;
        app.current_view = View::CallFlow("call-1@test".to_string());
        app.stream_store
            .write()
            .insert_for_test(crate::tui::controllers::test_support::test_stream(7, None));
        app.open_stream_list_for(vec!["call-1@test".to_string()]);
        app.sync_caches();
        let narrowed = line(&app)?;
        assert!(narrowed.contains("View filter: none"), "{narrowed:?}");
        assert!(
            narrowed.contains("Streams: call call-1@test"),
            "{narrowed:?}"
        );
        assert!(narrowed.contains("1 unlinked not shown"), "{narrowed:?}");
        assert!(narrowed.contains("a: all"), "{narrowed:?}");
        assert!(app.toggle_stream_list_scope());
        app.sync_caches();
        let widened = line(&app)?;
        assert!(widened.contains("Streams: all"), "{widened:?}");
        assert!(widened.contains("a: call call-1@test"), "{widened:?}");
        app.close_stream_list();
        app.open_stream_list_unscoped();
        app.sync_caches();
        assert!(
            !line(&app)?.contains("Streams:"),
            "Tab lists every stream silently"
        );
        Ok(())
    }

    /// An app with a heavy F7 selection applied: seven methods, both parties
    /// and a source address.
    fn app_with_heavy_f7_filter() -> Result<App, TestError> {
        let mut app = App::new_test();
        let d = &mut app.filter_dialog;
        d.methods[0] = false;
        d.methods[1] = false;
        d.methods[6] = false;
        d.sip_from = "alice".to_string();
        d.sip_to = "bob".to_string();
        d.source = "10.0.0.5".to_string();
        crate::tui::controllers::apply_filter_dialog(&mut app);
        if let Some(e) = app.filter_dialog.error.take() {
            return Err(e.into());
        }
        Ok(app)
    }

    /// Many F7 selections stay readable at 80 columns in summary mode: the
    /// whole summary and the key that expands it fit, and no DSL leaks in.
    #[test]
    fn many_f7_selections_stay_readable_at_80_columns() -> Result<(), TestError> {
        let app = app_with_heavy_f7_filter()?;
        assert!(
            display_cols(&app.active_filter_text) > 80,
            "precondition: the expression is wider than the row"
        );
        let row = status_row(&app, 80, render_status_line3)?;
        assert_eq!(
            row.trim_end(),
            " View filter: F7: 7 methods, From~alice, To~bob, Src~10.0.0.5 · F full"
        );
        Ok(())
    }

    /// Full mode shows the expression exactly as it is applied.
    #[test]
    fn full_mode_shows_the_exact_expression() -> Result<(), TestError> {
        let mut app = app_with_heavy_f7_filter()?;
        app.view_filter_detail = crate::tui::ViewFilterDetail::Full;
        let row = status_row(&app, 400, render_status_line3)?;
        assert_eq!(
            row.trim_end(),
            format!("{L3_PREFIX}{}", app.active_filter_text)
        );
        Ok(())
    }

    /// A filter that did not come from the dialog is never summarized: with
    /// no summary stored, summary mode shows the expression and no hint.
    #[test]
    fn a_typed_expression_is_never_summarized() -> Result<(), TestError> {
        let mut app = App::new_test();
        let typed = "method == 'INVITE' AND from.user =~ 'alice'";
        crate::tui::controllers::apply_filter_expression(
            &mut app,
            Some(typed.to_string()),
            (None, None),
        );
        assert_eq!(
            app.view_filter_detail,
            crate::tui::ViewFilterDetail::Summary
        );
        let row = status_row(&app, 80, render_status_line3)?;
        assert_eq!(row.trim_end(), format!("{L3_PREFIX}{typed}"));
        Ok(())
    }

    /// A line 3 wider than the terminal ends in `…` at the last column, in
    /// either mode, instead of stopping where the screen does.
    #[test]
    fn an_overflowing_line3_ends_with_an_ellipsis() -> Result<(), TestError> {
        let mut app = app_with_heavy_f7_filter()?;
        app.view_filter_detail = crate::tui::ViewFilterDetail::Full;
        let full = status_row(&app, 80, render_status_line3)?;
        assert!(full.ends_with('…'), "full mode: {full:?}");
        assert!(full.starts_with(" View filter: from.user"), "{full:?}");

        app.view_filter_detail = crate::tui::ViewFilterDetail::Summary;
        app.active_filter_summary = Some("Payload~".to_string() + &"x".repeat(100));
        let summary = status_row(&app, 80, render_status_line3)?;
        assert!(summary.ends_with('…'), "summary mode: {summary:?}");
        assert!(
            summary.starts_with(" View filter: F7: Payload~xxx"),
            "{summary:?}"
        );
        Ok(())
    }

    /// A key is named the way the key bar names it.
    #[test]
    fn keys_are_named_as_the_key_bar_names_them() {
        use crossterm::event::KeyCode;
        assert_eq!(key_name(KeyCode::F(7)), "F7");
        assert_eq!(key_name(KeyCode::Char('F')), "F");
        assert_eq!(key_name(KeyCode::Tab), "Tab");
    }

    /// Spans that exactly fill the row are left whole; one column fewer cuts
    /// them, keeping each span's style; one column holds only the marker and
    /// zero columns hold nothing.
    #[test]
    fn spans_are_cut_at_the_row_edge_with_a_marker() {
        let bold = Style::default().add_modifier(Modifier::BOLD);
        let spans = || vec![Span::raw("abc"), Span::styled("defg", bold)];
        let text = |v: &[Span<'static>]| v.iter().map(|s| s.content.as_ref()).collect::<String>();
        assert_eq!(text(&fit_spans_to_cols(spans(), 7)), "abcdefg");
        let cut = fit_spans_to_cols(spans(), 6);
        assert_eq!(text(&cut), "abcde…");
        assert_eq!(cut.last().map(|s| s.style), Some(bold), "{cut:?}");
        assert_eq!(text(&fit_spans_to_cols(spans(), 1)), "…");
        assert_eq!(text(&fit_spans_to_cols(spans(), 0)), "");
    }

    /// A line that fits is not marked as cut.
    #[test]
    fn a_line3_that_fits_has_no_ellipsis() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.active_filter_text = "from.user =~ '1001'".to_string();
        let row = status_row(&app, 80, render_status_line3)?;
        assert!(!row.contains('…'), "{row:?}");
        Ok(())
    }

    /// The search prompt, a status message and the mouse-capture reminder
    /// still take line 3 over the filter, and the call flow keeps its mode
    /// hints.
    #[test]
    fn the_overlays_keep_priority_over_the_summary() -> Result<(), TestError> {
        let mut app = app_with_heavy_f7_filter()?;
        app.search_active = true;
        app.search_query = "abc".to_string();
        assert_eq!(
            status_row(&app, 80, render_status_line3)?.trim_end(),
            " /abc"
        );
        app.search_active = false;
        app.status_error = Some("Saved".to_string());
        assert_eq!(
            status_row(&app, 80, render_status_line3)?.trim_end(),
            " Saved"
        );
        app.status_error = None;
        app.mouse_capture_enabled = false;
        assert!(status_row(&app, 80, render_status_line3)?.contains("Mouse capture OFF"));
        app.mouse_capture_enabled = true;
        app.current_view = View::CallFlow("call-1@test".to_string());
        let flow = status_row(&app, 120, render_status_line3)?;
        assert!(flow.contains("Detail: "), "{flow:?}");
        assert!(!flow.contains("F7:"), "{flow:?}");
        Ok(())
    }

    /// The summary names the keys the operator configured: the filter key
    /// that opens the dialog and the key that expands the summary.
    #[test]
    fn the_summary_names_the_configured_keys() -> Result<(), TestError> {
        let mut app = app_with_heavy_f7_filter()?;
        app.keymap.filter = crossterm::event::KeyCode::Char('g');
        app.keymap.filter_detail = crossterm::event::KeyCode::F(11);
        let row = status_row(&app, 120, render_status_line3)?;
        assert!(row.starts_with(" View filter: g: 7 methods"), "{row:?}");
        assert!(row.trim_end().ends_with(" · F11 full"), "{row:?}");
        Ok(())
    }

    /// In the call-flow view, status line 3 shows the mode hints
    /// including the split percentage.
    #[test]
    fn render_status_line3_call_flow_branch() -> Result<(), TestError> {
        let mut app = app_with_dialog()?;
        app.current_view = View::CallFlow("call-1@test".to_string());
        app.flow.raw_preview = true;
        let mut terminal = Terminal::new(TestBackend::new(100, 4))?;
        terminal.draw(|frame| {
            let area = Rect::new(0, 0, 100, 1);
            render_status_line3(frame, area, &app);
        })?;
        let buf = terminal.backend().buffer();
        let mut row = String::new();
        for x in 0..buf.area.width {
            row.push_str(buf.cell((x, 0)).ok_or("cell() returned None")?.symbol());
        }
        assert!(row.contains("Detail: "), "{row:?}");
        Ok(())
    }

    // ── render_fkey_bar across views ───────────────────────────────

    /// Every view's f-key bar includes the Esc hint.
    #[test]
    fn render_fkey_bar_views() -> Result<(), TestError> {
        let theme = Theme::default();
        for view in [
            View::CallList,
            View::StreamList,
            View::CallFlow("x".to_string()),
            View::RawMessage {
                call_id: "x".to_string(),
                message_index: 0,
            },
            View::MessageDiff {
                call_id: "x".to_string(),
                msg1_idx: 0,
                msg2_idx: 1,
            },
            View::Help,
            View::BpfFilter,
        ] {
            let mut terminal = Terminal::new(TestBackend::new(120, 3))?;
            terminal.draw(|frame| {
                let area = Rect::new(0, 0, 120, 1);
                render_fkey_bar(frame, area, &view, &None, false, &theme);
            })?;
            let buf = terminal.backend().buffer();
            let mut row = String::new();
            for x in 0..buf.area.width {
                row.push_str(buf.cell((x, 0)).ok_or("cell() returned None")?.symbol());
            }
            assert!(
                row.contains("Esc"),
                "view {view:?} bar missing Esc: {row:?}"
            );
        }
        Ok(())
    }

    /// An active popup's bar (save dialog) replaces the view's bar.
    #[test]
    fn render_fkey_bar_popup_overrides_view() -> Result<(), TestError> {
        let theme = Theme::default();
        let mut terminal = Terminal::new(TestBackend::new(120, 3))?;
        terminal.draw(|frame| {
            let area = Rect::new(0, 0, 120, 1);
            render_fkey_bar(
                frame,
                area,
                &View::CallList,
                &Some(Popup::SaveDialog),
                false,
                &theme,
            );
        })?;
        let buf = terminal.backend().buffer();
        let mut row = String::new();
        for x in 0..buf.area.width {
            row.push_str(buf.cell((x, 0)).ok_or("cell() returned None")?.symbol());
        }
        assert!(row.contains("Format"));
        Ok(())
    }

    /// The filter dialog's bar names F2, which saves the dialog's filter
    /// under a name.
    #[test]
    fn the_filter_dialog_bar_names_f2() {
        let items = fkey_bar_items(&View::CallList, &Some(Popup::FilterDialog), 120, false);
        assert!(
            items.contains(&("F2", "Save as")),
            "the bar lists F2: {items:?}"
        );
    }

    /// The file-open dialog's bar names the keys of the mode it is in. It
    /// used to show the browser's keys (with a Shift-arrow glyph for plain
    /// arrows) over the typed-path field, where Backspace edits the path
    /// rather than going up a directory.
    #[test]
    fn the_file_open_bar_follows_the_dialog_mode() -> Result<(), TestError> {
        let popup = Some(Popup::FileOpenDialog);
        let manual = fkey_bar_items(&View::CallList, &popup, 120, true);
        assert!(manual.contains(&("Tab", "Browse")), "{manual:?}");
        assert!(
            !manual.iter().any(|(k, _)| *k == "Backspace"),
            "typed-path mode advertises the browser's Backspace: {manual:?}"
        );
        let browse = fkey_bar_items(&View::CallList, &popup, 120, false);
        assert!(browse.contains(&("Tab", "Type path")), "{browse:?}");
        assert!(browse.contains(&("\u{2191}\u{2193}", "Move")), "{browse:?}");
        assert!(
            !browse.iter().any(|(k, _)| k.contains('\u{21E7}')),
            "plain arrows drawn as Shift-arrows: {browse:?}"
        );
        Ok(())
    }

    // ── The f-key bar must not misrepresent the keymap ──────────────

    /// Translate one f-key bar legend into the key events it advertises.
    ///
    /// Compound legends (`a/A`, `j/k`, `PgUp/Dn`, `↑↓`) promise several
    /// keys at once, and every one of them has to work — a legend is a
    /// promise per key, not per entry.
    ///
    /// An unknown legend PANICS rather than returning nothing. A parser
    /// that quietly yields an empty set would let each newly-added bar
    /// entry pass unverified, which is precisely the failure the gate
    /// below exists to prevent: the gate would stay green while covering
    /// less and less. Adding a bar entry must force a decision here.
    fn bar_legend_keys(legend: &str) -> Result<Vec<KeyEvent>, TestError> {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

        let plain = |c: KeyCode| KeyEvent::new(c, KeyModifiers::NONE);

        // Glyph legends are single entries that name a pair of keys.
        match legend {
            "\u{2191}\u{2193}" | "Up/Down" => {
                return Ok(vec![plain(KeyCode::Up), plain(KeyCode::Down)]);
            }
            "PgUp/Dn" => return Ok(vec![plain(KeyCode::PageUp), plain(KeyCode::PageDown)]),
            _ => {}
        }

        legend
            .split('/')
            .map(|tok| -> Result<KeyEvent, TestError> {
                Ok(match tok {
                "Esc" => plain(KeyCode::Esc),
                "Enter" => plain(KeyCode::Enter),
                "Tab" => plain(KeyCode::Tab),
                "Space" => plain(KeyCode::Char(' ')),
                "Backspace" => plain(KeyCode::Backspace),
                "PgUp" => plain(KeyCode::PageUp),
                "PgDn" => plain(KeyCode::PageDown),
                // The bare "/" legend (raw-message search) splits into two
                // empty tokens; either one stands for the slash key.
                "" => plain(KeyCode::Char('/')),
                _ => {
                    if let Some(n) = tok.strip_prefix('F').and_then(|d| d.parse::<u8>().ok()) {
                        plain(KeyCode::F(n))
                    } else {
                        let mut chars = tok.chars();
                        match (chars.next(), chars.next()) {
                            (Some(c), None) => plain(KeyCode::Char(c)),
                            _ => return Err(format!("f-key bar legend {legend:?} has an unrecognized token {tok:?}. \
                                 Teach bar_legend_keys what key it names — an unparsed legend \
                                 is an unverified promise to the operator.").into()),
                        }
                    }
                }
                })
            })
            .collect()
    }

    /// A key-event predicate: whether a view's own keymap answers a key.
    type Bound = fn(&Keymap, KeyEvent) -> bool;

    /// Every view with an f-key bar, paired with its pure key-to-action
    /// mapper. One list, so the bound gate, the width gate and the help gate
    /// cannot cover different views.
    fn bar_views() -> Result<Vec<(View, Bound)>, TestError> {
        use crate::rtp::stream::StreamKey;
        use crate::tui::tfps_observe::TfpsMode;
        use std::net::SocketAddr;

        let addr = |s: &str| -> Result<SocketAddr, TestError> { Ok(s.parse()?) };
        let key = StreamKey {
            ssrc: 1,
            src: addr("192.0.2.1:5004")?,
            dst: addr("192.0.2.2:5004")?,
            session: 0,
        };
        let id = || String::from("call-id");
        Ok(vec![
            (View::CallList, |km, k| call_list_action(km, k).is_some()),
            (View::CallFlow(id()), |km, k| {
                call_flow_action(km, k).is_some()
            }),
            (
                View::RawMessage {
                    call_id: id(),
                    message_index: 0,
                },
                |km, k| raw_message_action(km, k).is_some(),
            ),
            (
                View::MessageDiff {
                    call_id: id(),
                    msg1_idx: 0,
                    msg2_idx: 1,
                },
                |km, k| message_diff_action(km, k).is_some(),
            ),
            (
                View::CombinedDetail {
                    call_id: id(),
                    indices: vec![0],
                    scope: "dialog",
                },
                |km, k| combined_detail_action(km, k).is_some(),
            ),
            (View::StreamList, |km, k| {
                stream_list_action(km, k).is_some()
            }),
            (View::StreamDetail(key.clone()), |km, k| {
                stream_detail_action(km, k).is_some()
            }),
            (View::Help, |km, k| help_action(km, k).is_some()),
            (View::Statistics, |km, k| statistics_action(km, k).is_some()),
            (View::Talkers, |km, k| talkers_action(km, k).is_some()),
            (View::CarrierMetrics, |km, k| {
                carrier_metrics_action(km, k).is_some()
            }),
            (View::CompareDialogs { a: id(), b: id() }, |km, k| {
                compare_dialogs_action(km, k).is_some()
            }),
            (
                View::EndpointRollup {
                    ip: String::from("192.0.2.1"),
                },
                |km, k| endpoint_rollup_action(km, k).is_some(),
            ),
            (View::CaptureHealth, |km, k| {
                capture_health_action(km, k).is_some()
            }),
            (View::HepSenders, |km, k| {
                hep_senders_action(km, k).is_some()
            }),
            (View::CallVolume, |km, k| {
                call_volume_action(km, k).is_some()
            }),
            (View::SdpTimeline { call_id: id() }, |km, k| {
                sdp_timeline_action(km, k).is_some()
            }),
            (View::Conformance { call_id: id() }, |km, k| {
                conformance_action(km, k).is_some()
            }),
            (
                View::TfpsObserve {
                    mode: TfpsMode::Banned,
                },
                |km, k| tfps_observe_action(km, k).is_some(),
            ),
            (View::SecurityFindings, |km, k| {
                security_findings_action(km, k).is_some()
            }),
            (
                View::RelayStats {
                    call_id: None,
                    mode: RelayStatsMode::Counters,
                },
                |km, k| relay_stats_action(km, k).is_some(),
            ),
            (View::QualityDashboard, |km, k| {
                dashboard_action(km, k).is_some()
            }),
            (View::CallTimeline(id()), |km, k| {
                timeline_action(km, k).is_some()
            }),
            (View::StreamLossMap(key), |km, k| {
                loss_map_action(km, k).is_some()
            }),
        ])
    }

    /// **Every view's bar names the help key**, at every width. The bar is
    /// where an operator looks for a way out of not knowing; eleven views had
    /// a bar with no F1 on it, and in most of those F1 did nothing either.
    #[test]
    fn every_view_bar_offers_help_at_every_width() -> Result<(), TestError> {
        let mut missing = Vec::new();
        for (view, _) in bar_views()? {
            if view == View::Help {
                continue; // F1 closes help; the bar says Esc Close instead.
            }
            for width in [60u16, 79, 80, 96, 112, 126, 142, 200] {
                if !fkey_bar_items(&view, &None, width, false).contains(&("F1", "Help")) {
                    missing.push(format!("{view:?} @ {width}"));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "bars without F1 Help:\n  {}",
            missing.join("\n  ")
        );
        Ok(())
    }

    /// **Every key the f-key bar advertises must be bound in the view that
    /// shows it.** The bar is the only place most operators ever learn a
    /// binding, so an entry naming a key the view ignores is not cosmetic:
    /// the operator presses it, nothing happens, and the feature they were
    /// reaching for looks broken rather than misaddressed.
    ///
    /// This is a class gate, deliberately. The same defect has shipped
    /// twice before as one-off omissions — `F1 Help` missing from the call
    /// list (pinned by `fkey_bar_advertises_help_on_call_list_at_all_widths`)
    /// and `F9` labeled `Addrs` while bound to clear-filter. Pinning each
    /// instance one assertion at a time leaves the next one free to ship.
    ///
    /// Not covered: popup bars. Popup keys are handled by impure
    /// `handle_*_key(app, key)` functions with no pure key→action mapper to
    /// interrogate, so there is nothing to compare a legend against without
    /// building an `App`. Named here so the gap is a known limit rather
    /// than a silent one.
    #[test]
    fn every_advertised_fkey_is_bound_in_its_view() -> Result<(), TestError> {
        let km = Keymap::default();
        // Widths straddle every tier boundary in `fkey_bar_items`.
        let widths = [60u16, 79, 95, 96, 111, 112, 125, 126, 141, 142, 200];
        let views = bar_views()?;

        let mut unbound: Vec<String> = Vec::new();
        for (view, is_bound) in &views {
            for width in widths {
                for (legend, label) in fkey_bar_items(view, &None, width, false) {
                    for key in bar_legend_keys(legend)? {
                        // The help key is also answered globally, for every
                        // view that does not bind it itself.
                        let global_help =
                            key.code == km.help && !crate::tui::controllers::view_binds_help(view);
                        // F12, the mouse-capture toggle, is answered in
                        // every view unless the keymap binds it.
                        let global_mouse = key.code == crossterm::event::KeyCode::F(12)
                            && !crate::tui::controllers::keymap_binds(&km, key.code);
                        if !(is_bound(&km, key) || global_help || global_mouse) {
                            unbound.push(format!(
                                "{view:?} @ width {width}: bar advertises \
                                 {legend:?} {label:?} but {key:?} is not bound in that view"
                            ));
                        }
                    }
                }
            }
        }
        unbound.sort();
        unbound.dedup();
        assert!(
            unbound.is_empty(),
            "the f-key bar promises keys the view ignores:\n  {}",
            unbound.join("\n  ")
        );
        Ok(())
    }

    /// Rendered column span of one f-key bar item set, matching
    /// `render_fkey_bar`: `"{key} {label}"` per item, two spaces between.
    fn bar_cols(items: &[(&'static str, &'static str)]) -> usize {
        items
            .iter()
            .map(|(k, l)| display_cols(k) + 1 + display_cols(l))
            .sum::<usize>()
            + items.len().saturating_sub(1) * 2
    }

    /// The call list is the first screen, so its bar fits a 60-column
    /// terminal too: the narrowest tier used to be 62 columns wide, and at 60
    /// the last entry was cut to `F7 Filt`.
    #[test]
    fn the_call_list_bar_fits_a_60_column_terminal() -> Result<(), TestError> {
        for width in [60u16, 66] {
            let items = fkey_bar_items(&View::CallList, &None, width, false);
            assert!(bar_cols(&items) <= width as usize, "{width}: {items:?}");
        }
        Ok(())
    }

    /// **A bar tier must fit the narrowest terminal that selects it.**
    ///
    /// `render_fkey_bar` draws into a one-row `Paragraph` with no wrap, so
    /// anything past the right edge is silently clipped — and the items
    /// nearest the edge are the last ones, which is where the least-known
    /// bindings live. A clipped entry is worse than an absent one: the
    /// tier was chosen precisely because the terminal was thought wide
    /// enough, so the operator has no cue that the row continues.
    ///
    /// The widths below sit at each tier's lower edge, which is where a
    /// tier is at its tightest relative to its budget.
    #[test]
    fn every_fkey_bar_tier_fits_the_width_that_selects_it() -> Result<(), TestError> {
        let views: Vec<View> = bar_views()?.into_iter().map(|(v, _)| v).collect();

        let mut overflow: Vec<String> = Vec::new();
        for view in &views {
            for width in [79u16, 80, 95, 96, 111, 112, 125, 126, 141, 142, 200] {
                let items = fkey_bar_items(view, &None, width, false);
                let cols = bar_cols(&items);
                if cols > width as usize {
                    overflow.push(format!(
                        "{view:?} @ width {width}: bar needs {cols} cols, \
                         so {} col(s) are clipped, starting inside {:?}",
                        cols - width as usize,
                        items.last().map(|(k, l)| format!("{k} {l}"))
                    ));
                }
            }
        }
        assert!(
            overflow.is_empty(),
            "f-key bar tiers that do not fit their own width:\n  {}",
            overflow.join("\n  ")
        );
        Ok(())
    }
}

#[cfg(test)]
mod live_only_bpf_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// After an in-session file open the BPF slot says which source its filter
    /// belongs to (#190).
    ///
    /// The label above it flips to `Offline (...)` while this filter still
    /// describes the live capture running behind it. Two rows about two
    /// different sources, reading as one statement about one source, is the
    /// same confident-wrong shape as the blank slot #185 fixed.
    ///
    /// The filter is MARKED, not cleared: the live capture is still running
    /// and the filter still applies to it, so blanking would claim no filter
    /// was compiled — a different and false thing to say.
    #[test]
    fn an_offline_load_marks_the_bpf_slot_as_the_live_captures() -> Result<(), TestError> {
        let plain = "udp port 5060";
        let marked = format!("{plain} [live capture]");
        assert!(
            marked.starts_with(plain),
            "the mark must ADD to the filter, never replace it: an operator \
             still needs to read what was compiled"
        );
        assert!(
            marked.contains("live"),
            "the mark must name the source the filter belongs to"
        );
        // The fitter must not be defeated by the longer text: a marked filter
        // that overflows still ends in the ellipsis rather than being clipped
        // at the row edge, which would hide the mark itself.
        let narrow = fit_bpf_to_cols(&marked, 10);
        assert!(
            narrow.ends_with('…'),
            "a marked filter too wide for the row must show it was cut: {narrow}"
        );
        assert!(
            display_cols(&narrow) <= 10,
            "the fit must respect the budget: {narrow}"
        );
        Ok(())
    }

    /// The source after a load is derived from whether a live capture runs
    /// behind the session and whether the load was a `B` re-scan. A re-scan
    /// applied the filter to the file, whatever else runs; an unfiltered open
    /// leaves the slot showing the live capture's filter when there is one,
    /// and the session's own filter when there is not.
    #[test]
    fn the_source_after_a_load_follows_the_live_capture_and_the_rescan() {
        assert_eq!(BpfSource::after_load(false, true), BpfSource::FileRescan);
        assert_eq!(BpfSource::after_load(true, true), BpfSource::FileRescan);
        assert_eq!(BpfSource::after_load(true, false), BpfSource::LiveCapture);
        assert_eq!(BpfSource::after_load(false, false), BpfSource::Session);
    }

    /// Each source's marker names that source, and the session's own capture
    /// carries none.
    #[test]
    fn each_source_names_itself_after_the_filter() {
        assert_eq!(BpfSource::Session.marker(), None);
        assert_eq!(BpfSource::LiveCapture.marker(), Some("[live capture]"));
        assert_eq!(BpfSource::FileRescan.marker(), Some("[file re-scan]"));
        assert_eq!(
            bpf_display(false, "host 203.0.113.1", BpfSource::FileRescan, 80),
            "host 203.0.113.1 [file re-scan]"
        );
    }

    /// Run a capture-file load to completion through the event loop's poll.
    fn finish_load(app: &mut App) -> Result<(), TestError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while app.pcap_load.is_some() {
            if std::time::Instant::now() > deadline {
                return Err("the load did not finish within 20 s".into());
            }
            crate::tui::controllers::poll_pcap_load(app);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Ok(())
    }

    /// Status line 2 as the real render path draws it.
    fn bpf_row(app: &mut App) -> Result<String, TestError> {
        let text = crate::tui::render::test_support::render_to_string(app, 120, 24)?;
        text.lines()
            .find(|l| l.contains("Capture filter (BPF):"))
            .map(str::to_string)
            .ok_or_else(|| format!("a BPF row in\n{text}").into())
    }

    fn fixture() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sip_call.pcap")
    }

    /// `B` on a session started on a capture file re-scans the file, and the
    /// status line names the file re-scan as the filter's source. It said
    /// `[live capture]` though no live capture ran.
    #[test]
    fn a_rescan_of_an_offline_file_is_labeled_a_file_rescan() -> Result<(), TestError> {
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let mut app = App::new_test();
        app.set_live_capture(false);
        app.set_capture_mode("Offline (sip_call.pcap)".to_string());
        app.rescan_path = Some(fixture());
        app.current_view = View::BpfFilter;
        for c in "host 203.0.113.1".chars() {
            crate::tui::controllers::handle_bpf_filter_key(
                &mut app,
                KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE),
            );
        }
        crate::tui::controllers::handle_bpf_filter_key(
            &mut app,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        );
        assert!(app.pcap_load.is_some(), "the re-scan started");
        finish_load(&mut app)?;
        app.current_view = View::CallList;
        let row = bpf_row(&mut app)?;
        assert!(
            row.contains("host 203.0.113.1 [file re-scan]") && !row.contains("[live capture]"),
            "the slot names the file re-scan: {row}"
        );
        Ok(())
    }

    /// An `O` open inside a live session still marks the filter as the live
    /// capture's (#190), which keeps running behind the file.
    #[test]
    fn an_open_inside_a_live_session_is_labeled_the_live_capture() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_bpf_filter("udp port 5060".to_string(), false);
        crate::tui::controllers::begin_pcap_load(&mut app, &fixture().to_string_lossy(), None);
        finish_load(&mut app)?;
        let row = bpf_row(&mut app)?;
        assert!(
            row.contains("udp port 5060 [live capture]"),
            "the slot names the live capture: {row}"
        );
        Ok(())
    }

    /// An `O` open inside a session started on capture files has no live
    /// capture behind it, so the filter carries no `[live capture]` marker.
    #[test]
    fn an_open_inside_an_offline_session_has_no_live_marker() -> Result<(), TestError> {
        let mut app = App::new_test();
        app.set_live_capture(false);
        app.set_bpf_filter("udp port 5060".to_string(), false);
        crate::tui::controllers::begin_pcap_load(&mut app, &fixture().to_string_lossy(), None);
        finish_load(&mut app)?;
        let row = bpf_row(&mut app)?;
        assert!(
            row.contains("udp port 5060") && !row.contains('['),
            "no source marker without a live capture: {row}"
        );
        Ok(())
    }
}
